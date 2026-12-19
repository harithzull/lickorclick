package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/harithzull/lickorclick/api/internal/analyze"
	"github.com/harithzull/lickorclick/api/internal/config"
	"github.com/harithzull/lickorclick/api/internal/extract"
	"github.com/harithzull/lickorclick/api/internal/queue"
	"github.com/harithzull/lickorclick/api/internal/store"
	"github.com/harithzull/lickorclick/api/internal/whatsapp"
)

type Server struct {
	Cfg      config.Config
	Repo     store.Repository
	Broker   queue.Broker
	Pipeline *analyze.Pipeline
	WASender whatsapp.Sender
	Logger   *slog.Logger
	mux      *http.ServeMux
}

func NewServer(cfg config.Config, repo store.Repository, broker queue.Broker, pipeline *analyze.Pipeline, waSender whatsapp.Sender, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		Cfg:      cfg,
		Repo:     repo,
		Broker:   broker,
		Pipeline: pipeline,
		WASender: waSender,
		Logger:   logger,
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.withMiddleware(s.mux)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)

	s.mux.HandleFunc("POST /api/v1/scans", s.handleCreateScan)
	s.mux.HandleFunc("GET /api/v1/scans/{publicId}", s.handleGetScan)
	s.mux.HandleFunc("GET /api/v1/scans/{publicId}/events", s.handleScanEventsSSE)
	s.mux.HandleFunc("GET /api/v1/scans/{publicId}/screenshot", s.handleGetScreenshot)

	s.mux.HandleFunc("GET /api/v1/threat-feed", s.handleThreatFeed)
	s.mux.HandleFunc("GET /api/v1/brands", s.handleListBrands)

	s.mux.HandleFunc("GET /api/v1/webhooks/whatsapp", s.handleWhatsAppChallenge)
	s.mux.HandleFunc("POST /api/v1/webhooks/whatsapp", s.handleWhatsAppWebhook)
	s.mux.HandleFunc("POST /api/v1/simulator/whatsapp", s.handleWhatsAppSimulator)
	s.mux.HandleFunc("POST /api/v1/bot/reply", s.handleWhatsAppSimulator)
}

func (s *Server) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedOrigin := s.Cfg.CORSAllowedOrigin
		if allowedOrigin == "" {
			allowedOrigin = "*"
		}
		reqOrigin := strings.TrimSpace(r.Header.Get("Origin"))
		if allowedOrigin != "*" && reqOrigin != "" && strings.EqualFold(reqOrigin, allowedOrigin) {
			w.Header().Set("Access-Control-Allow-Origin", reqOrigin)
			w.Header().Set("Vary", "Origin")
		} else {
			w.Header().Set("Access-Control-Allow-Origin", allowedOrigin)
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Hub-Signature-256")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		start := time.Now()
		next.ServeHTTP(w, r)
		s.Logger.Info("http", "method", r.Method, "path", r.URL.Path, "durationMs", time.Since(start).Milliseconds())
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"service": "lickorclick-api",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	dbErr := s.Repo.Ping(ctx)
	redisErr := error(nil)
	if s.Broker != nil {
		redisErr = s.Broker.Ping(ctx)
	}
	if dbErr != nil || redisErr != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"status":   "degraded",
			"postgres": errString(dbErr),
			"redis":    errString(redisErr),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "ready",
		"postgres": "ok",
		"redis":    "ok",
	})
}

type createScanBody struct {
	Input       string `json:"input"`
	ForceRescan bool   `json:"forceRescan"`
}

func (s *Server) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, "ip:"+s.clientIP(r), s.Cfg.RateLimitIPPerMin) {
		return
	}

	var body createScanBody
	if err := decodeJSON(r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
		return
	}
	if strings.TrimSpace(body.Input) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "input is required (URL or full message)"})
		return
	}

	resp, ext, err := s.Pipeline.StartScan(r.Context(), analyze.SubmitRequest{
		RawInput:    body.Input,
		Source:      "web",
		ForceRescan: body.ForceRescan,
	})
	if err != nil {
		if errors.Is(err, extract.ErrNoURLFound) {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
				"error": "No valid URL was found in your input. Paste a link or a message containing a URL.",
			})
			return
		}
		s.Logger.Error("start scan failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to start scan"})
		return
	}

	statusCode := http.StatusAccepted
	if resp.CacheHit {
		statusCode = http.StatusOK
	}

	writeJSON(w, statusCode, map[string]any{
		"publicId":       resp.Scan.PublicID,
		"status":         resp.Scan.Status,
		"currentStage":   resp.Scan.CurrentStage,
		"cacheHit":       resp.CacheHit,
		"extractedUrl":   ext.NormalizedURL,
		"inputType":      ext.InputType,
		"lureCategories": ext.LureCategories,
		"streamUrl":      "/api/v1/scans/" + resp.Scan.PublicID + "/events",
		"reportUrl":      "/report/" + resp.Scan.PublicID,
		"scan":           resp.Scan,
	})
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	publicID := strings.TrimSpace(r.PathValue("publicId"))
	if publicID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing publicId"})
		return
	}
	scan, err := s.Repo.GetScanByPublicID(r.Context(), publicID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan report not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load scan"})
		return
	}
	if scan.ScreenshotPath != "" {
		scan.ScreenshotURL = "/api/v1/scans/" + scan.PublicID + "/screenshot"
	}
	writeJSON(w, http.StatusOK, scan)
}

func (s *Server) handleScanEventsSSE(w http.ResponseWriter, r *http.Request) {
	publicID := strings.TrimSpace(r.PathValue("publicId"))
	scan, err := s.Repo.GetScanByPublicID(r.Context(), publicID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load scan"})
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // Disable Nginx buffering for live SSE

	sendEvent := func(ev store.StageEvent) {
		data, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "event: stage\ndata: %s\n\n", data)
		flusher.Flush()
	}

	// Subscribe BEFORE sending initial state so no transition is missed.
	var evCh <-chan store.StageEvent
	var cleanup func()
	if s.Broker != nil && scan.Status != "completed" && scan.Status != "partial" && scan.Status != "failed" {
		ch, cl, subErr := s.Broker.SubscribeStages(r.Context(), publicID)
		if subErr == nil {
			evCh = ch
			cleanup = cl
			defer cleanup()
		}
	}

	// Send immediate snapshot of current scan state.
	var scorePtr *int
	progress := stageProgress(scan.CurrentStage)
	if scan.Status == "completed" || scan.Status == "partial" {
		sc := scan.RiskScore
		scorePtr = &sc
		progress = 100
	}
	sendEvent(store.StageEvent{
		PublicID:  scan.PublicID,
		Stage:     scan.CurrentStage,
		Status:    scan.Status,
		Message:   stageDescription(scan.CurrentStage),
		Progress:  progress,
		RiskScore: scorePtr,
		Verdict:   scan.Verdict,
		Timestamp: time.Now().UTC(),
	})

	if scan.Status == "completed" || scan.Status == "partial" || scan.Status == "failed" || evCh == nil {
		return
	}

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case ev, open := <-evCh:
			if !open {
				return
			}
			sendEvent(ev)
			if ev.Stage == "completed" || ev.Status == "completed" || ev.Status == "partial" || ev.Status == "failed" {
				return
			}
		}
	}
}

func (s *Server) handleGetScreenshot(w http.ResponseWriter, r *http.Request) {
	publicID := strings.TrimSpace(r.PathValue("publicId"))
	scan, err := s.Repo.GetScanByPublicID(r.Context(), publicID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if scan.ScreenshotPath == "" {
		http.NotFound(w, r)
		return
	}

	// Prevent path traversal strictly by resolving only the clean basename inside ScreenshotsDir.
	safeFile := filepath.Base(scan.ScreenshotPath)
	if safeFile == "." || safeFile == "/" || !strings.HasSuffix(safeFile, ".png") {
		http.NotFound(w, r)
		return
	}
	fullPath := filepath.Join(s.Cfg.ScreenshotsDir, safeFile)
	data, err := os.ReadFile(fullPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleThreatFeed(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}

	items, stats, err := s.Repo.ListThreatFeed(r.Context(), limit, offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load threat feed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"stats": stats,
	})
}

func (s *Server) handleListBrands(w http.ResponseWriter, r *http.Request) {
	brands, err := s.Repo.ListBrands(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load brand watchlist"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"brands": brands})
}

// GET /api/v1/webhooks/whatsapp — Meta webhook verification challenge
func (s *Server) handleWhatsAppChallenge(w http.ResponseWriter, r *http.Request) {
	mode := r.URL.Query().Get("hub.mode")
	token := r.URL.Query().Get("hub.verify_token")
	challenge := r.URL.Query().Get("hub.challenge")

	if mode == "subscribe" && s.Cfg.WhatsAppVerifyToken != "" && token == s.Cfg.WhatsAppVerifyToken {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(challenge))
		return
	}
	http.Error(w, "forbidden", http.StatusForbidden)
}

// POST /api/v1/webhooks/whatsapp — Meta Cloud API inbound messages with HMAC-SHA256 verification
func (s *Server) handleWhatsAppWebhook(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	sig := r.Header.Get("X-Hub-Signature-256")
	if !whatsapp.VerifySignature(s.Cfg.WhatsAppAppSecret, rawBody, sig) {
		s.Logger.Warn("rejected WhatsApp webhook with invalid HMAC signature")
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	var payload whatsapp.WebhookPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}

	messages := whatsapp.ExtractTextMessages(payload)
	// Return 200 OK immediately per Meta Cloud API best practices, then process asynchronously.
	writeJSON(w, http.StatusOK, map[string]any{"received": len(messages)})

	for _, msg := range messages {
		m := msg
		go s.processWhatsAppMessage(m)
	}
}

func (s *Server) processWhatsAppMessage(msg whatsapp.ExtractedInbound) {
	ctx, cancel := context.WithTimeout(context.Background(), s.Cfg.SandboxTimeout+30*time.Second)
	defer cancel()

	senderHash := whatsapp.HashSender(msg.From, s.Cfg.PrivacySalt)
	isNew, err := s.Repo.RecordWhatsAppMessage(ctx, msg.MessageID, senderHash)
	if err != nil || !isNew {
		return // Duplicate Meta webhook retry
	}

	langHint := whatsapp.DetectQuickLang(msg.Body)

	// Per-WhatsApp-number sliding window rate limit
	if s.Broker != nil {
		allowed, _, _ := s.Broker.AllowSlidingWindow(ctx, "wa:"+senderHash, s.Cfg.RateLimitWAPerMin, time.Minute)
		if !allowed {
			if s.WASender != nil {
				_ = s.WASender.SendText(ctx, msg.From, msg.MessageID, whatsapp.FormatRateLimitReply(langHint))
			}
			return
		}
	}

	scan, ext, err := s.Pipeline.RunScanSync(ctx, analyze.SubmitRequest{
		RawInput: msg.Body,
		Source:   "whatsapp",
	})
	if err != nil {
		if errors.Is(err, extract.ErrNoURLFound) {
			if s.WASender != nil {
				_ = s.WASender.SendText(ctx, msg.From, msg.MessageID, whatsapp.FormatHelpReply(langHint))
			}
			return
		}
		s.Logger.Error("whatsapp scan failed", "msgId", msg.MessageID, "err", err)
		return
	}

	replyText := whatsapp.FormatScanReply(scan, s.Cfg.PublicBaseURL, ext.LanguageHint)
	if s.WASender != nil {
		if err := s.WASender.SendText(ctx, msg.From, msg.MessageID, replyText); err != nil {
			s.Logger.Error("whatsapp graph reply failed", "msgId", msg.MessageID, "err", err)
			return
		}
		_ = s.Repo.MarkWhatsAppReplySent(ctx, msg.MessageID, &scan.ID)
	}
}

type simulatorBody struct {
	Message string `json:"message"`
}

// POST /api/v1/simulator/whatsapp — Browser WhatsApp Bot Simulator running the real bot pipeline.
func (s *Server) handleWhatsAppSimulator(w http.ResponseWriter, r *http.Request) {
	if !s.enforceRateLimit(w, r, "sim:"+s.clientIP(r), s.Cfg.SimulatorPerMin) {
		return
	}

	var body simulatorBody
	if err := decodeJSON(r, &body, 32*1024); err != nil || strings.TrimSpace(body.Message) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "message is required"})
		return
	}

	langHint := whatsapp.DetectQuickLang(body.Message)
	scan, ext, err := s.Pipeline.RunScanSync(r.Context(), analyze.SubmitRequest{
		RawInput: body.Message,
		Source:   "simulator",
	})
	if err != nil {
		if errors.Is(err, extract.ErrNoURLFound) {
			writeJSON(w, http.StatusOK, map[string]any{
				"hasUrl":      false,
				"botReply":    whatsapp.FormatHelpReply(langHint),
				"language":    langHint,
				"respondedAt": time.Now().UTC().Format(time.RFC3339),
			})
			return
		}
		s.Logger.Error("simulator scan failed", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to analyze message"})
		return
	}

	replyText := whatsapp.FormatScanReply(scan, s.Cfg.PublicBaseURL, ext.LanguageHint)
	writeJSON(w, http.StatusOK, map[string]any{
		"hasUrl":      true,
		"botReply":    replyText,
		"language":    ext.LanguageHint,
		"publicId":    scan.PublicID,
		"reportUrl":   "/report/" + scan.PublicID,
		"scan":        scan,
		"respondedAt": time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) enforceRateLimit(w http.ResponseWriter, r *http.Request, key string, limit int) bool {
	if s.Broker == nil || limit <= 0 {
		return true
	}
	allowed, remaining, err := s.Broker.AllowSlidingWindow(r.Context(), key, limit, time.Minute)
	if err != nil {
		return true
	}
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(limit))
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
	if !allowed {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "Rate limit exceeded. Please wait a minute before scanning again.",
		})
		return false
	}
	return true
}

func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustedProxyHeaders {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			return cf
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func decodeJSON(r *http.Request, dst any, maxBytes int64) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBytes))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func errString(err error) string {
	if err == nil {
		return "ok"
	}
	return err.Error()
}

func stageProgress(stage string) int {
	switch stage {
	case "queued":
		return 5
	case "unwrapping_redirects":
		return 20
	case "inspecting_network":
		return 40
	case "analyzing_brand":
		return 55
	case "sandboxing":
		return 72
	case "scoring":
		return 90
	case "completed":
		return 100
	default:
		return 10
	}
}

func stageDescription(stage string) string {
	switch stage {
	case "queued":
		return "Scan queued..."
	case "unwrapping_redirects":
		return "Validating host and unwrapping redirects..."
	case "inspecting_network":
		return "Inspecting DNS, TLS, and RDAP domain age..."
	case "analyzing_brand":
		return "Analyzing Malaysian brand watchlist & lexical patterns..."
	case "sandboxing":
		return "Running isolated Playwright browser sandbox..."
	case "scoring":
		return "Calculating deterministic 0–100 risk score..."
	case "completed":
		return "Scan complete."
	default:
		return "Processing scan..."
	}
}
