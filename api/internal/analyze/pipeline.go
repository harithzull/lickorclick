package analyze

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/harithzull/lickorclick/api/internal/config"
	"github.com/harithzull/lickorclick/api/internal/extract"
	"github.com/harithzull/lickorclick/api/internal/queue"
	"github.com/harithzull/lickorclick/api/internal/ssrf"
	"github.com/harithzull/lickorclick/api/internal/store"
)

type Pipeline struct {
	Cfg    config.Config
	Repo   store.Repository
	Broker queue.Broker
	Guard  *ssrf.Guard
	Logger *slog.Logger
}

type SubmitRequest struct {
	RawInput    string
	Source      string // web, whatsapp, simulator, api
	ForceRescan bool
}

type SubmitResponse struct {
	Scan     *store.Scan
	CacheHit bool
}

func NewPipeline(cfg config.Config, repo store.Repository, broker queue.Broker, guard *ssrf.Guard, logger *slog.Logger) *Pipeline {
	if logger == nil {
		logger = slog.Default()
	}
	if guard == nil {
		guard = ssrf.NewGuard()
	}
	return &Pipeline{
		Cfg:    cfg,
		Repo:   repo,
		Broker: broker,
		Guard:  guard,
		Logger: logger,
	}
}

// StartScan extracts the URL, checks cache, persists a queued scan, and starts background analysis.
func (p *Pipeline) StartScan(ctx context.Context, req SubmitRequest) (*SubmitResponse, *extract.ExtractionResult, error) {
	ext, err := extract.Extract(req.RawInput)
	if err != nil {
		return nil, nil, err
	}

	if req.Source == "" {
		req.Source = "web"
	}

	// Check Redis cache first (skip cache if message contains additional scam lures or ForceRescan).
	if !req.ForceRescan && len(ext.LureCategories) == 0 && p.Broker != nil {
		if pubID, hit, err := p.Broker.GetCachedPublicID(ctx, ext.URLHash); err == nil && hit {
			if cached, err := p.Repo.GetScanByPublicID(ctx, pubID); err == nil && cached != nil {
				cached.CacheHit = true
				p.attachScreenshotURL(cached)
				return &SubmitResponse{Scan: cached, CacheHit: true}, ext, nil
			}
		}
		if recent, err := p.Repo.FindRecentCompletedScan(ctx, ext.URLHash, p.Cfg.ScanCacheTTL); err == nil && recent != nil {
			recent.CacheHit = true
			p.attachScreenshotURL(recent)
			return &SubmitResponse{Scan: recent, CacheHit: true}, ext, nil
		}
	}

	scan := &store.Scan{
		ID:             uuid.New(),
		PublicID:       generatePublicID(),
		Source:         req.Source,
		InputType:      ext.InputType,
		SubmittedURL:   ext.RawURL,
		NormalizedURL:  ext.NormalizedURL,
		URLHash:        ext.URLHash,
		Status:         "queued",
		CurrentStage:   "queued",
		LureCategories: ext.LureCategories,
		Hops:           []store.RedirectHop{},
		Indicators:     []store.Indicator{},
		CreatedAt:      time.Now().UTC(),
	}

	if err := p.Repo.CreateScan(ctx, scan); err != nil {
		return nil, ext, fmt.Errorf("create scan record: %w", err)
	}

	p.emitStage(ctx, scan.PublicID, "queued", "queued", "Scan queued and initializing...", 5, nil, "")

	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), p.Cfg.SandboxTimeout+25*time.Second)
		defer cancel()
		_ = p.ExecuteScan(bgCtx, scan, ext)
	}()

	return &SubmitResponse{Scan: scan, CacheHit: false}, ext, nil
}

// RunScanSync runs the full scan pipeline synchronously (used by WhatsApp bot & tests).
func (p *Pipeline) RunScanSync(ctx context.Context, req SubmitRequest) (*store.Scan, *extract.ExtractionResult, error) {
	ext, err := extract.Extract(req.RawInput)
	if err != nil {
		return nil, nil, err
	}
	if req.Source == "" {
		req.Source = "api"
	}

	if !req.ForceRescan && len(ext.LureCategories) == 0 && p.Broker != nil {
		if pubID, hit, err := p.Broker.GetCachedPublicID(ctx, ext.URLHash); err == nil && hit {
			if cached, err := p.Repo.GetScanByPublicID(ctx, pubID); err == nil && cached != nil {
				cached.CacheHit = true
				p.attachScreenshotURL(cached)
				return cached, ext, nil
			}
		}
	}

	scan := &store.Scan{
		ID:             uuid.New(),
		PublicID:       generatePublicID(),
		Source:         req.Source,
		InputType:      ext.InputType,
		SubmittedURL:   ext.RawURL,
		NormalizedURL:  ext.NormalizedURL,
		URLHash:        ext.URLHash,
		Status:         "queued",
		CurrentStage:   "queued",
		LureCategories: ext.LureCategories,
		Hops:           []store.RedirectHop{},
		Indicators:     []store.Indicator{},
		CreatedAt:      time.Now().UTC(),
	}
	if err := p.Repo.CreateScan(ctx, scan); err != nil {
		return nil, ext, err
	}

	if err := p.ExecuteScan(ctx, scan, ext); err != nil {
		return scan, ext, err
	}
	return scan, ext, nil
}

// ExecuteScan runs every deterministic stage in order and persists the final report.
func (p *Pipeline) ExecuteScan(ctx context.Context, scan *store.Scan, ext *extract.ExtractionResult) error {
	brands, err := p.Repo.ListBrands(ctx)
	if err != nil || len(brands) == 0 {
		brands = DefaultBrands()
	}

	// Stage 1: Unwrapping redirects with hop-by-hop SSRF protection
	p.updateStage(ctx, scan, "running", "unwrapping_redirects", "Validating host and unwrapping redirects (SSRF guard active)...", 20)
	redirRes, redirErr := UnwrapRedirects(ctx, p.Guard, scan.NormalizedURL, p.Cfg.MaxRedirects, p.Cfg.HTTPTimeout)

	scan.Hops = redirRes.Hops
	scan.FinalURL = redirRes.FinalURL
	scan.FinalDomain = redirRes.FinalDomain
	if scan.FinalURL == "" {
		scan.FinalURL = scan.NormalizedURL
	}
	if scan.FinalDomain == "" {
		if u, perr := url.Parse(scan.FinalURL); perr == nil {
			scan.FinalDomain = strings.ToLower(u.Hostname())
		}
	}

	// Abort immediately if SSRF guard triggered on initial target or any redirect hop.
	if redirRes.SSRFBlocked {
		now := time.Now().UTC()
		scan.Status = "completed"
		scan.CurrentStage = "completed"
		scan.RiskScore = 100
		scan.Verdict = "blocked_ssrf"
		scan.ErrorMessage = redirRes.SSRFError
		scan.Indicators = redirRes.Indicators
		scan.SandboxMeta = store.SandboxMeta{
			Status:        "skipped",
			SkippedReason: "blocked by SSRF guard",
		}
		scan.CompletedAt = &now
		_ = p.Repo.SaveScanResult(ctx, scan)
		score := scan.RiskScore
		p.emitStage(ctx, scan.PublicID, "completed", "completed", "Blocked private/internal network target (SSRF protection).", 100, &score, scan.Verdict)
		return nil
	}

	allIndicators := append([]store.Indicator{}, redirRes.Indicators...)

	// Stage 2: DNS, RDAP & TLS inspection
	p.updateStage(ctx, scan, "running", "inspecting_network", "Inspecting DNS, TLS certificate, and RDAP domain age...", 40)
	netRes := InspectNetwork(ctx, p.Guard, scan.FinalURL, redirRes.FinalStatusCode, redirRes.FinalContentType, redirRes.DowngradedToHTTP, redirRes.NonStandardPort)
	scan.NetworkMeta = netRes.Meta
	allIndicators = append(allIndicators, netRes.Indicators...)

	// Stage 3: Malaysian brand watchlist & lexical heuristics
	p.updateStage(ctx, scan, "running", "analyzing_brand", "Checking Malaysian brand watchlist, typosquatting & lexical patterns...", 55)
	brandRes := AnalyzeBrand(scan.FinalURL, brands)
	// Also check submitted URL if final URL differs (e.g., attacker used brand-lure URL that redirected elsewhere)
	if brandRes.MatchedBrand == nil && scan.NormalizedURL != scan.FinalURL {
		subBrand := AnalyzeBrand(scan.NormalizedURL, brands)
		if subBrand.MatchedBrand != nil && !subBrand.IsOfficialDomain {
			brandRes = subBrand
		}
	}
	if brandRes.MatchedBrand != nil {
		id := brandRes.MatchedBrand.ID
		scan.MatchedBrandID = &id
		scan.MatchedBrandName = brandRes.MatchedBrand.Name
		scan.IsOfficialDomain = brandRes.IsOfficialDomain
	}
	allIndicators = append(allIndicators, brandRes.Indicators...)

	hasBrandSignal := brandRes.MatchedBrand != nil && !brandRes.IsOfficialDomain
	lexIndicators := AnalyzeLexical(scan.FinalURL, ext.LureCategories, hasBrandSignal)
	allIndicators = append(allIndicators, lexIndicators...)

	// Stage 4: Isolated Playwright sandbox worker
	if p.Cfg.SandboxEnabled && p.Broker != nil && redirErr == nil {
		p.updateStage(ctx, scan, "running", "sandboxing", "Visiting link inside isolated Playwright browser sandbox...", 72)
		sbRes, sbErr := p.Broker.DispatchSandboxAndWait(ctx, queue.SandboxJob{
			ScanID:    scan.ID.String(),
			PublicID:  scan.PublicID,
			TargetURL: scan.FinalURL,
			TimeoutMs: int(p.Cfg.SandboxTimeout.Milliseconds()),
		}, p.Cfg.SandboxTimeout)
		if sbErr != nil {
			p.Logger.Warn("sandbox worker failed or unavailable", "publicId", scan.PublicID, "err", sbErr)
			scan.SandboxMeta = store.SandboxMeta{
				Status:        "skipped",
				SkippedReason: "sandbox unavailable or timed out",
				Error:         sbErr.Error(),
			}
		} else if sbRes != nil {
			scan.SandboxMeta = sbRes.Meta
			scan.ScreenshotPath = sbRes.ScreenshotPath
			scan.ScreenshotSHA256 = sbRes.ScreenshotSHA256
		}
	} else {
		reason := "sandbox disabled"
		if redirErr != nil && !errors.Is(redirErr, ssrf.ErrBlockedIP) {
			reason = "target unreachable during pre-flight HTTP check"
			scan.ErrorMessage = redirErr.Error()
		}
		scan.SandboxMeta = store.SandboxMeta{
			Status:        "skipped",
			SkippedReason: reason,
		}
	}

	// Stage 5: Deterministic scoring
	p.updateStage(ctx, scan, "running", "scoring", "Computing deterministic 0–100 risk score and verdict...", 90)
	tlsValid := scan.NetworkMeta.TLSValid != nil && *scan.NetworkMeta.TLSValid
	scoreOut := ComputeScore(ScoreInput{
		SSRFBlocked:      false,
		IsOfficialDomain: scan.IsOfficialDomain,
		TLSValid:         tlsValid,
		ShortenerUsed:    redirRes.ShortenerUsed,
		HasBrandSignal:   hasBrandSignal,
		HasLureSignal:    len(ext.LureCategories) > 0,
		Sandbox:          scan.SandboxMeta,
		Brands:           brands,
		Indicators:       allIndicators,
	})

	if scan.MatchedBrandName == "" && scoreOut.SandboxMatchedBrand != nil {
		id := scoreOut.SandboxMatchedBrand.ID
		scan.MatchedBrandID = &id
		scan.MatchedBrandName = scoreOut.SandboxMatchedBrand.Name
	}

	now := time.Now().UTC()
	scan.RiskScore = scoreOut.RiskScore
	scan.Verdict = scoreOut.Verdict
	scan.Indicators = scoreOut.Indicators
	scan.Status = "completed"
	if redirErr != nil {
		scan.Status = "partial"
	}
	scan.CurrentStage = "completed"
	scan.CompletedAt = &now
	p.attachScreenshotURL(scan)

	if err := p.Repo.SaveScanResult(ctx, scan); err != nil {
		p.Logger.Error("save scan result failed", "publicId", scan.PublicID, "err", err)
		return err
	}

	// Cache completed clean URL scans in Redis
	if p.Broker != nil && len(ext.LureCategories) == 0 && scan.Status == "completed" {
		_ = p.Broker.SetCachedPublicID(ctx, scan.URLHash, scan.PublicID, p.Cfg.ScanCacheTTL)
	}

	// Record anonymized high-risk / suspicious entries into the live Threat Feed
	if scan.Verdict == "suspicious" || scan.Verdict == "high_risk" || scan.Verdict == "malicious" {
		topInds := make([]string, 0, 3)
		for _, ind := range scan.Indicators {
			if ind.Points > 0 {
				topInds = append(topInds, ind.Title)
				if len(topInds) >= 3 {
					break
				}
			}
		}
		brand := ""
		if !scan.IsOfficialDomain {
			brand = scan.MatchedBrandName
		}
		_ = p.Repo.InsertThreatFeedEvent(ctx, &store.ThreatFeedItem{
			PublicID:          scan.PublicID,
			RedactedURL:       extract.RedactURL(scan.FinalURL),
			Domain:            scan.FinalDomain,
			Verdict:           scan.Verdict,
			RiskScore:         scan.RiskScore,
			ImpersonatedBrand: brand,
			TopIndicators:     topInds,
			SourceChannel:     scan.Source,
			CreatedAt:         now,
		}, scan.ID)
	}

	scoreVal := scan.RiskScore
	p.emitStage(ctx, scan.PublicID, "completed", scan.Status, fmt.Sprintf("Scan complete: %s (%d/100)", scan.Verdict, scan.RiskScore), 100, &scoreVal, scan.Verdict)
	return nil
}

func (p *Pipeline) attachScreenshotURL(scan *store.Scan) {
	if scan.ScreenshotPath != "" {
		scan.ScreenshotURL = "/api/v1/scans/" + scan.PublicID + "/screenshot"
	}
}

func (p *Pipeline) updateStage(ctx context.Context, scan *store.Scan, status, stage, msg string, progress int) {
	scan.Status = status
	scan.CurrentStage = stage
	_ = p.Repo.UpdateScanStage(ctx, scan.ID, status, stage)
	p.emitStage(ctx, scan.PublicID, stage, status, msg, progress, nil, "")
}

func (p *Pipeline) emitStage(ctx context.Context, publicID, stage, status, msg string, progress int, riskScore *int, verdict string) {
	if p.Broker == nil {
		return
	}
	_ = p.Broker.PublishStage(ctx, store.StageEvent{
		PublicID:  publicID,
		Stage:     stage,
		Status:    status,
		Message:   msg,
		Progress:  progress,
		RiskScore: riskScore,
		Verdict:   verdict,
		Timestamp: time.Now().UTC(),
	})
}

func generatePublicID() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "lc_" + hex.EncodeToString(b)
}
