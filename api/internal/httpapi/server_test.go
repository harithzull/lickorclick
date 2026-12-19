package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/harithzull/lickorclick/api/internal/analyze"
	"github.com/harithzull/lickorclick/api/internal/config"
	"github.com/harithzull/lickorclick/api/internal/queue"
	"github.com/harithzull/lickorclick/api/internal/ssrf"
	"github.com/harithzull/lickorclick/api/internal/store"
	"github.com/harithzull/lickorclick/api/internal/whatsapp"
)

func newTestServer() *Server {
	cfg := config.Config{
		Port:                "8080",
		PublicBaseURL:       "https://lickorClick.harithzull.my",
		CORSAllowedOrigin:   "*",
		ScanCacheTTL:        5 * time.Minute,
		SandboxTimeout:      5 * time.Second,
		SandboxEnabled:      false,
		HTTPTimeout:         3 * time.Second,
		MaxRedirects:        5,
		RateLimitIPPerMin:   100,
		RateLimitWAPerMin:   100,
		SimulatorPerMin:     100,
		PrivacySalt:         "test-salt",
		WhatsAppVerifyToken: "verify-token-123",
		WhatsAppAppSecret:   "app-secret-xyz",
	}
	repo := store.NewMemoryStore(analyze.DefaultBrands())
	broker := queue.NewMemoryBroker()
	guard := ssrf.NewGuard()
	pipeline := analyze.NewPipeline(cfg, repo, broker, guard, nil)
	return NewServer(cfg, repo, broker, pipeline, nil, nil)
}

func TestWhatsAppWebhookChallengeAndHMAC(t *testing.T) {
	srv := newTestServer()
	handler := srv.Handler()

	// 1. Valid verification challenge
	req := httptest.NewRequest(http.MethodGet, "/api/v1/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=verify-token-123&hub.challenge=987654", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "987654" {
		t.Fatalf("expected 200 with challenge echo, got %d %q", rec.Code, rec.Body.String())
	}

	// 2. Invalid verify token -> 403
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/webhooks/whatsapp?hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=987654", nil)
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad verify token, got %d", recBad.Code)
	}

	// 3. POST webhook without signature -> 401
	payload := []byte(`{"object":"whatsapp_business_account","entry":[]}`)
	postNoSig := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/whatsapp", bytes.NewReader(payload))
	recNoSig := httptest.NewRecorder()
	handler.ServeHTTP(recNoSig, postNoSig)
	if recNoSig.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without HMAC signature, got %d", recNoSig.Code)
	}

	// 4. POST webhook with valid HMAC-SHA256 signature -> 200
	postSigned := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/whatsapp", bytes.NewReader(payload))
	postSigned.Header.Set("X-Hub-Signature-256", whatsapp.SignPayload("app-secret-xyz", payload))
	recSigned := httptest.NewRecorder()
	handler.ServeHTTP(recSigned, postSigned)
	if recSigned.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid signed webhook, got %d", recSigned.Code)
	}
}

func TestSimulatorSSRFBlockedAndNoURLHelp(t *testing.T) {
	srv := newTestServer()
	handler := srv.Handler()

	// 1. Simulator blocks SSRF metadata target safely
	ssrfBody := []byte(`{"message":"Check this link http://169.254.169.254/latest/meta-data/"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/simulator/whatsapp", bytes.NewReader(ssrfBody))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var parsed struct {
		HasURL   bool       `json:"hasUrl"`
		BotReply string     `json:"botReply"`
		Scan     store.Scan `json:"scan"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("decode simulator response: %v", err)
	}
	if !parsed.HasURL || parsed.Scan.Verdict != "blocked_ssrf" {
		t.Fatalf("expected blocked_ssrf verdict, got %+v", parsed.Scan.Verdict)
	}

	// 2. Simulator returns bilingual help when no URL is present
	helpBody := []byte(`{"message":"Hai, macam mana nak guna bot ini?"}`)
	reqHelp := httptest.NewRequest(http.MethodPost, "/api/v1/simulator/whatsapp", bytes.NewReader(helpBody))
	recHelp := httptest.NewRecorder()
	handler.ServeHTTP(recHelp, reqHelp)
	if recHelp.Code != http.StatusOK || !strings.Contains(recHelp.Body.String(), "lickorClick Bot") {
		t.Fatalf("expected help reply, got %d %s", recHelp.Code, recHelp.Body.String())
	}
}
