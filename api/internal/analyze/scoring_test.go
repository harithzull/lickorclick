package analyze

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/harithzull/lickorclick/api/internal/ssrf"
	"github.com/harithzull/lickorclick/api/internal/store"
)

func TestRedirectChainAndSSRFHopBlocking(t *testing.T) {
	// Test 1: Multi-hop redirect chain using AllowLoopback harness
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hop1":
			http.Redirect(w, r, srv.URL+"/hop2", http.StatusFound)
		case "/hop2":
			http.Redirect(w, r, srv.URL+"/final", http.StatusMovedPermanently)
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><title>Final Page</title></html>"))
		}
	}))
	defer srv.Close()

	allowLocalGuard := &ssrf.Guard{AllowLoopback: true}
	res, err := UnwrapRedirects(context.Background(), allowLocalGuard, srv.URL+"/hop1", 10, 5*time.Second)
	if err != nil {
		t.Fatalf("expected redirect chain to succeed, got err: %v", err)
	}
	if len(res.Hops) != 3 {
		t.Fatalf("expected 3 hops, got %d", len(res.Hops))
	}
	if res.FinalURL != srv.URL+"/final" {
		t.Fatalf("expected final URL %s/final, got %s", srv.URL, res.FinalURL)
	}

	// Test 2: Strict guard MUST block loopback server immediately
	strictGuard := ssrf.NewGuard()
	blockedRes, blockedErr := UnwrapRedirects(context.Background(), strictGuard, srv.URL+"/hop1", 10, 5*time.Second)
	if blockedErr == nil || !blockedRes.SSRFBlocked {
		t.Fatalf("expected strict SSRF guard to block local server, got err=%v blocked=%v", blockedErr, blockedRes.SSRFBlocked)
	}
}

func TestScoringRubricDeterminismAndFloors(t *testing.T) {
	brands := DefaultBrands()

	// Case 1: Official Maybank2u with valid TLS -> safe
	official := ComputeScore(ScoreInput{
		IsOfficialDomain: true,
		TLSValid:         true,
		ShortenerUsed:    true,
		Indicators: []store.Indicator{
			{Code: "URL_SHORTENER_USED", Category: "redirect", Severity: "low", Points: 10},
			{Code: "OFFICIAL_BRAND_DOMAIN", Category: "brand", Severity: "info", Points: 0},
		},
		Brands: brands,
	})
	if official.Verdict != "safe" || official.RiskScore > 15 {
		t.Fatalf("expected official domain to be safe, got verdict=%s score=%d", official.Verdict, official.RiskScore)
	}

	// Case 2: Typosquatted Maybank2u + MyKad/TAC form + new domain -> malicious
	phish := ComputeScore(ScoreInput{
		IsOfficialDomain: false,
		TLSValid:         true,
		HasBrandSignal:   true,
		HasLureSignal:    true,
		Brands:           brands,
		Indicators: []store.Indicator{
			{Code: "BRAND_TYPOSQUAT", Category: "brand", Severity: "high", Points: 35},
			{Code: "SCAM_LURE_TEXT", Category: "content", Severity: "medium", Points: 15},
			{Code: "NEWLY_REGISTERED_DOMAIN_14D", Category: "rdap", Severity: "high", Points: 25},
		},
		Sandbox: store.SandboxMeta{
			Status:    "completed",
			PageTitle: "Maybank2u Secure Verification",
			Forms: []store.SandboxFormFinding{
				{HasMyKadField: true, HasOTPOrTACField: true, HasPasswordField: true},
			},
		},
	})
	if phish.Verdict != "malicious" || phish.RiskScore < 85 {
		t.Fatalf("expected malicious (>=85), got verdict=%s score=%d", phish.Verdict, phish.RiskScore)
	}

	// Case 3: Forced .apk download with lure -> malicious floor (>=90)
	apk := ComputeScore(ScoreInput{
		HasLureSignal: true,
		Brands:        brands,
		Sandbox: store.SandboxMeta{
			Status: "completed",
			Downloads: []store.SandboxDownload{
				{URL: "https://jemputan-kahwin.xyz/kad.apk", SuggestedFilename: "KadKahwin.apk", MimeType: "application/vnd.android.package-archive", IsExecutable: true},
			},
		},
	})
	if apk.Verdict != "malicious" || apk.RiskScore < 90 {
		t.Fatalf("expected APK download with lure to score >=90 malicious, got verdict=%s score=%d", apk.Verdict, apk.RiskScore)
	}

	// Case 4: SSRF blocked
	ssrfOut := ComputeScore(ScoreInput{SSRFBlocked: true})
	if ssrfOut.Verdict != "blocked_ssrf" || ssrfOut.RiskScore != 100 {
		t.Fatalf("expected blocked_ssrf (100), got %s (%d)", ssrfOut.Verdict, ssrfOut.RiskScore)
	}
}
