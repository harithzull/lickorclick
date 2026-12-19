package whatsapp

import (
	"strings"
	"testing"

	"github.com/harithzull/lickorclick/api/internal/store"
)

func TestVerifyMetaWebhookSignature(t *testing.T) {
	secret := "super-secret-meta-app-key"
	body := []byte(`{"object":"whatsapp_business_account","entry":[]}`)

	validSig := SignPayload(secret, body)
	if !VerifySignature(secret, body, validSig) {
		t.Fatalf("expected valid HMAC-SHA256 signature to pass")
	}

	if VerifySignature(secret, []byte(`{"tampered":true}`), validSig) {
		t.Fatalf("expected tampered body to fail verification")
	}

	if VerifySignature(secret, body, "sha256=deadbeef") {
		t.Fatalf("expected short/invalid hex signature to fail")
	}

	if VerifySignature(secret, body, strings.TrimPrefix(validSig, "sha256=")) {
		t.Fatalf("expected missing sha256= prefix to fail")
	}

	if VerifySignature("", body, validSig) {
		t.Fatalf("expected empty app secret to fail")
	}
}

func TestFormatScanReplyBilingual(t *testing.T) {
	scan := &store.Scan{
		PublicID:         "lc_abc1234567",
		FinalDomain:      "mayb4nk2u.xyz",
		RiskScore:        92,
		Verdict:          "malicious",
		MatchedBrandName: "Maybank2u",
		IsOfficialDomain: false,
		Indicators: []store.Indicator{
			{Code: "BRAND_TYPOSQUAT", Title: "Lookalike domain impersonating Maybank2u", Points: 35},
			{Code: "FORCED_EXECUTABLE_DOWNLOAD", Title: "Forced executable download detected (M2U.apk)", Points: 55},
		},
	}

	msReply := FormatScanReply(scan, "https://lickorClick.harithzull.my", "ms")
	if !strings.Contains(msReply, "BERBAHAYA") || !strings.Contains(msReply, "92/100") || !strings.Contains(msReply, "Maybank2u") {
		t.Fatalf("unexpected Malay reply: %s", msReply)
	}
	if !strings.Contains(msReply, "https://lickorClick.harithzull.my/report/lc_abc1234567") {
		t.Fatalf("missing report URL in Malay reply: %s", msReply)
	}

	enReply := FormatScanReply(scan, "https://lickorClick.harithzull.my", "en")
	if !strings.Contains(enReply, "DANGEROUS") || !strings.Contains(enReply, "NOT an official domain") {
		t.Fatalf("unexpected English reply: %s", enReply)
	}
}
