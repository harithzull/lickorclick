package extract

import (
	"strings"
	"testing"
)

func TestExtractMalayAndEnglishScamMessages(t *testing.T) {
	msg := "AMARAN: Akaun Maybank2u anda telah digantung! Sila kemaskini nombor TAC segera dalam 24 jam di hxxps://maybank2u-verify[.]xyz/login?phone=0123456789&token=secret123."
	res, err := Extract(msg)
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if res.InputType != "message" {
		t.Fatalf("expected input_type=message, got %s", res.InputType)
	}
	if res.NormalizedURL != "https://maybank2u-verify.xyz/login?phone=0123456789&token=secret123" {
		t.Fatalf("unexpected normalized URL: %s", res.NormalizedURL)
	}
	if len(res.LureCategories) < 2 {
		t.Fatalf("expected multiple scam lure categories, got %v", res.LureCategories)
	}
	if res.LanguageHint != "ms" && res.LanguageHint != "mixed" {
		t.Fatalf("expected Malay/mixed language hint, got %s", res.LanguageHint)
	}

	redacted := RedactURL(res.NormalizedURL)
	if strings.Contains(redacted, "0123456789") || strings.Contains(redacted, "secret123") {
		t.Fatalf("RedactURL leaked query param values: %s", redacted)
	}
	if !strings.Contains(redacted, "phone=[redacted]") || !strings.Contains(redacted, "token=[redacted]") {
		t.Fatalf("unexpected redacted URL format: %s", redacted)
	}
}

func TestExtractBareDomainAndCleanURL(t *testing.T) {
	res, err := Extract("Check parcel at poslaju-track.top/MY9912")
	if err != nil {
		t.Fatalf("expected bare domain extraction to succeed, got %v", err)
	}
	if res.NormalizedURL != "https://poslaju-track.top/MY9912" {
		t.Fatalf("unexpected normalized URL: %s", res.NormalizedURL)
	}
}
