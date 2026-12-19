package analyze

import (
	"fmt"
	"strings"

	"github.com/harithzull/lickorclick/api/internal/store"
)

type ScoreInput struct {
	SSRFBlocked      bool
	IsOfficialDomain bool
	TLSValid         bool
	ShortenerUsed    bool
	HasBrandSignal   bool
	HasLureSignal    bool
	Sandbox          store.SandboxMeta
	Brands           []store.Brand
	Indicators       []store.Indicator
}

type ScoreOutput struct {
	RiskScore           int
	Verdict             string
	Indicators          []store.Indicator
	SandboxMatchedBrand *store.Brand
}

// EvaluateSandbox builds deterministic indicators from Playwright sandbox findings.
func EvaluateSandbox(sb store.SandboxMeta, isOfficialDomain bool, brands []store.Brand) ([]store.Indicator, *store.Brand) {
	var indicators []store.Indicator
	var matchedBrand *store.Brand

	// 1. Forced executable/APK download detection
	for _, dl := range sb.Downloads {
		if dl.IsExecutable {
			indicators = append(indicators, store.Indicator{
				Code:     "FORCED_EXECUTABLE_DOWNLOAD",
				Category: "sandbox",
				Severity: "critical",
				Points:   55,
				Title:    fmt.Sprintf("Forced executable download detected (%s)", dl.SuggestedFilename),
				Detail:   fmt.Sprintf("Browser sandbox intercepted an automatic download of %q (%s).", dl.SuggestedFilename, dl.MimeType),
				Metadata: map[string]any{"filename": dl.SuggestedFilename, "mimeType": dl.MimeType, "url": dl.URL},
			})
			break
		}
	}

	// 2. Credential-harvesting form inspection on non-official domains
	if !isOfficialDomain {
		addedSensitive := false
		addedPassword := false
		addedCrossOrigin := false
		for _, f := range sb.Forms {
			if !addedSensitive && (f.HasMyKadField || f.HasOTPOrTACField || f.HasCardField || f.HasPINField) {
				addedSensitive = true
				var kinds []string
				if f.HasMyKadField {
					kinds = append(kinds, "MyKad/IC")
				}
				if f.HasOTPOrTACField {
					kinds = append(kinds, "OTP/TAC")
				}
				if f.HasPINField {
					kinds = append(kinds, "ATM PIN")
				}
				if f.HasCardField {
					kinds = append(kinds, "Payment Card/CVV")
				}
				indicators = append(indicators, store.Indicator{
					Code:     "SENSITIVE_CREDENTIAL_HARVEST_FORM",
					Category: "sandbox",
					Severity: "critical",
					Points:   40,
					Title:    fmt.Sprintf("Sensitive credential form requesting %s", strings.Join(kinds, ", ")),
					Detail:   "Unofficial domain renders a form collecting high-risk financial or identity fields.",
					Metadata: map[string]any{"kinds": kinds, "labels": f.MatchedFieldLabels, "action": f.Action},
				})
			} else if !addedPassword && f.HasPasswordField {
				addedPassword = true
				indicators = append(indicators, store.Indicator{
					Code:     "PASSWORD_FORM_NON_OFFICIAL",
					Category: "sandbox",
					Severity: "high",
					Points:   25,
					Title:    "Password login form on unverified domain",
					Detail:   "Page prompts for a password on a domain not matching an official Malaysian brand.",
					Metadata: map[string]any{"labels": f.MatchedFieldLabels, "action": f.Action},
				})
			}

			if !addedCrossOrigin && f.CrossOrigin && (f.HasPasswordField || f.HasOTPOrTACField || f.HasMyKadField || f.HasCardField || f.HasPINField) {
				addedCrossOrigin = true
				indicators = append(indicators, store.Indicator{
					Code:     "CROSS_ORIGIN_CREDENTIAL_POST",
					Category: "sandbox",
					Severity: "high",
					Points:   20,
					Title:    "Form submits credentials to a different third-party domain",
					Detail:   fmt.Sprintf("Credential form action points cross-origin to %s.", f.Action),
					Metadata: map[string]any{"action": f.Action},
				})
			}
		}

		// 3. Rendered page title / DOM brand impersonation on non-official domain
		domText := strings.TrimSpace(sb.PageTitle + " " + sb.DetectedTextBrand)
		if b := MatchBrandInText(domText, brands); b != nil {
			matchedBrand = b
			indicators = append(indicators, store.Indicator{
				Code:     "SANDBOX_DOM_BRAND_IMPERSONATION",
				Category: "sandbox",
				Severity: "high",
				Points:   25,
				Title:    fmt.Sprintf("Rendered page impersonates %s on non-official domain", b.Name),
				Detail:   fmt.Sprintf("Page title/content (%q) references %s while hosted outside official domains.", sb.PageTitle, b.Name),
				Metadata: map[string]any{"brand": b.Name, "pageTitle": sb.PageTitle},
			})
		}
	}

	return indicators, matchedBrand
}

// ComputeScore executes the deterministic 0-100 scoring rubric with category caps,
// official-domain safeguards, and critical malware/phishing severity floors.
func ComputeScore(in ScoreInput) ScoreOutput {
	out := ScoreOutput{
		Indicators: make([]store.Indicator, 0, len(in.Indicators)+4),
	}

	if in.SSRFBlocked {
		out.RiskScore = 100
		out.Verdict = "blocked_ssrf"
		out.Indicators = append(out.Indicators, in.Indicators...)
		return out
	}

	sbIndicators, sbBrand := EvaluateSandbox(in.Sandbox, in.IsOfficialDomain, in.Brands)
	out.SandboxMatchedBrand = sbBrand

	all := make([]store.Indicator, 0, len(in.Indicators)+len(sbIndicators))
	all = append(all, in.Indicators...)
	all = append(all, sbIndicators...)

	// Deduplicate by indicator Code while preserving order.
	seen := make(map[string]struct{}, len(all))
	deduped := make([]store.Indicator, 0, len(all))
	for _, ind := range all {
		if _, ok := seen[ind.Code]; ok {
			continue
		}
		seen[ind.Code] = struct{}{}
		deduped = append(deduped, ind)
	}

	// Track key triggers for floors & safeguards.
	hasForcedExec := false
	hasSensitiveForm := false
	hasCrossOriginForm := false
	hasBrandImpersonation := in.HasBrandSignal || sbBrand != nil

	for _, ind := range deduped {
		switch ind.Code {
		case "FORCED_EXECUTABLE_DOWNLOAD", "HTTP_EXECUTABLE_RESPONSE", "DIRECT_EXECUTABLE_URL":
			hasForcedExec = true
		case "SENSITIVE_CREDENTIAL_HARVEST_FORM":
			hasSensitiveForm = true
		case "CROSS_ORIGIN_CREDENTIAL_POST":
			hasCrossOriginForm = true
		case "BRAND_TYPOSQUAT", "BRAND_HOMOGLYPH_IDN", "BRAND_KEYWORD_IN_DOMAIN",
			"BRAND_IN_SUBDOMAIN_OR_PATH", "BRAND_TOKEN_IN_HOST", "SANDBOX_DOM_BRAND_IMPERSONATION":
			hasBrandImpersonation = true
		}
	}

	// Official domain safeguard: suppress brand/lure penalties when final destination is an
	// official allowlisted domain with valid TLS and no malware or cross-origin credential harvest.
	officialClean := in.IsOfficialDomain && in.TLSValid && !hasForcedExec && !hasCrossOriginForm
	if officialClean && in.ShortenerUsed {
		deduped = append(deduped, store.Indicator{
			Code:     "SHORTENER_TO_OFFICIAL_DOMAIN",
			Category: "redirect",
			Severity: "info",
			Points:   -10,
			Title:    "Shortened link resolves to verified official domain",
			Detail:   "Redirect chain ended cleanly on an official allowlisted domain with valid TLS.",
		})
	}

	// Sum points per bucket with deterministic caps.
	var (
		brandLexicalPts int // cap 45
		redirectPts     int // cap 25
		netTLSRDAPPts   int // cap 30
		sandboxPts      int // cap 60
	)

	for _, ind := range deduped {
		pts := ind.Points
		if officialClean && (ind.Category == "brand" || ind.Category == "content" || ind.Code == "HIGH_ABUSE_TLD_WITH_LURE") {
			continue
		}
		switch ind.Category {
		case "brand", "lexical", "content":
			brandLexicalPts += pts
		case "redirect":
			redirectPts += pts
		case "network", "tls", "rdap":
			netTLSRDAPPts += pts
		case "sandbox":
			sandboxPts += pts
		}
	}

	brandLexicalPts = clamp(brandLexicalPts, 0, 45)
	redirectPts = clamp(redirectPts, 0, 25)
	netTLSRDAPPts = clamp(netTLSRDAPPts, 0, 30)
	sandboxPts = clamp(sandboxPts, 0, 60)

	total := brandLexicalPts + redirectPts + netTLSRDAPPts + sandboxPts

	// Apply critical floors
	if hasForcedExec {
		if hasBrandImpersonation || in.HasLureSignal {
			if total < 90 {
				total = 90
			}
		} else if total < 75 {
			total = 75
		}
	}
	if hasSensitiveForm && (hasBrandImpersonation || in.HasLureSignal) && total < 75 {
		total = 75
	}
	if officialClean && total > 15 {
		total = 15
	}

	total = clamp(total, 0, 100)

	out.RiskScore = total
	out.Verdict = VerdictForScore(total)
	out.Indicators = deduped
	return out
}

func VerdictForScore(score int) string {
	switch {
	case score >= 85:
		return "malicious"
	case score >= 65:
		return "high_risk"
	case score >= 40:
		return "suspicious"
	case score >= 20:
		return "low_risk"
	default:
		return "safe"
	}
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
