package analyze

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/harithzull/lickorclick/api/internal/store"
)

var knownShorteners = map[string]struct{}{
	"bit.ly":       {},
	"tinyurl.com":  {},
	"t.co":         {},
	"cutt.ly":      {},
	"rb.gy":        {},
	"is.gd":        {},
	"v.gd":         {},
	"s.id":         {},
	"shorturl.at":  {},
	"rebrand.ly":   {},
	"ow.ly":        {},
	"buff.ly":      {},
	"tiny.cc":      {},
	"bl.ink":       {},
	"lnkd.in":      {},
	"wa.me":        {},
	"shrtco.de":    {},
	"goo.gl":       {},
	"short.gy":     {},
}

var highAbuseTLDs = map[string]struct{}{
	".xyz":   {},
	".top":   {},
	".click": {},
	".icu":   {},
	".vip":   {},
	".shop":  {},
	".buzz":  {},
	".cc":    {},
	".tk":    {},
	".ml":    {},
	".ga":    {},
	".cf":    {},
	".gq":    {},
	".work":  {},
	".rest":  {},
	".live":  {},
	".cfd":   {},
	".sbs":   {},
}

var ephemeralHostSuffixes = []string{
	".ngrok-free.app",
	".ngrok.io",
	".trycloudflare.com",
	".workers.dev",
	".pages.dev",
	".vercel.app",
	".netlify.app",
	".firebaseapp.com",
	".web.app",
	".duckdns.org",
	".serveo.net",
	".loca.lt",
	".github.io",
	".blogspot.com",
}

var authLureKeywords = []string{
	"login", "signin", "verify", "secure", "update", "account", "bank",
	"tac", "otp", "wallet", "parcel", "track", "saman", "bantuan",
	"claim", "refund", "semak", "kemaskini", "akaun", "pay", "confirm",
}

var dangerousExtensions = []string{
	".apk", ".exe", ".msi", ".scr", ".dmg", ".bat", ".cmd", ".ps1",
}

func IsShortenerHost(host string) bool {
	h := strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(host, "."), "www."))
	_, ok := knownShorteners[h]
	return ok
}

func IsEphemeralHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, suf := range ephemeralHostSuffixes {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

// AnalyzeLexical evaluates URL structure, TLD risk, obfuscation, direct executable links, and scam lure context.
func AnalyzeLexical(rawURL string, lureCategories []string, hasBrandSignal bool) []store.Indicator {
	var indicators []store.Indicator
	u, err := url.Parse(rawURL)
	if err != nil {
		return indicators
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	fullLower := strings.ToLower(rawURL)

	// 1. Raw IP address host
	if _, err := netip.ParseAddr(host); err == nil {
		indicators = append(indicators, store.Indicator{
			Code:     "RAW_IP_HOST",
			Category: "lexical",
			Severity: "medium",
			Points:   15,
			Title:    "URL uses a raw IP address instead of a domain",
			Detail:   fmt.Sprintf("Legitimate Malaysian banks and agencies do not host public portals on bare IP addresses (%s).", host),
		})
	}

	// 2. @ userinfo trick (e.g. https://maybank2u.com.my@evil.xyz)
	if u.User != nil {
		indicators = append(indicators, store.Indicator{
			Code:     "URL_USERINFO_OBFUSCATION",
			Category: "lexical",
			Severity: "high",
			Points:   15,
			Title:    "URL contains embedded '@' credentials/spoofing trick",
			Detail:   "Attackers use '@' in URLs to make a malicious destination look like a trusted domain before the '@' symbol.",
		})
	}

	// 3. Excessive subdomains (>= 4 labels)
	labels := strings.Split(host, ".")
	if len(labels) >= 5 {
		indicators = append(indicators, store.Indicator{
			Code:     "EXCESSIVE_SUBDOMAINS",
			Category: "lexical",
			Severity: "medium",
			Points:   15,
			Title:    "Excessive subdomain nesting",
			Detail:   fmt.Sprintf("Host %s contains %d domain labels, commonly used to hide the true registrable domain.", host, len(labels)),
		})
	}

	// 4. High-abuse TLD combined with lure/auth keywords or brand signal
	for tld := range highAbuseTLDs {
		if strings.HasSuffix(host, tld) {
			hasAuthKw := hasBrandSignal || len(lureCategories) > 0
			if !hasAuthKw {
				for _, kw := range authLureKeywords {
					if strings.Contains(fullLower, kw) {
						hasAuthKw = true
						break
					}
				}
			}
			if hasAuthKw {
				indicators = append(indicators, store.Indicator{
					Code:     "HIGH_ABUSE_TLD_WITH_LURE",
					Category: "lexical",
					Severity: "medium",
					Points:   12,
					Title:    fmt.Sprintf("High-abuse TLD (%s) paired with phishing keywords", tld),
					Detail:   fmt.Sprintf("Domain %s uses frequently abused TLD %s alongside account, payment, or delivery lures.", host, tld),
				})
			}
			break
		}
	}

	// 5. Ephemeral tunnel / free hosting serving a brand or scam lure
	if IsEphemeralHost(host) && (hasBrandSignal || len(lureCategories) > 0) {
		indicators = append(indicators, store.Indicator{
			Code:     "EPHEMERAL_HOST_WITH_LURE",
			Category: "network",
			Severity: "high",
			Points:   15,
			Title:    "Free/ephemeral tunnel or hosting used for brand/lure page",
			Detail:   fmt.Sprintf("Host %s runs on ephemeral/free infrastructure alongside brand or scam lure indicators.", host),
		})
	}

	// 6. Direct executable/APK link in URL path
	pathLower := strings.ToLower(u.Path)
	for _, ext := range dangerousExtensions {
		if strings.HasSuffix(pathLower, ext) {
			indicators = append(indicators, store.Indicator{
				Code:     "DIRECT_EXECUTABLE_URL",
				Category: "lexical",
				Severity: "critical",
				Points:   40,
				Title:    fmt.Sprintf("URL links directly to an executable file (%s)", ext),
				Detail:   fmt.Sprintf("Path %s points directly to an %s installer, a primary Malaysian banking-malware vector.", u.Path, ext),
			})
			break
		}
	}

	// 7. Scam lure text in submitted message
	if len(lureCategories) > 0 {
		indicators = append(indicators, store.Indicator{
			Code:     "SCAM_LURE_TEXT",
			Category: "content",
			Severity: "medium",
			Points:   15,
			Title:    "Message contains known Malay/English scam lure phrasing",
			Detail:   fmt.Sprintf("Matched lure categories: %s.", strings.Join(lureCategories, ", ")),
			Metadata: map[string]any{"categories": lureCategories},
		})
	}

	return indicators
}
