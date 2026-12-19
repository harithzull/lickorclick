package extract

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	ErrNoURLFound = errors.New("no valid URL found in input")

	fullURLRegex   = regexp.MustCompile(`(?i)\b(?:h(?:tt|xx)ps?://)[^\s<>"{}|\\^\[\]` + "`" + `]+`)
	bareDomainRe   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com\.my|gov\.my|edu\.my|org\.my|net\.my|my|com|net|org|xyz|top|click|icu|vip|shop|buzz|cc|tk|ml|ga|cf|info|biz|online|site|live|app|io|co|me|ly|gl|gg|to|id|sg|link|pro|club|fun|store|pages\.dev|vercel\.app|workers\.dev|ngrok-free\.app|trycloudflare\.com)(?:/[^\s<>"{}|\\^\[\]` + "`" + `]*)?`)
	trailingTrimRe = regexp.MustCompile(`[),.;:!?'"\]>]+$`)
)

type ExtractionResult struct {
	InputType      string   // "url" or "message"
	RawURL         string
	NormalizedURL  string
	URLHash        string
	AllURLs        []string
	LureCategories []string
	LureMatches    []string
	LanguageHint   string // "ms", "en", or "mixed"
}

type lurePattern struct {
	Category string
	Label    string
	Lang     string
	Keywords []string
}

var scamLurePatterns = []lurePattern{
	{
		Category: "banking_suspend",
		Label:    "Bank account suspension / verification lure",
		Lang:     "mixed",
		Keywords: []string{
			"akaun digantung", "akaun anda telah disekat", "akaun akan disekat",
			"akaun dibekukan", "pengesahan akaun", "kemaskini akaun",
			"kemas kini akaun", "account suspended", "account locked",
			"verify your account", "unusual activity", "unauthorized transaction",
			"transaksi mencurigakan", "sahkan identiti", "maybank2u", "cimb clicks",
		},
	},
	{
		Category: "tac_otp_urgency",
		Label:    "TAC / OTP / PIN urgency lure",
		Lang:     "mixed",
		Keywords: []string{
			"nombor tac", "kod tac", "kemaskini tac", "sahkan tac", "kod otp",
			"share otp", "enter tac", "verify otp", "update pin", "atm pin",
			"segera dalam 24 jam", "tindakan segera", "urgent action required",
			"within 24 hours", "immediately",
		},
	},
	{
		Category: "courier_parcel",
		Label:    "Courier / parcel delivery fee scam lure",
		Lang:     "mixed",
		Keywords: []string{
			"bungkusan anda tertahan", "parcel tertahan", "poslaju", "j&t",
			"penghantaran gagal", "alamat tidak lengkap", "bayaran kastam",
			"customs fee", "delivery failed", "incomplete address",
			"parcel on hold", "reschedule delivery", "bayar rm",
		},
	},
	{
		Category: "gov_enforcement",
		Label:    "Government / PDRM / JPJ / LHDN enforcement lure",
		Lang:     "mixed",
		Keywords: []string{
			"saman pdrm", "saman jpj", "saman trafik", "waran tangkap",
			"mahkamah", "tunggakan cukai", "bayaran balik cukai", "lhdn",
			"hasil.gov", "mcmc", "skmm", "blacklist", "senarai hitam",
			"unpaid summons", "tax refund",
		},
	},
	{
		Category: "gov_aid_reward",
		Label:    "Government aid / eMadani / STR / prize claim lure",
		Lang:     "mixed",
		Keywords: []string{
			"bantuan tunai", "tuntutan str", "emadani", "e-madani", "bantuan sara",
			"mykasih", "tuntut sekarang", "tebus rm", "tahniah anda menang",
			"cabutan bertuah", "claim reward", "free rm", "cash reward",
			"tng ewallet", "touch n go",
		},
	},
	{
		Category: "apk_malware_lure",
		Label:    "Malicious APK / fake invitation / cleaning service lure",
		Lang:     "mixed",
		Keywords: []string{
			"jemputan kahwin", "kad kahwin", "wedding invitation", "muat turun aplikasi",
			"download app", "install apk", ".apk", "servis cuci rumah", "maid service",
		},
	},
}

// Extract analyzes raw user input (either a single URL or a full Malay/English message),
// extracts and normalizes URLs, and detects scam lure patterns.
func Extract(rawInput string) (*ExtractionResult, error) {
	trimmed := strings.TrimSpace(rawInput)
	if trimmed == "" {
		return nil, ErrNoURLFound
	}

	// Refang common defanged notations used when sharing suspicious links.
	refanged := refang(trimmed)

	var found []string
	seen := make(map[string]struct{})

	for _, match := range fullURLRegex.FindAllString(refanged, -1) {
		cleaned := cleanCandidate(match)
		if cleaned == "" {
			continue
		}
		if _, ok := seen[cleaned]; !ok {
			seen[cleaned] = struct{}{}
			found = append(found, cleaned)
		}
	}

	if len(found) == 0 {
		for _, match := range bareDomainRe.FindAllString(refanged, -1) {
			cleaned := cleanCandidate(match)
			if cleaned == "" {
				continue
			}
			withScheme := "https://" + cleaned
			if _, ok := seen[withScheme]; !ok {
				seen[withScheme] = struct{}{}
				found = append(found, withScheme)
			}
		}
	}

	if len(found) == 0 {
		return nil, ErrNoURLFound
	}

	primaryRaw := found[0]
	normalized, err := NormalizeURL(primaryRaw)
	if err != nil {
		return nil, err
	}

	inputType := "url"
	if strings.ContainsAny(trimmed, " \t\r\n") && len(trimmed) > len(primaryRaw)+5 {
		inputType = "message"
	}

	lureCats, lureMatches, langHint := DetectLures(trimmed)

	return &ExtractionResult{
		InputType:      inputType,
		RawURL:         primaryRaw,
		NormalizedURL:  normalized,
		URLHash:        HashURL(normalized),
		AllURLs:        found,
		LureCategories: lureCats,
		LureMatches:    lureMatches,
		LanguageHint:   langHint,
	}, nil
}

// NormalizeURL canonicalizes scheme, lowercase host, strips default ports and fragments.
func NormalizeURL(raw string) (string, error) {
	cleaned := refang(strings.TrimSpace(raw))
	if !strings.Contains(cleaned, "://") {
		cleaned = "https://" + cleaned
	}
	u, err := url.Parse(cleaned)
	if err != nil {
		return "", err
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme == "hxxp" {
		u.Scheme = "http"
	} else if u.Scheme == "hxxps" {
		u.Scheme = "https"
	}
	if u.Host == "" {
		return "", ErrNoURLFound
	}

	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		if strings.Contains(host, ":") {
			u.Host = "[" + host + "]:" + port
		} else {
			u.Host = host + ":" + port
		}
	} else {
		if strings.Contains(host, ":") {
			u.Host = "[" + host + "]"
		} else {
			u.Host = host
		}
	}

	if u.Path == "" {
		u.Path = "/"
	}
	u.Fragment = ""

	return u.String(), nil
}

// HashURL returns the SHA-256 hex digest of a normalized URL.
func HashURL(normalizedURL string) string {
	sum := sha256.Sum256([]byte(normalizedURL))
	return hex.EncodeToString(sum[:])
}

// RedactURL strips credentials and replaces all query parameter values with [redacted]
// so personal tokens, phone numbers, or emails never leak to the public threat feed.
func RedactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.User = nil
	u.Fragment = ""

	if u.RawQuery != "" {
		q := u.Query()
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, url.QueryEscape(k)+"=[redacted]")
		}
		u.RawQuery = strings.Join(parts, "&")
	}

	return u.String()
}

// DetectLures inspects Malay and English message text for common Malaysian scam patterns.
func DetectLures(text string) (categories []string, matches []string, langHint string) {
	lower := strings.ToLower(text)
	catSeen := make(map[string]struct{})
	matchSeen := make(map[string]struct{})

	msHits := 0
	enHits := 0
	msMarkers := []string{"akaun", "sila", "anda", "segera", "bungkusan", "saman", "tuntutan", "kemaskini", "bantuan", "kahwin", "muat turun"}
	enMarkers := []string{"account", "please", "verify", "suspended", "parcel", "delivery", "urgent", "claim", "click", "login"}
	for _, w := range msMarkers {
		if strings.Contains(lower, w) {
			msHits++
		}
	}
	for _, w := range enMarkers {
		if strings.Contains(lower, w) {
			enHits++
		}
	}

	switch {
	case msHits > 0 && enHits > 0:
		langHint = "mixed"
	case msHits > 0:
		langHint = "ms"
	default:
		langHint = "en"
	}

	for _, pat := range scamLurePatterns {
		for _, kw := range pat.Keywords {
			if strings.Contains(lower, kw) {
				if _, ok := catSeen[pat.Category]; !ok {
					catSeen[pat.Category] = struct{}{}
					categories = append(categories, pat.Category)
				}
				if _, ok := matchSeen[kw]; !ok {
					matchSeen[kw] = struct{}{}
					matches = append(matches, kw)
				}
			}
		}
	}

	sort.Strings(categories)
	sort.Strings(matches)
	return categories, matches, langHint
}

func refang(s string) string {
	r := strings.NewReplacer(
		"hxxps://", "https://",
		"hxxp://", "http://",
		"HXXPS://", "https://",
		"HXXP://", "http://",
		"[.]", ".",
		"(.)", ".",
		"[dot]", ".",
	)
	return r.Replace(s)
}

func cleanCandidate(s string) string {
	s = strings.TrimSpace(s)
	s = trailingTrimRe.ReplaceAllString(s, "")
	return s
}
