package analyze

import (
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"github.com/harithzull/lickorclick/api/internal/store"
)

type BrandMatchResult struct {
	MatchedBrand     *store.Brand
	IsOfficialDomain bool
	MatchType        string // "official", "typosquat", "homoglyph", "subdomain_or_path", "alias"
	Distance         int
	Indicators       []store.Indicator
}

// DefaultBrands mirrors 002_seed_brands.sql so analysis works cleanly in unit tests or cold starts.
func DefaultBrands() []store.Brand {
	return []store.Brand{
		{ID: 1, Slug: "maybank2u", Name: "Maybank2u", Category: "bank", OfficialDomains: []string{"maybank2u.com.my", "maybank.com.my", "maybank.com"}, Keywords: []string{"maybank2u", "maybank", "m2u", "mae"}, Aliases: []string{"maybank2u-my", "m2u-secure", "maybank-mae"}},
		{ID: 2, Slug: "cimb-clicks", Name: "CIMB Clicks", Category: "bank", OfficialDomains: []string{"cimbclicks.com.my", "cimb.com.my", "cimb.com"}, Keywords: []string{"cimbclicks", "cimb", "octocimb"}, Aliases: []string{"cimb-clicks", "cimb-octo", "cimbmy"}},
		{ID: 3, Slug: "rhb", Name: "RHB Bank", Category: "bank", OfficialDomains: []string{"rhbgroup.com", "rhb.com.my"}, Keywords: []string{"rhbgroup", "rhbbank", "rhbnow"}, Aliases: []string{"rhb-online", "rhb-my"}},
		{ID: 4, Slug: "public-bank", Name: "Public Bank", Category: "bank", OfficialDomains: []string{"pbebank.com", "publicbank.com.my"}, Keywords: []string{"pbebank", "publicbank", "pbe"}, Aliases: []string{"pbe-bank", "public-bank"}},
		{ID: 5, Slug: "hong-leong", Name: "Hong Leong Bank", Category: "bank", OfficialDomains: []string{"hongleongconnect.my", "hlb.com.my"}, Keywords: []string{"hongleongconnect", "hongleong", "hlbconnect"}, Aliases: []string{"hlb-connect", "hong-leong"}},
		{ID: 6, Slug: "ocbc", Name: "OCBC Bank", Category: "bank", OfficialDomains: []string{"ocbc.com.my", "ocbc.com"}, Keywords: []string{"ocbc", "ocbcbank", "ocbcmy"}, Aliases: []string{"ocbc-online", "ocbc-my"}},
		{ID: 7, Slug: "touchngo", Name: "Touch 'n Go", Category: "ewallet", OfficialDomains: []string{"touchngo.com.my", "tngdigital.com.my"}, Keywords: []string{"touchngo", "tngdigital", "tngewallet", "tng"}, Aliases: []string{"tng-ewallet", "touch-n-go", "emadani-tng"}},
		{ID: 8, Slug: "poslaju", Name: "PosLaju", Category: "courier", OfficialDomains: []string{"pos.com.my", "poslaju.com.my", "tracking.pos.com.my"}, Keywords: []string{"poslaju", "posmalaysia", "pos-laju"}, Aliases: []string{"poslaju-track", "poslaju-my", "pos-parcel"}},
		{ID: 9, Slug: "jnt", Name: "J&T Express", Category: "courier", OfficialDomains: []string{"jtexpress.my", "jtexpress.com"}, Keywords: []string{"jtexpress", "jntexpress", "jnt"}, Aliases: []string{"jt-express", "jnt-my", "jnt-parcel"}},
		{ID: 10, Slug: "shopee", Name: "Shopee", Category: "ecommerce", OfficialDomains: []string{"shopee.com.my", "shopee.my", "shopeepay.com.my"}, Keywords: []string{"shopee", "shopeepay", "shopeemy"}, Aliases: []string{"shopee-my", "shopee-reward", "shopee-claim"}},
		{ID: 11, Slug: "lazada", Name: "Lazada", Category: "ecommerce", OfficialDomains: []string{"lazada.com.my", "lazada.com"}, Keywords: []string{"lazada", "lazadamy", "lazwallet"}, Aliases: []string{"lazada-my", "lazada-reward"}},
		{ID: 12, Slug: "lhdn", Name: "LHDN (HASiL)", Category: "gov", OfficialDomains: []string{"hasil.gov.my", "mytax.hasil.gov.my", "bantuantunai.hasil.gov.my"}, Keywords: []string{"lhdn", "lhdnm", "hasil", "mytax", "bantuantunai"}, Aliases: []string{"lhdn-gov", "hasil-my", "str-hasil", "refund-lhdn"}},
		{ID: 13, Slug: "jpj", Name: "JPJ Malaysia", Category: "gov", OfficialDomains: []string{"jpj.gov.my", "myjpj.jpj.gov.my"}, Keywords: []string{"jpj", "myjpj", "mysikap"}, Aliases: []string{"jpj-gov", "saman-jpj", "lesen-jpj"}},
		{ID: 14, Slug: "mcmc", Name: "MCMC (SKMM)", Category: "gov", OfficialDomains: []string{"mcmc.gov.my", "skmm.gov.my"}, Keywords: []string{"mcmc", "skmm"}, Aliases: []string{"mcmc-gov", "skmm-my"}},
		{ID: 15, Slug: "pdrm", Name: "PDRM (Polis Diraja Malaysia)", Category: "gov", OfficialDomains: []string{"rmp.gov.my", "mybayar.rmp.gov.my"}, Keywords: []string{"pdrm", "rmp", "mybayar", "semakmule"}, Aliases: []string{"pdrm-gov", "saman-pdrm", "mybayar-saman"}},
	}
}

// AnalyzeBrand checks if rawURL belongs to an official Malaysian brand domain or impersonates one
// via typosquatting, leetspeak, homoglyphs (IDN/punycode), or subdomain/path spoofing.
func AnalyzeBrand(rawURL string, brands []store.Brand) BrandMatchResult {
	res := BrandMatchResult{}
	u, err := url.Parse(rawURL)
	if err != nil {
		return res
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return res
	}
	if len(brands) == 0 {
		brands = DefaultBrands()
	}

	// 1. Check exact / verified subdomain match against official brand domains first.
	for i := range brands {
		b := &brands[i]
		for _, official := range b.OfficialDomains {
			off := strings.ToLower(official)
			if host == off || strings.HasSuffix(host, "."+off) {
				res.MatchedBrand = b
				res.IsOfficialDomain = true
				res.MatchType = "official"
				res.Indicators = append(res.Indicators, store.Indicator{
					Code:     "OFFICIAL_BRAND_DOMAIN",
					Category: "brand",
					Severity: "info",
					Points:   0,
					Title:    fmt.Sprintf("Verified official %s domain", b.Name),
					Detail:   fmt.Sprintf("Host %s matches official domain %s.", host, off),
					Metadata: map[string]any{"brand": b.Name, "officialDomain": off},
				})
				return res
			}
		}
	}

	// Convert punycode to Unicode to detect confusable/homoglyph attacks (e.g. Cyrillic 'а' in mаybank2u.com).
	unicodeHost, _ := idna.ToUnicode(host)
	isPunycode := strings.Contains(host, "xn--")
	skeletonHost := normalizeConfusables(unicodeHost)

	eTLDPlusOne, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		eTLDPlusOne = host
	}
	regLabel := registrableLabel(eTLDPlusOne)
	skeletonRegLabel := normalizeConfusables(registrableLabel(unicodeHost))
	if regUni, err := publicsuffix.EffectiveTLDPlusOne(unicodeHost); err == nil {
		skeletonRegLabel = normalizeConfusables(registrableLabel(regUni))
	}

	subdomainPart := strings.TrimSuffix(host, eTLDPlusOne)
	subdomainPart = strings.TrimSuffix(subdomainPart, ".")
	pathLower := strings.ToLower(u.Path)

	// 2. Check for typosquatting / homoglyph / leetspeak against official domain labels and brand keywords.
	for i := range brands {
		b := &brands[i]
		for _, official := range b.OfficialDomains {
			offLabel := registrableLabel(official)
			if len(offLabel) < 4 {
				continue
			}

			// Exact match after confusable/leetspeak folding on a non-official domain!
			if skeletonRegLabel == offLabel || normalizeLeetspeak(regLabel) == offLabel {
				matchType := "typosquat"
				code := "BRAND_TYPOSQUAT"
				title := fmt.Sprintf("Lookalike domain impersonating %s", b.Name)
				detail := fmt.Sprintf("Domain %s mimics official %s domain (%s).", host, b.Name, official)
				if isPunycode {
					matchType = "homoglyph"
					code = "BRAND_HOMOGLYPH_IDN"
					title = fmt.Sprintf("IDN homoglyph attack impersonating %s", b.Name)
					detail = fmt.Sprintf("Punycode domain %s (%s) visually spoofs %s.", host, unicodeHost, official)
				}
				res.MatchedBrand = b
				res.MatchType = matchType
				res.Distance = 0
				res.Indicators = append(res.Indicators, store.Indicator{
					Code:     code,
					Category: "brand",
					Severity: "high",
					Points:   35,
					Title:    title,
					Detail:   detail,
					Metadata: map[string]any{"brand": b.Name, "officialDomain": official, "unicodeHost": unicodeHost},
				})
				return res
			}

			// Levenshtein distance check (<= 1 for len 4-6, <= 2 for len >= 7)
			maxDist := 2
			if len(offLabel) <= 6 {
				maxDist = 1
			}
			dist := levenshtein(normalizeLeetspeak(skeletonRegLabel), offLabel)
			if dist > 0 && dist <= maxDist {
				matchType := "typosquat"
				code := "BRAND_TYPOSQUAT"
				title := fmt.Sprintf("Typosquatted domain targeting %s", b.Name)
				detail := fmt.Sprintf("Domain label %q is edit-distance %d from official %s domain %q.", regLabel, dist, b.Name, offLabel)
				if isPunycode {
					matchType = "homoglyph"
					code = "BRAND_HOMOGLYPH_IDN"
					title = fmt.Sprintf("IDN homoglyph attack impersonating %s", b.Name)
					detail = fmt.Sprintf("Punycode domain %s (%s) visually spoofs %s.", host, unicodeHost, official)
				}
				res.MatchedBrand = b
				res.MatchType = matchType
				res.Distance = dist
				res.Indicators = append(res.Indicators, store.Indicator{
					Code:     code,
					Category: "brand",
					Severity: "high",
					Points:   35,
					Title:    title,
					Detail:   detail,
					Metadata: map[string]any{"brand": b.Name, "officialDomain": official, "distance": dist, "unicodeHost": unicodeHost},
				})
				return res
			}
		}

		// Keyword/alias contained inside registrable domain label (e.g. maybank2u-verify.xyz, poslaju-parcel.top)
		for _, kw := range append(b.Keywords, b.Aliases...) {
			k := strings.ToLower(kw)
			if len(k) < 4 {
				continue
			}
			if strings.Contains(skeletonRegLabel, k) || strings.Contains(normalizeLeetspeak(skeletonRegLabel), k) {
				res.MatchedBrand = b
				res.MatchType = "typosquat"
				res.Indicators = append(res.Indicators, store.Indicator{
					Code:     "BRAND_KEYWORD_IN_DOMAIN",
					Category: "brand",
					Severity: "high",
					Points:   35,
					Title:    fmt.Sprintf("Unofficial domain containing %s brand keyword", b.Name),
					Detail:   fmt.Sprintf("Domain %s uses brand keyword %q on a non-official host.", host, k),
					Metadata: map[string]any{"brand": b.Name, "keyword": k},
				})
				return res
			}
		}
	}

	// 3. Check brand name placed in subdomain or URL path of unrelated domain (e.g. maybank2u.login-verify.xyz or evil.com/poslaju/track)
	for i := range brands {
		b := &brands[i]
		for _, kw := range append(b.Keywords, b.Aliases...) {
			k := strings.ToLower(kw)
			if len(k) < 4 {
				continue
			}
			inSub := subdomainPart != "" && (strings.Contains(subdomainPart, k) || strings.Contains(normalizeConfusables(subdomainPart), k))
			inPath := strings.Contains(pathLower, "/"+k) || strings.Contains(pathLower, k+"-") || strings.Contains(pathLower, k+".php")
			if inSub || inPath {
				location := "URL path"
				if inSub {
					location = "subdomain"
				}
				res.MatchedBrand = b
				res.MatchType = "subdomain_or_path"
				res.Indicators = append(res.Indicators, store.Indicator{
					Code:     "BRAND_IN_SUBDOMAIN_OR_PATH",
					Category: "brand",
					Severity: "high",
					Points:   30,
					Title:    fmt.Sprintf("%s brand spoofed in %s", b.Name, location),
					Detail:   fmt.Sprintf("Keyword %q appears in the %s of unrelated domain %s.", k, location, eTLDPlusOne),
					Metadata: map[string]any{"brand": b.Name, "keyword": k, "location": location},
				})
				return res
			}
		}
	}

	// Also check short high-value Malaysian brand tokens (tng, jpj, jnt, rhb, pbe, m2u) when paired with hyphen/scam context in host
	shortTokens := map[string]string{
		"tng": "touchngo",
		"jpj": "jpj",
		"jnt": "jnt",
		"rhb": "rhb",
		"pbe": "public-bank",
		"m2u": "maybank2u",
	}
	hostTokens := splitDomainTokens(skeletonHost)
	for tok, slug := range shortTokens {
		if containsToken(hostTokens, tok) {
			for i := range brands {
				if brands[i].Slug == slug {
					res.MatchedBrand = &brands[i]
					res.MatchType = "alias"
					res.Indicators = append(res.Indicators, store.Indicator{
						Code:     "BRAND_TOKEN_IN_HOST",
						Category: "brand",
						Severity: "high",
						Points:   30,
						Title:    fmt.Sprintf("Unofficial host using %s identifier (%s)", brands[i].Name, tok),
						Detail:   fmt.Sprintf("Host %s contains brand token %q outside official domains.", host, tok),
						Metadata: map[string]any{"brand": brands[i].Name, "token": tok},
					})
					return res
				}
			}
		}
	}

	return res
}

// MatchBrandInText checks if a page title or visible content mentions a watchlist Malaysian brand.
func MatchBrandInText(text string, brands []store.Brand) *store.Brand {
	lower := strings.ToLower(text)
	if lower == "" {
		return nil
	}
	if len(brands) == 0 {
		brands = DefaultBrands()
	}
	for i := range brands {
		b := &brands[i]
		if strings.Contains(lower, strings.ToLower(b.Name)) {
			return b
		}
		for _, kw := range b.Keywords {
			if len(kw) >= 4 && strings.Contains(lower, strings.ToLower(kw)) {
				return b
			}
		}
	}
	return nil
}

func registrableLabel(domain string) string {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	parts := strings.Split(domain, ".")
	if len(parts) == 0 {
		return domain
	}
	return parts[0]
}

func normalizeConfusables(s string) string {
	// Common Cyrillic / Greek / Latin lookalikes used in IDN phishing.
	replacer := strings.NewReplacer(
		"\u0430", "a", // Cyrillic а
		"\u0435", "e", // Cyrillic е
		"\u043e", "o", // Cyrillic о
		"\u0440", "p", // Cyrillic р
		"\u0441", "c", // Cyrillic с
		"\u0443", "y", // Cyrillic у
		"\u0445", "x", // Cyrillic х
		"\u0456", "i", // Cyrillic і
		"\u0458", "j", // Cyrillic ј
		"\u04bb", "h", // Cyrillic һ
		"\u0501", "d", // Cyrillic ԁ
		"\u03b1", "a", // Greek α
		"\u03bf", "o", // Greek ο
		"\u03c1", "p", // Greek ρ
		"\u0131", "i", // Latin dotless ı
	)
	return replacer.Replace(strings.ToLower(s))
}

func normalizeLeetspeak(s string) string {
	replacer := strings.NewReplacer(
		"0", "o",
		"1", "i",
		"3", "e",
		"4", "a",
		"5", "s",
		"7", "t",
		"8", "b",
		"@", "a",
		"$", "s",
	)
	return replacer.Replace(strings.ToLower(s))
}

func splitDomainTokens(host string) []string {
	f := func(r rune) bool {
		return r == '.' || r == '-' || r == '_' || r == '/'
	}
	return strings.FieldsFunc(host, f)
}

func containsToken(tokens []string, target string) bool {
	for _, t := range tokens {
		if t == target {
			return true
		}
	}
	return false
}

func levenshtein(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			curr[j] = minInt(
				prev[j]+1,
				curr[j-1]+1,
				prev[j-1]+cost,
			)
		}
		prev, curr = curr, prev
	}
	return prev[lb]
}

func minInt(a, b, c int) int {
	m := a
	if b < m {
		m = b
	}
	if c < m {
		m = c
	}
	return m
}
