package analyze

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/harithzull/lickorclick/api/internal/ssrf"
	"github.com/harithzull/lickorclick/api/internal/store"
)

var metaRefreshRe = regexp.MustCompile(`(?i)<meta[^>]+http-equiv=["']?refresh["']?[^>]+content=["']?\d+\s*;\s*url=([^"'>\s]+)`)

type RedirectResult struct {
	Hops             []store.RedirectHop
	FinalURL         string
	FinalDomain      string
	FinalStatusCode  int
	FinalContentType string
	SSRFBlocked      bool
	SSRFError        string
	DowngradedToHTTP bool
	NonStandardPort  bool
	ShortenerUsed    bool
	Indicators       []store.Indicator
}

// UnwrapRedirects follows HTTP 3xx redirects hop-by-hop while running SSRF validation
// on the initial target AND every redirect hop before dialing.
func UnwrapRedirects(ctx context.Context, guard *ssrf.Guard, startURL string, maxRedirects int, timeout time.Duration) (*RedirectResult, error) {
	if maxRedirects <= 0 {
		maxRedirects = 10
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	res := &RedirectResult{
		FinalURL: startURL,
	}

	transport := &http.Transport{
		DialContext:           guard.SafeDialContext,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Allow inspection of sites with expired/self-signed certs during unwrapping;
			// TLS validity is checked strictly in InspectNetwork.
			InsecureSkipVerify: true, //nolint:gosec // intentional for phishing site inspection; strict TLS check done separately
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	currentURL := startURL
	seenURLs := make(map[string]struct{})
	distinctRegDomains := make(map[string]struct{})
	sawHTTPS := false

	for hopIdx := 0; hopIdx <= maxRedirects; hopIdx++ {
		if _, loop := seenURLs[currentURL]; loop {
			break
		}
		seenURLs[currentURL] = struct{}{}

		parsed, err := url.Parse(currentURL)
		if err != nil {
			return res, fmt.Errorf("invalid URL at hop %d: %w", hopIdx, err)
		}
		host := strings.ToLower(parsed.Hostname())
		res.FinalURL = currentURL
		res.FinalDomain = host

		if strings.EqualFold(parsed.Scheme, "https") {
			sawHTTPS = true
		} else if sawHTTPS && strings.EqualFold(parsed.Scheme, "http") {
			res.DowngradedToHTTP = true
		}

		port := parsed.Port()
		if port != "" && port != "80" && port != "443" {
			res.NonStandardPort = true
		}

		isShort := IsShortenerHost(host)
		if isShort {
			res.ShortenerUsed = true
		}

		if reg, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
			distinctRegDomains[reg] = struct{}{}
		} else if host != "" {
			distinctRegDomains[host] = struct{}{}
		}

		// SSRF validate BEFORE making any network call for this hop.
		ips, ssrfErr := guard.ValidateURL(ctx, currentURL)
		if ssrfErr != nil {
			isSSRF := errors.Is(ssrfErr, ssrf.ErrBlockedHost) ||
				errors.Is(ssrfErr, ssrf.ErrBlockedIP) ||
				errors.Is(ssrfErr, ssrf.ErrInvalidScheme)
			hop := store.RedirectHop{
				HopIndex:    hopIdx,
				URL:         currentURL,
				Domain:      host,
				IsShortener: isShort,
				SSRFBlocked: isSSRF,
			}
			res.Hops = append(res.Hops, hop)
			if isSSRF {
				res.SSRFBlocked = true
				res.SSRFError = ssrfErr.Error()
				res.Indicators = append(res.Indicators, store.Indicator{
					Code:     "SSRF_BLOCKED",
					Category: "ssrf",
					Severity: "critical",
					Points:   100,
					Title:    "Blocked private/internal network target (SSRF protection)",
					Detail:   fmt.Sprintf("Hop %d (%s) was blocked: %s", hopIdx, host, ssrfErr.Error()),
				})
				return res, ssrfErr
			}
			// DNS lookup failure or unreachable host: record and return partial static result.
			return res, ssrfErr
		}

		resolvedIP := ""
		if len(ips) > 0 {
			resolvedIP = ips[0].String()
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, currentURL, nil)
		if err != nil {
			return res, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "ms-MY,ms;q=0.9,en-US;q=0.8,en;q=0.7")

		start := time.Now()
		resp, err := client.Do(req)
		latencyMs := int(time.Since(start).Milliseconds())

		if err != nil {
			// Check if SafeDialContext caught an SSRF DNS rebinding attempt during TCP dial.
			if errors.Is(err, ssrf.ErrBlockedHost) || errors.Is(err, ssrf.ErrBlockedIP) {
				res.SSRFBlocked = true
				res.SSRFError = err.Error()
				res.Hops = append(res.Hops, store.RedirectHop{
					HopIndex:    hopIdx,
					URL:         currentURL,
					Domain:      host,
					ResolvedIP:  resolvedIP,
					IsShortener: isShort,
					SSRFBlocked: true,
					LatencyMs:   latencyMs,
				})
				res.Indicators = append(res.Indicators, store.Indicator{
					Code:     "SSRF_BLOCKED",
					Category: "ssrf",
					Severity: "critical",
					Points:   100,
					Title:    "Blocked private/internal network target during dial (SSRF protection)",
					Detail:   err.Error(),
				})
				return res, err
			}
			res.Hops = append(res.Hops, store.RedirectHop{
				HopIndex:    hopIdx,
				URL:         currentURL,
				Domain:      host,
				ResolvedIP:  resolvedIP,
				IsShortener: isShort,
				LatencyMs:   latencyMs,
			})
			return res, err
		}

		bodySnippet, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		resp.Body.Close()

		location := strings.TrimSpace(resp.Header.Get("Location"))
		hop := store.RedirectHop{
			HopIndex:       hopIdx,
			URL:            currentURL,
			Domain:         host,
			ResolvedIP:     resolvedIP,
			StatusCode:     resp.StatusCode,
			LocationHeader: location,
			IsShortener:    isShort,
			LatencyMs:      latencyMs,
		}
		res.Hops = append(res.Hops, hop)
		res.FinalStatusCode = resp.StatusCode
		res.FinalContentType = resp.Header.Get("Content-Type")

		// Check 3xx redirect
		if resp.StatusCode >= 300 && resp.StatusCode < 400 && location != "" {
			nextRef, err := url.Parse(location)
			if err != nil {
				break
			}
			nextURL := parsed.ResolveReference(nextRef).String()
			currentURL = nextURL
			continue
		}

		// Check HTML <meta http-equiv="refresh"> redirect if 200 OK HTML
		if resp.StatusCode == http.StatusOK && strings.Contains(strings.ToLower(res.FinalContentType), "text/html") {
			if m := metaRefreshRe.FindSubmatch(bodySnippet); len(m) == 2 {
				target := strings.TrimSpace(string(m[1]))
				if nextRef, err := url.Parse(target); err == nil {
					nextURL := parsed.ResolveReference(nextRef).String()
					if nextURL != currentURL {
						currentURL = nextURL
						continue
					}
				}
			}
		}

		// Detect APK/executable Content-Type or Content-Disposition even from HTTP unwrapper
		ctLower := strings.ToLower(res.FinalContentType)
		cdLower := strings.ToLower(resp.Header.Get("Content-Disposition"))
		if strings.Contains(ctLower, "application/vnd.android.package-archive") ||
			strings.Contains(cdLower, ".apk") || strings.Contains(cdLower, ".exe") {
			res.Indicators = append(res.Indicators, store.Indicator{
				Code:     "HTTP_EXECUTABLE_RESPONSE",
				Category: "network",
				Severity: "critical",
				Points:   55,
				Title:    "Server directly serves an executable/APK installer",
				Detail:   fmt.Sprintf("HTTP response returned Content-Type %q / Content-Disposition %q.", res.FinalContentType, resp.Header.Get("Content-Disposition")),
			})
		}

		break
	}

	// Build redirect indicators
	if res.ShortenerUsed {
		res.Indicators = append(res.Indicators, store.Indicator{
			Code:     "URL_SHORTENER_USED",
			Category: "redirect",
			Severity: "low",
			Points:   10,
			Title:    "URL shortener masks destination",
			Detail:   "Link uses a URL shortening service to conceal the final destination host.",
		})
	}
	if len(res.Hops) >= 3 || len(distinctRegDomains) >= 2 && len(res.Hops) >= 2 {
		res.Indicators = append(res.Indicators, store.Indicator{
			Code:     "MULTI_HOP_REDIRECT",
			Category: "redirect",
			Severity: "medium",
			Points:   10,
			Title:    fmt.Sprintf("Multi-hop cross-domain redirect chain (%d hops)", len(res.Hops)),
			Detail:   fmt.Sprintf("URL bounced across %d hops and %d distinct domains before reaching %s.", len(res.Hops), len(distinctRegDomains), res.FinalDomain),
		})
	}
	if res.DowngradedToHTTP {
		res.Indicators = append(res.Indicators, store.Indicator{
			Code:     "HTTPS_DOWNGRADE",
			Category: "redirect",
			Severity: "medium",
			Points:   10,
			Title:    "Redirect downgraded from HTTPS to insecure HTTP",
			Detail:   "Connection started on HTTPS and redirected to unencrypted HTTP.",
		})
	}
	if res.NonStandardPort {
		res.Indicators = append(res.Indicators, store.Indicator{
			Code:     "NON_STANDARD_PORT",
			Category: "redirect",
			Severity: "medium",
			Points:   10,
			Title:    "URL uses a non-standard port",
			Detail:   "Legitimate banking and government sites operate on standard ports 80/443.",
		})
	}

	return res, nil
}
