package analyze

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/harithzull/lickorclick/api/internal/ssrf"
	"github.com/harithzull/lickorclick/api/internal/store"
)

type NetworkInspectionResult struct {
	Meta       store.NetworkMeta
	Indicators []store.Indicator
}

// InspectNetwork performs SSRF-safe DNS, strict TLS certificate validation, and RDAP domain age lookup.
func InspectNetwork(ctx context.Context, guard *ssrf.Guard, rawURL string, finalStatus int, finalContentType string, downgraded, nonStdPort bool) NetworkInspectionResult {
	res := NetworkInspectionResult{}
	u, err := url.Parse(rawURL)
	if err != nil {
		return res
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	res.Meta.UsesHTTPS = scheme == "https"
	res.Meta.FinalHTTPStatus = finalStatus
	res.Meta.FinalContentType = finalContentType
	res.Meta.DowngradedToHTTP = downgraded
	res.Meta.NonStandardPort = nonStdPort

	regDomain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		regDomain = host
	}
	res.Meta.RegistrableDomain = regDomain

	// 1. DNS lookup via SSRF guard
	ips, err := guard.ResolveAndValidate(ctx, host)
	if err == nil {
		for _, ip := range ips {
			res.Meta.ResolvedIPs = append(res.Meta.ResolvedIPs, ip.String())
		}
		if len(ips) > 0 {
			rdnsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			names, rerr := net.DefaultResolver.LookupAddr(rdnsCtx, ips[0].String())
			cancel()
			if rerr == nil && len(names) > 0 {
				for _, n := range names {
					res.Meta.ReverseDNS = append(res.Meta.ReverseDNS, strings.TrimSuffix(n, "."))
				}
			}
		}
	}

	// 2. TLS inspection
	if scheme == "https" {
		tlsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, dialErr := guard.SafeDialContext(tlsCtx, "tcp", net.JoinHostPort(host, port))
		cancel()
		if dialErr == nil {
			tlsConn := tls.Client(conn, &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
			})
			_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
			hsErr := tlsConn.Handshake()
			if hsErr != nil {
				valid := false
				res.Meta.TLSValid = &valid
				res.Meta.TLSError = hsErr.Error()
				res.Indicators = append(res.Indicators, store.Indicator{
					Code:     "TLS_INVALID",
					Category: "tls",
					Severity: "medium",
					Points:   15,
					Title:    "Invalid, expired, or untrusted TLS certificate",
					Detail:   fmt.Sprintf("Strict TLS verification failed for %s: %s", host, hsErr.Error()),
				})
			} else {
				state := tlsConn.ConnectionState()
				valid := true
				res.Meta.TLSValid = &valid
				if len(state.PeerCertificates) > 0 {
					cert := state.PeerCertificates[0]
					res.Meta.TLSIssuer = cert.Issuer.CommonName
					if res.Meta.TLSIssuer == "" && len(cert.Issuer.Organization) > 0 {
						res.Meta.TLSIssuer = cert.Issuer.Organization[0]
					}
					res.Meta.TLSSubject = cert.Subject.CommonName
					res.Meta.TLSNotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
					res.Meta.TLSNotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
				}
			}
			_ = tlsConn.Close()
		}
	} else {
		valid := false
		res.Meta.TLSValid = &valid
		res.Indicators = append(res.Indicators, store.Indicator{
			Code:     "NO_HTTPS",
			Category: "tls",
			Severity: "medium",
			Points:   15,
			Title:    "Site does not use HTTPS encryption",
			Detail:   fmt.Sprintf("Target %s is served over unencrypted HTTP.", host),
		})
	}

	// 3. RDAP domain age lookup (skip raw IP literals)
	if net.ParseIP(regDomain) == nil && strings.Contains(regDomain, ".") {
		rdapCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		registrar, createdAt, rdapErr := lookupRDAP(rdapCtx, regDomain)
		cancel()
		if rdapErr != nil {
			res.Meta.RDAPError = rdapErr.Error()
		} else {
			res.Meta.RDAPRegistrar = registrar
			if !createdAt.IsZero() {
				res.Meta.RDAPCreatedAt = createdAt.UTC().Format(time.RFC3339)
				ageDays := int(time.Since(createdAt).Hours() / 24)
				if ageDays < 0 {
					ageDays = 0
				}
				res.Meta.DomainAgeDays = &ageDays

				switch {
				case ageDays < 14:
					res.Indicators = append(res.Indicators, store.Indicator{
						Code:     "NEWLY_REGISTERED_DOMAIN_14D",
						Category: "rdap",
						Severity: "high",
						Points:   25,
						Title:    fmt.Sprintf("Very newly registered domain (%d days old)", ageDays),
						Detail:   fmt.Sprintf("Domain %s was registered on %s (under 14 days ago), strongly correlated with disposable phishing campaigns.", regDomain, createdAt.Format("2006-01-02")),
						Metadata: map[string]any{"ageDays": ageDays, "registrar": registrar},
					})
				case ageDays < 30:
					res.Indicators = append(res.Indicators, store.Indicator{
						Code:     "NEWLY_REGISTERED_DOMAIN_30D",
						Category: "rdap",
						Severity: "medium",
						Points:   18,
						Title:    fmt.Sprintf("Newly registered domain (%d days old)", ageDays),
						Detail:   fmt.Sprintf("Domain %s was registered under 30 days ago (%s).", regDomain, createdAt.Format("2006-01-02")),
						Metadata: map[string]any{"ageDays": ageDays, "registrar": registrar},
					})
				case ageDays < 90:
					res.Indicators = append(res.Indicators, store.Indicator{
						Code:     "NEWLY_REGISTERED_DOMAIN_90D",
						Category: "rdap",
						Severity: "low",
						Points:   10,
						Title:    fmt.Sprintf("Recently registered domain (%d days old)", ageDays),
						Detail:   fmt.Sprintf("Domain %s was registered less than 90 days ago (%s).", regDomain, createdAt.Format("2006-01-02")),
						Metadata: map[string]any{"ageDays": ageDays, "registrar": registrar},
					})
				}
			}
		}
	}

	return res
}

type rdapResponse struct {
	Events []struct {
		EventAction string `json:"eventAction"`
		EventDate   string `json:"eventDate"`
	} `json:"events"`
	Entities []struct {
		Roles      []string `json:"roles"`
		VCardArray []any    `json:"vcardArray"`
	} `json:"entities"`
}

func lookupRDAP(ctx context.Context, domain string) (string, time.Time, error) {
	endpoint := "https://rdap.org/domain/" + url.PathEscape(domain)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "lickorClick-Scanner/1.0")

	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", time.Time{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("rdap status %d", resp.StatusCode)
	}

	var data rdapResponse
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return "", time.Time{}, err
	}

	var created time.Time
	for _, ev := range data.Events {
		action := strings.ToLower(ev.EventAction)
		if action == "registration" || action == "registered" {
			if t, err := time.Parse(time.RFC3339, ev.EventDate); err == nil {
				created = t
				break
			}
			if t, err := time.Parse("2006-01-02T15:04:05Z", ev.EventDate); err == nil {
				created = t
				break
			}
		}
	}

	registrar := ""
	for _, ent := range data.Entities {
		for _, role := range ent.Roles {
			if strings.EqualFold(role, "registrar") {
				registrar = extractVCardFN(ent.VCardArray)
				break
			}
		}
		if registrar != "" {
			break
		}
	}

	return registrar, created, nil
}

func extractVCardFN(vcard []any) string {
	if len(vcard) < 2 {
		return ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return ""
	}
	for _, p := range props {
		arr, ok := p.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		if name, ok := arr[0].(string); ok && strings.EqualFold(name, "fn") {
			if val, ok := arr[3].(string); ok {
				return strings.TrimSpace(val)
			}
		}
	}
	return ""
}
