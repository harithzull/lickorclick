package ssrf

import (
	"context"
	"errors"
	"net"
	"testing"
)

type stubResolver struct {
	answers map[string][]net.IPAddr
}

func (s *stubResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := s.answers[host]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestSSRFBlockedTargetsAndBypasses(t *testing.T) {
	guard := &Guard{
		Resolver: &stubResolver{
			answers: map[string][]net.IPAddr{
				"public.example.com":     {{IP: net.ParseIP("93.184.216.34")}},
				"rebind-local.evil.com":  {{IP: net.ParseIP("93.184.216.34")}, {IP: net.ParseIP("127.0.0.1")}},
				"rebind-meta.evil.com":   {{IP: net.ParseIP("169.254.169.254")}},
				"rebind-ipv6.evil.com":   {{IP: net.ParseIP("fc00::1")}},
				"rebind-mapped.evil.com": {{IP: net.ParseIP("::ffff:10.0.0.5")}},
				"rebind-cgnat.evil.com":  {{IP: net.ParseIP("100.64.1.10")}},
			},
		},
	}

	blockedURLs := []string{
		"http://127.0.0.1/admin",
		"http://localhost:8080/secret",
		"http://sub.localhost/test",
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://10.0.0.1/",
		"http://172.16.5.4/",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		"http://0.0.0.0/",
		"http://[::1]/",
		"http://[fe80::1]/",
		"http://[fc00::1]/",
		"http://[::ffff:127.0.0.1]/",
		"http://[::ffff:169.254.169.254]/",
		// Exotic IPv4 bypass encodings
		"http://2130706433/",     // decimal 127.0.0.1
		"http://0x7f000001/",     // hex 127.0.0.1
		"http://0177.0.0.1/",     // octal 127.0.0.1
		"http://127.1/",          // shorthand 127.0.0.1
		"http://0xa9fea9fe/",     // hex 169.254.169.254
		// DNS resolving to private / dual-record rebind
		"https://rebind-local.evil.com/login",
		"https://rebind-meta.evil.com/token",
		"https://rebind-ipv6.evil.com/",
		"https://rebind-mapped.evil.com/",
		"https://rebind-cgnat.evil.com/",
		// Non-HTTP schemes
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"ftp://public.example.com/file",
	}

	for _, raw := range blockedURLs {
		t.Run("block_"+raw, func(t *testing.T) {
			_, err := guard.ValidateURL(context.Background(), raw)
			if err == nil {
				t.Fatalf("expected SSRF block for %q, but it was allowed", raw)
			}
			if !errors.Is(err, ErrBlockedHost) && !errors.Is(err, ErrBlockedIP) && !errors.Is(err, ErrInvalidScheme) {
				t.Fatalf("expected typed SSRF error for %q, got: %v", raw, err)
			}
		})
	}

	// Verify legitimate public domain passes
	ips, err := guard.ValidateURL(context.Background(), "https://public.example.com/path")
	if err != nil {
		t.Fatalf("expected public URL to pass, got error: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Fatalf("unexpected resolved IP: %v", ips)
	}
}
