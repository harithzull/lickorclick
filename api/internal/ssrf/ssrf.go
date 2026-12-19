package ssrf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalidScheme = errors.New("ssrf: unsupported URL scheme (only http and https allowed)")
	ErrBlockedHost   = errors.New("ssrf: target host is blocked")
	ErrBlockedIP     = errors.New("ssrf: target resolves to a private, loopback, link-local, or reserved IP")
	ErrNoIPsResolved = errors.New("ssrf: DNS lookup returned no IP addresses")
)

var blockedPrefixes []netip.Prefix

func init() {
	cidrs := []string{
		"0.0.0.0/8",          // Current network
		"10.0.0.0/8",         // RFC1918
		"100.64.0.0/10",      // RFC6598 CGNAT / Tailscale
		"127.0.0.0/8",        // Loopback
		"169.254.0.0/16",     // Link-local & AWS/GCP/Azure metadata (169.254.169.254)
		"172.16.0.0/12",      // RFC1918
		"192.0.0.0/24",       // IETF protocol assignments
		"192.0.2.0/24",       // TEST-NET-1
		"192.88.99.0/24",     // 6to4 relay anycast
		"192.168.0.0/16",     // RFC1918
		"198.18.0.0/15",      // Benchmarking
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"224.0.0.0/4",        // Multicast
		"240.0.0.0/4",        // Reserved & broadcast
		"::/128",             // Unspecified IPv6
		"::1/128",            // Loopback IPv6
		"64:ff9b::/96",       // NAT64 well-known prefix
		"64:ff9b:1::/48",     // NAT64 local-use
		"100::/64",           // Discard-only
		"2001::/32",          // Teredo
		"2001:2::/48",        // Benchmarking
		"2001:db8::/32",      // Documentation
		"2002::/16",          // 6to4
		"fc00::/7",           // IPv6 ULA (private)
		"fe80::/10",          // IPv6 Link-local
		"fec0::/10",          // Deprecated site-local
		"ff00::/8",           // Multicast IPv6
	}
	for _, cidr := range cidrs {
		blockedPrefixes = append(blockedPrefixes, netip.MustParsePrefix(cidr))
	}
}

var blockedHostnames = map[string]struct{}{
	"localhost":                {},
	"localhost.localdomain":    {},
	"ip6-localhost":            {},
	"ip6-loopback":             {},
	"metadata":                 {},
	"metadata.google.internal": {},
	"metadata.goog":            {},
	"host.docker.internal":     {},
	"gateway.docker.internal":  {},
	"kubernetes.default.svc":   {},
}

var blockedSuffixes = []string{
	".localhost",
	".local",
	".internal",
	".localdomain",
	".home.arpa",
}

// Resolver abstracts DNS lookup so unit tests can simulate DNS rebinding and private answers.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type Guard struct {
	Resolver     Resolver
	DialTimeout  time.Duration
	AllowLoopback bool // Never set true in production; only for controlled local test harnesses if explicitly requested
}

func NewGuard() *Guard {
	return &Guard{
		Resolver:    net.DefaultResolver,
		DialTimeout: 8 * time.Second,
	}
}

// IsBlockedIP returns true if the IP (including IPv4-mapped IPv6) falls into any non-public range.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return IsBlockedAddr(addr)
}

// IsBlockedAddr checks netip.Addr after unmapping IPv4-mapped IPv6 addresses.
func IsBlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// CheckHostString validates static hostnames and exotic IPv4 encodings (decimal, hex, octal, shorthand).
func CheckHostString(rawHost string) error {
	host := strings.ToLower(strings.TrimSpace(rawHost))
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return fmt.Errorf("%w: empty hostname", ErrBlockedHost)
	}
	if _, blocked := blockedHostnames[host]; blocked {
		return fmt.Errorf("%w: %s", ErrBlockedHost, host)
	}
	for _, suffix := range blockedSuffixes {
		if strings.HasSuffix(host, suffix) {
			return fmt.Errorf("%w: %s", ErrBlockedHost, host)
		}
	}

	// Standard IPv4 / IPv6 literal
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsBlockedAddr(addr) {
			return fmt.Errorf("%w: %s", ErrBlockedIP, addr.String())
		}
		return nil
	}

	// Exotic IPv4 forms (e.g., 2130706433, 0x7f000001, 0177.0.0.1, 127.1)
	if exoticIP, ok := parseExoticIPv4(host); ok {
		if IsBlockedAddr(exoticIP) {
			return fmt.Errorf("%w: %s (%s)", ErrBlockedIP, host, exoticIP.String())
		}
	}

	return nil
}

// ValidateURL parses and validates the URL scheme, host, and resolved DNS IPs.
func (g *Guard) ValidateURL(ctx context.Context, rawURL string) ([]netip.Addr, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("ssrf: invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: %s", ErrInvalidScheme, u.Scheme)
	}
	host := u.Hostname()
	return g.ResolveAndValidate(ctx, host)
}

// ResolveAndValidate validates host and checks EVERY resolved IP address.
func (g *Guard) ResolveAndValidate(ctx context.Context, host string) ([]netip.Addr, error) {
	if !g.AllowLoopback {
		if err := CheckHostString(host); err != nil {
			return nil, err
		}
	}

	// If host is already an IP literal, validate directly without DNS.
	cleanHost := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if addr, err := netip.ParseAddr(cleanHost); err == nil {
		unmapped := addr.Unmap()
		if !g.AllowLoopback && IsBlockedAddr(unmapped) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedIP, unmapped.String())
		}
		return []netip.Addr{unmapped}, nil
	}
	if exoticIP, ok := parseExoticIPv4(cleanHost); ok {
		if !g.AllowLoopback && IsBlockedAddr(exoticIP) {
			return nil, fmt.Errorf("%w: %s (%s)", ErrBlockedIP, cleanHost, exoticIP.String())
		}
		return []netip.Addr{exoticIP}, nil
	}

	resolver := g.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	ips, err := resolver.LookupIPAddr(ctx, cleanHost)
	if err != nil {
		return nil, fmt.Errorf("ssrf: dns lookup failed for %s: %w", cleanHost, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoIPsResolved, cleanHost)
	}

	validated := make([]netip.Addr, 0, len(ips))
	for _, ipAddr := range ips {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, fmt.Errorf("%w: malformed IP", ErrBlockedIP)
		}
		unmapped := addr.Unmap()
		if !g.AllowLoopback && IsBlockedAddr(unmapped) {
			return nil, fmt.Errorf("%w: %s resolved to %s", ErrBlockedIP, cleanHost, unmapped.String())
		}
		validated = append(validated, unmapped)
	}
	return validated, nil
}

// SafeDialContext resolves host via Guard, validates all IPs, and dials the validated IP directly
// to prevent DNS rebinding between validation and TCP connect.
func (g *Guard) SafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("ssrf: invalid dial address %q: %w", addr, err)
	}

	ips, err := g.ResolveAndValidate(ctx, host)
	if err != nil {
		return nil, err
	}

	timeout := g.DialTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 15 * time.Second,
	}

	var lastErr error
	for _, ip := range ips {
		target := net.JoinHostPort(ip.String(), port)
		conn, dialErr := dialer.DialContext(ctx, network, target)
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, fmt.Errorf("ssrf: dial failed for %s: %w", host, lastErr)
}

// parseExoticIPv4 detects POSIX inet_aton-style IPv4 encodings:
// 1-part (decimal/hex/octal 32-bit int), 2-part (a.b), 3-part (a.b.c), and octal/hex 4-part (0177.0.0.1).
func parseExoticIPv4(host string) (netip.Addr, bool) {
	if host == "" || strings.Contains(host, ":") {
		return netip.Addr{}, false
	}
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	nums := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		v, err := parseIPv4Part(p)
		if err != nil {
			return netip.Addr{}, false
		}
		nums[i] = v
	}

	var ipUint uint32
	switch len(nums) {
	case 1:
		if nums[0] > 0xFFFFFFFF {
			return netip.Addr{}, false
		}
		ipUint = uint32(nums[0])
	case 2:
		if nums[0] > 0xFF || nums[1] > 0xFFFFFF {
			return netip.Addr{}, false
		}
		ipUint = uint32((nums[0] << 24) | nums[1])
	case 3:
		if nums[0] > 0xFF || nums[1] > 0xFF || nums[2] > 0xFFFF {
			return netip.Addr{}, false
		}
		ipUint = uint32((nums[0] << 24) | (nums[1] << 16) | nums[2])
	case 4:
		if nums[0] > 0xFF || nums[1] > 0xFF || nums[2] > 0xFF || nums[3] > 0xFF {
			return netip.Addr{}, false
		}
		ipUint = uint32((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
	}

	b := [4]byte{
		byte(ipUint >> 24),
		byte(ipUint >> 16),
		byte(ipUint >> 8),
		byte(ipUint),
	}
	return netip.AddrFrom4(b), true
}

func parseIPv4Part(s string) (uint64, error) {
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "0x") {
		if len(lower) == 2 {
			return 0, errors.New("empty hex")
		}
		return strconv.ParseUint(lower[2:], 16, 64)
	}
	if len(lower) > 1 && strings.HasPrefix(lower, "0") {
		return strconv.ParseUint(lower[1:], 8, 64)
	}
	return strconv.ParseUint(lower, 10, 64)
}
