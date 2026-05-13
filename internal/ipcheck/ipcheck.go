// Package ipcheck evaluates a request's client IP against optional CIDR and
// country-code allowlists. It is intentionally separate from the secret store
// — the secret only carries opaque allowlists; the policy decision happens at
// claim time using the request's network identity.
package ipcheck

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/oschwald/geoip2-golang"
)

// Resolver extracts a client IP from an *http.Request. When the immediate
// peer is in TrustedProxies, the X-Forwarded-For chain is honored —
// otherwise the request's RemoteAddr wins. Default zero value is safe and
// always returns the peer IP.
type Resolver struct {
	TrustedProxies []*net.IPNet
}

// ClientIP returns the resolved client IP for r.
func (r Resolver) ClientIP(req *http.Request) (net.IP, error) {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	peer := net.ParseIP(host)
	if peer == nil {
		return nil, fmt.Errorf("invalid RemoteAddr %q", req.RemoteAddr)
	}

	if !r.isTrusted(peer) {
		return peer, nil
	}

	xff := req.Header.Get("X-Forwarded-For")
	if xff == "" {
		return peer, nil
	}
	// Walk right-to-left, returning the first untrusted hop. Untrusted hops
	// to the right of trusted ones are the client; further left are either
	// other trusted proxies or attacker-controlled headers that we ignore.
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(parts[i]))
		if ip == nil {
			continue
		}
		if !r.isTrusted(ip) {
			return ip, nil
		}
	}
	return peer, nil
}

func (r Resolver) isTrusted(ip net.IP) bool {
	for _, c := range r.TrustedProxies {
		if c.Contains(ip) {
			return true
		}
	}
	return false
}

// ParseCIDRs converts a comma-separated CIDR list (with bare IPs allowed,
// treated as /32 or /128) into parsed network ranges. Whitespace is tolerated.
func ParseCIDRs(s string) ([]*net.IPNet, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]*net.IPNet, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			ip := net.ParseIP(p)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP %q", p)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", p, err)
		}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// MatchCIDR reports whether ip falls within any of the allowed networks.
func MatchCIDR(ip net.IP, allowed []*net.IPNet) bool {
	for _, n := range allowed {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ParseCountries normalizes a comma-separated list of ISO-3166-1 alpha-2
// country codes to uppercase. Invalid entries cause an error.
func ParseCountries(s string) ([]string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		c := strings.ToUpper(strings.TrimSpace(p))
		if c == "" {
			continue
		}
		if len(c) != 2 {
			return nil, fmt.Errorf("invalid country code %q (must be ISO-3166 alpha-2)", p)
		}
		for _, ch := range c {
			if ch < 'A' || ch > 'Z' {
				return nil, fmt.Errorf("invalid country code %q", p)
			}
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// MatchCountry reports whether code is in allowed.
func MatchCountry(code string, allowed []string) bool {
	for _, c := range allowed {
		if c == code {
			return true
		}
	}
	return false
}

// Geo wraps a MaxMind GeoLite2-Country mmdb for country lookups. The zero
// value is non-functional; use OpenGeo (or nil to mean "geo not configured").
//
// Geo is hot-swappable: Replace atomically swaps in a fresh reader so a
// background updater can install a new mmdb without restarting the server.
type Geo struct {
	mu sync.RWMutex
	db *geoip2.Reader
}

// OpenGeo loads a GeoLite2-Country mmdb from disk.
func OpenGeo(path string) (*Geo, error) {
	db, err := geoip2.Open(path)
	if err != nil {
		return nil, err
	}
	return &Geo{db: db}, nil
}

// Close releases the underlying mmdb file handle. Safe to call on a nil *Geo.
func (g *Geo) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.db == nil {
		return nil
	}
	err := g.db.Close()
	g.db = nil
	return err
}

// Replace atomically swaps in a new mmdb from path, closing the old reader.
// In-flight Country lookups complete before the swap takes effect — the
// RWMutex serializes them against the writer.
func (g *Geo) Replace(path string) error {
	if g == nil {
		return errors.New("geo is not configured")
	}
	fresh, err := geoip2.Open(path)
	if err != nil {
		return err
	}
	g.mu.Lock()
	old := g.db
	g.db = fresh
	g.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Country returns the ISO-3166-1 alpha-2 country code for ip, or "" if the IP
// is not in the database or geo is not configured.
func (g *Geo) Country(ip net.IP) string {
	if g == nil {
		return ""
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.db == nil {
		return ""
	}
	rec, err := g.db.Country(ip)
	if err != nil {
		return ""
	}
	return rec.Country.IsoCode
}

// ErrGeoUnavailable is returned by callers that need a country lookup but the
// Geo reader is not configured. Exported so handlers can distinguish "geo not
// set up" from "lookup failed".
var ErrGeoUnavailable = errors.New("geo lookups are not configured")
