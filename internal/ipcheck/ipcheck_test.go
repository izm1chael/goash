package ipcheck_test

import (
	"net"
	"net/http"
	"testing"

	"github.com/izm1chael/goash/internal/ipcheck"
)

func mustCIDRs(t *testing.T, s string) []*net.IPNet {
	t.Helper()
	out, err := ipcheck.ParseCIDRs(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return out
}

func TestParseCIDRs(t *testing.T) {
	cases := []struct {
		in    string
		count int
		bad   bool
	}{
		{"", 0, false},
		{"   ", 0, false},
		{"10.0.0.0/8", 1, false},
		{"10.0.0.0/8, 192.168.1.0/24", 2, false},
		{"127.0.0.1", 1, false}, // bare IP → /32
		{"::1", 1, false},        // bare IP → /128
		{"not-an-ip", 0, true},
		{"10.0.0.0/99", 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ipcheck.ParseCIDRs(tc.in)
			if tc.bad {
				if err == nil {
					t.Fatalf("expected error for %q", tc.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != tc.count {
				t.Fatalf("count: got %d want %d", len(got), tc.count)
			}
		})
	}
}

func TestMatchCIDR(t *testing.T) {
	allowed := mustCIDRs(t, "10.0.0.0/8, 192.168.1.0/24, 127.0.0.1")
	cases := []struct {
		ip    string
		match bool
	}{
		{"10.5.5.5", true},
		{"192.168.1.50", true},
		{"127.0.0.1", true},
		{"127.0.0.2", false},
		{"8.8.8.8", false},
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			ip := net.ParseIP(tc.ip)
			if ipcheck.MatchCIDR(ip, allowed) != tc.match {
				t.Fatalf("MatchCIDR(%s): want %v", tc.ip, tc.match)
			}
		})
	}
}

func TestParseCountries(t *testing.T) {
	cases := []struct {
		in    string
		out   []string
		bad   bool
	}{
		{"", nil, false},
		{"us", []string{"US"}, false},
		{"US, gb, DE", []string{"US", "GB", "DE"}, false},
		{"USA", nil, true},
		{"U1", nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := ipcheck.ParseCountries(tc.in)
			if tc.bad {
				if err == nil {
					t.Fatalf("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.out) {
				t.Fatalf("count: got %v want %v", got, tc.out)
			}
			for i := range got {
				if got[i] != tc.out[i] {
					t.Fatalf("got %v want %v", got, tc.out)
				}
			}
		})
	}
}

func TestResolver_NoProxies_UsesPeer(t *testing.T) {
	r := ipcheck.Resolver{}
	req, _ := http.NewRequest("GET", "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	req.Header.Set("X-Forwarded-For", "1.1.1.1")

	ip, err := r.ClientIP(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "8.8.8.8" {
		t.Fatalf("got %s want peer IP", ip)
	}
}

func TestResolver_TrustedProxy_HonorsXFF(t *testing.T) {
	r := ipcheck.Resolver{TrustedProxies: mustCIDRs(t, "127.0.0.0/8")}
	req, _ := http.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.7, 127.0.0.2")

	ip, err := r.ClientIP(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "203.0.113.7" {
		t.Fatalf("got %s want 203.0.113.7 (rightmost untrusted)", ip)
	}
}

func TestResolver_TrustedProxy_NoXFF_FallsBackToPeer(t *testing.T) {
	r := ipcheck.Resolver{TrustedProxies: mustCIDRs(t, "127.0.0.0/8")}
	req, _ := http.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:443"

	ip, err := r.ClientIP(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "127.0.0.1" {
		t.Fatalf("got %s want peer", ip)
	}
}

func TestGeo_Replace_HotSwapKeepsLookups(t *testing.T) {
	// Use the same mmdb path twice — we're not validating that lookups
	// change, just that Replace swaps the underlying reader without
	// crashing concurrent Country() calls and that the post-swap reader
	// still resolves a known IP correctly.
	mmdb := "../handler/testdata/GeoLite2-Country-Test.mmdb"
	g, err := ipcheck.OpenGeo(mmdb)
	if err != nil {
		t.Skipf("test mmdb missing: %v", err)
	}
	t.Cleanup(func() { _ = g.Close() })

	gbIP := net.ParseIP("81.2.69.142")
	if got := g.Country(gbIP); got != "GB" {
		t.Fatalf("pre-swap: got %q want GB", got)
	}

	// Spin a goroutine doing continuous Country() calls during the swap.
	stop := make(chan struct{})
	done := make(chan int)
	go func() {
		count := 0
		for {
			select {
			case <-stop:
				done <- count
				return
			default:
				if got := g.Country(gbIP); got != "GB" {
					t.Errorf("during-swap lookup: got %q want GB", got)
				}
				count++
			}
		}
	}()

	// Swap a few times to exercise the lock paths.
	for i := 0; i < 5; i++ {
		if err := g.Replace(mmdb); err != nil {
			t.Fatalf("Replace: %v", err)
		}
	}
	close(stop)
	n := <-done
	if n == 0 {
		t.Fatalf("expected concurrent lookups to run during swaps; got 0")
	}

	if got := g.Country(gbIP); got != "GB" {
		t.Fatalf("post-swap: got %q want GB", got)
	}
}

func TestGeo_Replace_FailsOnMissingFile(t *testing.T) {
	mmdb := "../handler/testdata/GeoLite2-Country-Test.mmdb"
	g, err := ipcheck.OpenGeo(mmdb)
	if err != nil {
		t.Skipf("test mmdb missing: %v", err)
	}
	t.Cleanup(func() { _ = g.Close() })

	if err := g.Replace("/nonexistent/path.mmdb"); err == nil {
		t.Fatalf("expected error on missing file")
	}

	// The old reader must still work — a failed Replace should not corrupt state.
	if got := g.Country(net.ParseIP("81.2.69.142")); got != "GB" {
		t.Fatalf("post-failed-swap: got %q want GB", got)
	}
}

func TestResolver_UntrustedPeer_IgnoresXFF(t *testing.T) {
	r := ipcheck.Resolver{TrustedProxies: mustCIDRs(t, "127.0.0.0/8")}
	req, _ := http.NewRequest("GET", "/", nil)
	req.RemoteAddr = "8.8.8.8:1234"
	req.Header.Set("X-Forwarded-For", "1.1.1.1")

	ip, err := r.ClientIP(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ip.String() != "8.8.8.8" {
		t.Fatalf("got %s want untrusted peer (XFF ignored)", ip)
	}
}
