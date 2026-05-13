package handler_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wa "github.com/go-webauthn/webauthn/webauthn"

	"github.com/izm1chael/goash/internal/handler"
	"github.com/izm1chael/goash/internal/ipcheck"
	"github.com/izm1chael/goash/internal/secret"
	"github.com/izm1chael/goash/internal/store"
	wahn "github.com/izm1chael/goash/internal/webauthn"
)

// newTestServer wires up a Handlers against a fresh in-memory store on an
// httptest.Server. Tests use it via the returned base URL.
func newTestServer(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	st := store.New()
	mux := http.NewServeMux()
	h := handler.New(st, handler.Config{BaseURL: "http://test", MaxSecretBytes: 16 * 1024})
	h.Mount(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, st
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// postJSON is a tiny helper that POSTs a value as JSON and returns the
// response and decoded body. The body is read fully so the caller can close.
func postJSON(t *testing.T, url string, body any) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("encode body: %v", err)
		}
	}
	resp, err := http.Post(url, "application/json", &buf)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, raw
}

func createBasic(t *testing.T, srv *httptest.Server) (id, ciphertext string) {
	t.Helper()
	ciphertext = b64("ciphertext-bytes")
	// Fragment-key mode: no encSalt / authSalt / authHash.
	resp, raw := postJSON(t, srv.URL+"/api/secrets", map[string]any{
		"ciphertext": ciphertext,
		"iv":         b64("iv"),
		"ttlSeconds": 600,
		"maxViews":   1,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", resp.StatusCode, raw)
	}
	var out struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if out.ID == "" {
		t.Fatalf("missing id in response")
	}
	if !strings.HasSuffix(out.URL, "/s/"+out.ID) {
		t.Fatalf("url %q did not contain id %q", out.URL, out.ID)
	}
	return out.ID, ciphertext
}

func TestCreate_AndClaimOnce(t *testing.T) {
	srv, _ := newTestServer(t)
	id, ciphertext := createBasic(t, srv)

	// First claim returns the ciphertext.
	resp, raw := postJSON(t, srv.URL+"/api/secrets/"+id+"/claim", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first claim: status=%d body=%s", resp.StatusCode, raw)
	}
	var out struct {
		Ciphertext string `json:"ciphertext"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode claim: %v", err)
	}
	if out.Ciphertext != ciphertext {
		t.Fatalf("ciphertext roundtrip mismatch: got %q want %q", out.Ciphertext, ciphertext)
	}

	// Second claim is 404 — burned.
	resp, _ = postJSON(t, srv.URL+"/api/secrets/"+id+"/claim", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second claim: status=%d want 404", resp.StatusCode)
	}
}

func TestCreate_RejectsMissingCiphertext(t *testing.T) {
	srv, _ := newTestServer(t)
	resp, _ := postJSON(t, srv.URL+"/api/secrets", map[string]any{
		"iv":         b64("iv"),
		"ttlSeconds": 600,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

func TestCreate_RejectsBadTTL(t *testing.T) {
	srv, _ := newTestServer(t)
	resp, _ := postJSON(t, srv.URL+"/api/secrets", map[string]any{
		"ciphertext": b64("x"),
		"iv":         b64("i"),
		"ttlSeconds": 1, // below the minimum
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
}

func TestCreate_RejectsPartialPassphraseFields(t *testing.T) {
	srv, _ := newTestServer(t)
	cases := []struct {
		name string
		body map[string]any
	}{
		{"only authSalt", map[string]any{
			"ciphertext": b64("x"), "iv": b64("i"),
			"authSalt": b64("as"), "ttlSeconds": 600,
		}},
		{"authSalt+authHash without encSalt", map[string]any{
			"ciphertext": b64("x"), "iv": b64("i"),
			"authSalt": b64("as"), "authHash": b64("ah"), "ttlSeconds": 600,
		}},
		{"only encSalt", map[string]any{
			"ciphertext": b64("x"), "iv": b64("i"),
			"encSalt": b64("es"), "ttlSeconds": 600,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, _ := postJSON(t, srv.URL+"/api/secrets", tc.body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d", resp.StatusCode)
			}
		})
	}
}

func TestClaim_UnknownIDReturns404(t *testing.T) {
	srv, _ := newTestServer(t)
	resp, _ := postJSON(t, srv.URL+"/api/secrets/does-not-exist/claim", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}
}

func TestClaim_MissingPassphrase_ReturnsAuthSaltWithoutAttemptCost(t *testing.T) {
	srv, _ := newTestServer(t)

	resp, raw := postJSON(t, srv.URL+"/api/secrets", map[string]any{
		"ciphertext":  b64("payload"),
		"iv":          b64("iv"),
		"encSalt":     b64("encsalt"),
		"authSalt":    b64("authsalt"),
		"authHash":    b64("correct"),
		"ttlSeconds":  600,
		"maxViews":    1,
		"maxAttempts": 1, // one wrong attempt would burn it
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, raw)
	}
	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &out)

	// Empty claim returns 401 + authSalt; must NOT consume the single attempt.
	for i := 1; i <= 3; i++ {
		resp, raw := postJSON(t, srv.URL+"/api/secrets/"+out.ID+"/claim", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("empty claim %d: status=%d want 401", i, resp.StatusCode)
		}
		var body struct {
			Error    string `json:"error"`
			AuthSalt string `json:"authSalt"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.Error != "passphrase required" {
			t.Fatalf("error: got %q want %q", body.Error, "passphrase required")
		}
		if body.AuthSalt != b64("authsalt") {
			t.Fatalf("authSalt: got %q want %q", body.AuthSalt, b64("authsalt"))
		}
	}

	// Correct passphrase still works after multiple empty claims.
	resp, _ = postJSON(t, srv.URL+"/api/secrets/"+out.ID+"/claim", map[string]any{
		"authHash": b64("correct"),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("correct claim: status=%d want 200", resp.StatusCode)
	}
}

func TestClaim_WithPassphrase_WrongThenRight(t *testing.T) {
	srv, _ := newTestServer(t)

	resp, raw := postJSON(t, srv.URL+"/api/secrets", map[string]any{
		"ciphertext":  b64("payload"),
		"iv":          b64("iv"),
		"encSalt":     b64("encsalt"),
		"authSalt":    b64("authsalt"),
		"authHash":    b64("correct"),
		"ttlSeconds":  600,
		"maxViews":    1,
		"maxAttempts": 3,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", resp.StatusCode, raw)
	}
	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &out)

	// Wrong passphrase → 401.
	resp, _ = postJSON(t, srv.URL+"/api/secrets/"+out.ID+"/claim", map[string]any{
		"authHash": b64("wrong"),
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong passphrase: expected 401, got %d", resp.StatusCode)
	}

	// Right passphrase → 200.
	resp, raw = postJSON(t, srv.URL+"/api/secrets/"+out.ID+"/claim", map[string]any{
		"authHash": b64("correct"),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("right passphrase: status=%d body=%s", resp.StatusCode, raw)
	}
}

// claimDirect dispatches a claim request straight to the mux with a custom
// RemoteAddr, bypassing httptest.NewServer (which forces 127.0.0.1).
func claimDirect(t *testing.T, h *handler.Handlers, id, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	h.Mount(mux)
	req := httptest.NewRequest("POST", "/api/secrets/"+id+"/claim", strings.NewReader("{}"))
	req.RemoteAddr = remoteAddr
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func TestClaim_IPAllowlist_GatesOffNetworkRequests(t *testing.T) {
	st := store.New()
	h := handler.New(st, handler.Config{BaseURL: "http://test"})

	cidrs, err := ipcheck.ParseCIDRs("127.0.0.0/8")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	st.Put(&secret.Secret{
		ID:           "loopback-only",
		Ciphertext:   []byte("ct"),
		IV:           []byte("iv"),
		ExpiresAt:    time.Now().Add(time.Hour),
		MaxViews:     1,
		MaxAttempts:  3,
		IPAllowCIDRs: cidrs,
	})

	// Off-network → 404.
	rr := claimDirect(t, h, "loopback-only", "8.8.8.8:1234")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("off-network: got %d body=%s", rr.Code, rr.Body.String())
	}
	// Off-network attempts must not consume the secret.
	if _, ok := st.Get("loopback-only"); !ok {
		t.Fatalf("secret should still exist after blocked attempt")
	}
	// On-network → 200.
	rr = claimDirect(t, h, "loopback-only", "127.0.0.1:1234")
	if rr.Code != http.StatusOK {
		t.Fatalf("on-network: got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestClaim_TrustedProxy_HonorsXFF(t *testing.T) {
	st := store.New()
	h := handler.New(st, handler.Config{BaseURL: "http://test"})
	trusted, _ := ipcheck.ParseCIDRs("127.0.0.0/8")
	h.Resolver = ipcheck.Resolver{TrustedProxies: trusted}

	allowed, _ := ipcheck.ParseCIDRs("203.0.113.0/24")
	st.Put(&secret.Secret{
		ID:           "doc-allow",
		Ciphertext:   []byte("ct"),
		IV:           []byte("iv"),
		ExpiresAt:    time.Now().Add(time.Hour),
		MaxViews:     1,
		MaxAttempts:  3,
		IPAllowCIDRs: allowed,
	})

	// Build a request from a trusted proxy with the real client in XFF.
	mux := http.NewServeMux()
	h.Mount(mux)

	req := httptest.NewRequest("POST", "/api/secrets/doc-allow/claim", strings.NewReader("{}"))
	req.RemoteAddr = "127.0.0.1:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.5")
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("trusted XFF: got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestClaim_PasskeyRequired_HintsClient(t *testing.T) {
	st := store.New()
	h := handler.New(st, handler.Config{BaseURL: "http://test"})

	// A dummy credential just to flip RequiresPasskey() — we don't run the
	// full WebAuthn ceremony here, only the gate.
	st.Put(&secret.Secret{
		ID:          "needs-passkey",
		Ciphertext:  []byte("ct"),
		IV:          []byte("iv"),
		ExpiresAt:   time.Now().Add(time.Hour),
		MaxViews:    1,
		MaxAttempts: 3,
		PasskeyCred: &wahn.Credential{UserID: []byte("uid"), Credential: wa.Credential{}},
	})

	rr := claimDirect(t, h, "needs-passkey", "127.0.0.1:1234")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d body=%s", rr.Code, rr.Body.String())
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Error != "passkey required" {
		t.Fatalf("error: got %q want %q", body.Error, "passkey required")
	}

	// Secret must still be alive (no view/attempt consumed).
	if _, ok := st.Get("needs-passkey"); !ok {
		t.Fatalf("secret should still be live after passkey hint")
	}
}

func TestClaim_GeoAllowlist_RealMMDB(t *testing.T) {
	// MaxMind's public test mmdb (Apache 2.0). Known mappings:
	//   81.2.69.142  -> GB (United Kingdom)
	//   67.43.156.0  -> BT (Bhutan)
	//   8.8.8.8      -> not in this fixture (empty country)
	geo, err := ipcheck.OpenGeo("testdata/GeoLite2-Country-Test.mmdb")
	if err != nil {
		t.Skipf("test mmdb missing: %v", err)
	}
	t.Cleanup(func() { _ = geo.Close() })

	st := store.New()
	h := handler.New(st, handler.Config{BaseURL: "http://test"})
	h.Geo = geo
	trusted, _ := ipcheck.ParseCIDRs("127.0.0.0/8")
	h.Resolver = ipcheck.Resolver{TrustedProxies: trusted}

	mux := http.NewServeMux()
	h.Mount(mux)

	put := func(id string, allow []string) {
		t.Helper()
		st.Put(&secret.Secret{
			ID:           id,
			Ciphertext:   []byte("ct"),
			IV:           []byte("iv"),
			ExpiresAt:    time.Now().Add(time.Hour),
			MaxViews:     1,
			MaxAttempts:  3,
			CountryAllow: allow,
		})
	}

	claim := func(id, clientIP string) int {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/secrets/"+id+"/claim", strings.NewReader("{}"))
		req.RemoteAddr = "127.0.0.1:443"
		req.Header.Set("X-Forwarded-For", clientIP)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, req)
		return rr.Code
	}

	cases := []struct {
		name     string
		allow    []string
		ip       string
		want     int
		stillLive bool
	}{
		{"GB request hits GB-only secret", []string{"GB"}, "81.2.69.142", http.StatusOK, false},
		{"BT request blocked by GB-only secret", []string{"GB"}, "67.43.156.0", http.StatusNotFound, true},
		{"unknown-country request blocked", []string{"GB"}, "8.8.8.8", http.StatusNotFound, true},
		{"GB or BT — BT allowed", []string{"GB", "BT"}, "67.43.156.0", http.StatusOK, false},
		{"GB or BT — US blocked (not in fixture)", []string{"GB", "BT"}, "8.8.8.8", http.StatusNotFound, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := "secret-" + string(rune('a'+i))
			put(id, tc.allow)
			got := claim(id, tc.ip)
			if got != tc.want {
				t.Fatalf("status: got %d want %d", got, tc.want)
			}
			_, stillLive := st.Get(id)
			if stillLive != tc.stillLive {
				t.Fatalf("alive after blocked claim: got %v want %v", stillLive, tc.stillLive)
			}
		})
	}
}

func TestCreate_Returns503WhenStoreFull(t *testing.T) {
	st := store.New()
	st.SetMaxSecrets(1)
	h := handler.New(st, handler.Config{BaseURL: "http://test"})
	mux := http.NewServeMux()
	h.Mount(mux)

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	body := map[string]any{
		"ciphertext": b64("ct"),
		"iv":         b64("iv"),
		"ttlSeconds": 600,
		"maxViews":   1,
	}
	// First create succeeds.
	resp, raw := postJSON(t, srv.URL+"/api/secrets", body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first: status=%d body=%s", resp.StatusCode, raw)
	}
	// Second create hits the cap → 503.
	resp, raw = postJSON(t, srv.URL+"/api/secrets", body)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("second: status=%d (want 503) body=%s", resp.StatusCode, raw)
	}
}

func TestCreate_RejectsCountryWithoutGeo(t *testing.T) {
	srv, _ := newTestServer(t)
	resp, _ := postJSON(t, srv.URL+"/api/secrets", map[string]any{
		"ciphertext":   b64("x"),
		"iv":           b64("i"),
		"ttlSeconds":   600,
		"countryAllow": "US",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 (geo not configured), got %d", resp.StatusCode)
	}
}

func TestClaim_WithPassphrase_BurnsAfterMaxWrong(t *testing.T) {
	srv, _ := newTestServer(t)

	resp, raw := postJSON(t, srv.URL+"/api/secrets", map[string]any{
		"ciphertext":  b64("payload"),
		"iv":          b64("iv"),
		"encSalt":     b64("encsalt"),
		"authSalt":    b64("authsalt"),
		"authHash":    b64("correct"),
		"ttlSeconds":  600,
		"maxViews":    1,
		"maxAttempts": 3,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, raw)
	}
	var out struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &out)

	// Two wrong attempts → 401, secret still alive.
	for i := 1; i <= 2; i++ {
		resp, _ = postJSON(t, srv.URL+"/api/secrets/"+out.ID+"/claim", map[string]any{
			"authHash": b64("wrong"),
		})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d want 401", i, resp.StatusCode)
		}
	}
	// Third wrong attempt burns → 404 (burned, indistinguishable from missing).
	resp, _ = postJSON(t, srv.URL+"/api/secrets/"+out.ID+"/claim", map[string]any{
		"authHash": b64("wrong"),
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("attempt 3: status=%d want 404", resp.StatusCode)
	}
	// Even the correct passphrase now gives 404.
	resp, _ = postJSON(t, srv.URL+"/api/secrets/"+out.ID+"/claim", map[string]any{
		"authHash": b64("correct"),
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("post-burn correct: status=%d want 404", resp.StatusCode)
	}
}
