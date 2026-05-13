// Package handler wires the HTTP surface. Handlers treat the secret payload
// as opaque bytes — all crypto happens in the browser.
package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/izm1chael/goash/internal/ipcheck"
	"github.com/izm1chael/goash/internal/store"
	"github.com/izm1chael/goash/internal/webauthn"
)

// Config holds handler-level knobs supplied by main.
type Config struct {
	BaseURL        string // e.g. "http://localhost:8080" — used to build share URLs
	MaxSecretBytes int    // request size cap for /api/secrets
}

// Handlers bundles dependencies for the HTTP routes.
type Handlers struct {
	Store    *store.Store
	Config   Config
	Resolver ipcheck.Resolver
	Geo      *ipcheck.Geo       // nil when GOASH_GEOIP_PATH is unset
	Passkey  *webauthn.Service  // nil when WebAuthn relying-party is unconfigured
}

// New constructs Handlers with the given store and config, applying defaults.
func New(s *store.Store, cfg Config) *Handlers {
	if cfg.MaxSecretBytes == 0 {
		cfg.MaxSecretBytes = 64 * 1024
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	return &Handlers{Store: s, Config: cfg}
}

// GeoConfigured reports whether country-based allowlists are usable. Page
// templates consult this to decide whether to render the country field.
func (h *Handlers) GeoConfigured() bool { return h.Geo != nil }

// PasskeyConfigured reports whether the self-share passkey mode is enabled.
func (h *Handlers) PasskeyConfigured() bool { return h.Passkey != nil }

// Mount registers routes on the given mux.
func (h *Handlers) Mount(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/secrets", h.createSecret)
	mux.HandleFunc("POST /api/secrets/{id}/claim", h.claimSecret)
	mux.HandleFunc("POST /api/passkey/register-begin", h.passkeyRegisterBegin)
	mux.HandleFunc("POST /api/secrets/{id}/auth-begin", h.passkeyAuthBegin)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
