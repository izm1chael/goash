package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/izm1chael/goash/internal/ipcheck"
	"github.com/izm1chael/goash/internal/secret"
)

// claimRequest is the JSON body posted to /api/secrets/{id}/claim.
type claimRequest struct {
	AuthHash          string `json:"authHash"`          // base64; omitted when no passphrase
	WebauthnAssertion *struct {
		SessionID    string          `json:"sessionID"`
		ResponseJSON json.RawMessage `json:"response"`
	} `json:"webauthnAssertion"`
}

// claimResponse returns the encryption envelope on success.
type claimResponse struct {
	Ciphertext string `json:"ciphertext"`
	EncSalt    string `json:"encSalt"`
	IV         string `json:"iv"`
}

func (h *Handlers) claimSecret(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		http.NotFound(w, r)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)

	var req claimRequest
	if r.ContentLength != 0 {
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid request body")
			return
		}
	}

	var authHash []byte
	if req.AuthHash != "" {
		b, err := base64.StdEncoding.DecodeString(req.AuthHash)
		if err != nil {
			writeError(w, http.StatusBadRequest, "authHash is not valid base64")
			return
		}
		authHash = b
	}

	s, ok := h.Store.Get(id)
	if !ok {
		http.NotFound(w, r)
		return
	}

	// Network gates fail closed and return 404 — never reveal that the URL
	// is otherwise valid to an off-network attacker.
	if !h.networkAllowed(s, r) {
		http.NotFound(w, r)
		return
	}

	// Distinguish "passphrase required" from "wrong passphrase" so the client
	// can prompt before spending an attempt. The browser needs authSalt to
	// derive the matching authHash on the next try.
	if s.RequiresPassphrase() && len(authHash) == 0 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":    "passphrase required",
			"authSalt": base64.StdEncoding.EncodeToString(s.AuthSalt),
		})
		return
	}

	// Self-share passkey gate. Hint the client to start a WebAuthn ceremony
	// if no assertion was provided, then verify the assertion before spending
	// the secret's view budget.
	if s.RequiresPasskey() {
		if req.WebauthnAssertion == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "passkey required",
			})
			return
		}
		if h.Passkey == nil {
			writeError(w, http.StatusServiceUnavailable, "passkey mode is not configured")
			return
		}
		if err := h.Passkey.FinishLogin(
			req.WebauthnAssertion.SessionID,
			s.PasskeyCred,
			req.WebauthnAssertion.ResponseJSON,
		); err != nil {
			writeError(w, http.StatusUnauthorized, "passkey authentication failed")
			return
		}
	}

	payload, burnNow, err := s.TryClaim(authHash)
	if burnNow {
		h.Store.Delete(id)
	}
	switch {
	case errors.Is(err, secret.ErrBurned):
		http.NotFound(w, r)
		return
	case errors.Is(err, secret.ErrBadAuth):
		writeError(w, http.StatusUnauthorized, "incorrect passphrase")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, claimResponse{
		Ciphertext: base64.StdEncoding.EncodeToString(payload.Ciphertext),
		EncSalt:    base64.StdEncoding.EncodeToString(payload.EncSalt),
		IV:         base64.StdEncoding.EncodeToString(payload.IV),
	})
}

// networkAllowed evaluates a secret's IP/geo allowlists against the resolved
// client IP. Returns true when no gate applies, or when every configured gate
// passes. Lookup errors are treated as "deny" so a misconfigured server can't
// silently fail open.
func (h *Handlers) networkAllowed(s *secret.Secret, r *http.Request) bool {
	hasIPGate := len(s.IPAllowCIDRs) > 0
	hasGeoGate := len(s.CountryAllow) > 0
	if !hasIPGate && !hasGeoGate {
		return true
	}

	ip, err := h.Resolver.ClientIP(r)
	if err != nil {
		return false
	}

	if hasIPGate && !ipcheck.MatchCIDR(ip, s.IPAllowCIDRs) {
		return false
	}
	if hasGeoGate {
		if h.Geo == nil {
			return false
		}
		country := h.Geo.Country(ip)
		if country == "" || !ipcheck.MatchCountry(country, s.CountryAllow) {
			return false
		}
	}
	return true
}
