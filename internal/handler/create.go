package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/izm1chael/goash/internal/ipcheck"
	"github.com/izm1chael/goash/internal/secret"
)

// createRequest is the JSON body posted by the create form. All byte fields
// are base64-encoded (standard, with padding) because JSON has no native bytes.
type createRequest struct {
	Ciphertext   string `json:"ciphertext"`
	EncSalt      string `json:"encSalt"`
	AuthSalt     string `json:"authSalt"`
	IV           string `json:"iv"`
	AuthHash     string `json:"authHash"`     // optional
	IPAllowCIDRs string `json:"ipAllowCIDRs"` // optional, comma-separated
	CountryAllow string `json:"countryAllow"` // optional, comma-separated ISO codes
	TTLSeconds   int    `json:"ttlSeconds"`
	MaxViews     int    `json:"maxViews"`
	MaxAttempts  int    `json:"maxAttempts"`

	// Optional self-share passkey registration. Both fields must be present
	// when enabling passkey mode; ResponseJSON is the JSON-encoded result of
	// navigator.credentials.create() and sessionID came from
	// /api/passkey/register-begin.
	WebauthnRegistration *struct {
		SessionID    string          `json:"sessionID"`
		ResponseJSON json.RawMessage `json:"response"`
	} `json:"webauthnRegistration"`
}

type createResponse struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

const (
	minTTLSeconds = 60          // 1 minute
	maxTTLSeconds = 7 * 86400   // 7 days
	maxViewsCap   = 100
	maxAttemptsCap = 100
)

func (h *Handlers) createSecret(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, int64(h.Config.MaxSecretBytes)+4096) // small overhead for JSON framing

	var req createRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "secret too large")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	s, err := h.buildSecret(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := h.Store.Put(s); err != nil {
		writeError(w, http.StatusServiceUnavailable, "server is at capacity, try again later")
		return
	}

	writeJSON(w, http.StatusCreated, createResponse{
		ID:  s.ID,
		URL: h.Config.BaseURL + "/s/" + s.ID,
	})
}

func (h *Handlers) buildSecret(req createRequest) (*secret.Secret, error) {
	ciphertext, err := decodeRequired("ciphertext", req.Ciphertext)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) > h.Config.MaxSecretBytes {
		return nil, errors.New("ciphertext exceeds size limit")
	}
	iv, err := decodeRequired("iv", req.IV)
	if err != nil {
		return nil, err
	}
	encSalt, err := decodeOptional("encSalt", req.EncSalt)
	if err != nil {
		return nil, err
	}
	authSalt, err := decodeOptional("authSalt", req.AuthSalt)
	if err != nil {
		return nil, err
	}
	authHash, err := decodeOptional("authHash", req.AuthHash)
	if err != nil {
		return nil, err
	}
	// Passphrase mode requires all three together; fragment-key mode sends none.
	hasPassphrase := encSalt != nil || authSalt != nil || authHash != nil
	if hasPassphrase && (encSalt == nil || authSalt == nil || authHash == nil) {
		return nil, errors.New("encSalt, authSalt, and authHash must be provided together")
	}

	ipAllow, err := ipcheck.ParseCIDRs(req.IPAllowCIDRs)
	if err != nil {
		return nil, err
	}
	countryAllow, err := ipcheck.ParseCountries(req.CountryAllow)
	if err != nil {
		return nil, err
	}
	if len(countryAllow) > 0 && h.Geo == nil {
		return nil, errors.New("geo allowlist is not configured on this server")
	}

	ttl := req.TTLSeconds
	if ttl < minTTLSeconds || ttl > maxTTLSeconds {
		return nil, errors.New("ttlSeconds must be between 60 and 604800")
	}
	views := req.MaxViews
	if views < 1 {
		views = 1
	}
	if views > maxViewsCap {
		return nil, errors.New("maxViews exceeds cap")
	}
	attempts := req.MaxAttempts
	if attempts < 1 {
		attempts = 3
	}
	if attempts > maxAttemptsCap {
		return nil, errors.New("maxAttempts exceeds cap")
	}

	now := time.Now()
	s := &secret.Secret{
		ID:           uuid.NewString(),
		Ciphertext:   ciphertext,
		EncSalt:      encSalt,
		AuthSalt:     authSalt,
		IV:           iv,
		AuthHash:     authHash,
		IPAllowCIDRs: ipAllow,
		CountryAllow: countryAllow,
		CreatedAt:    now,
		ExpiresAt:    now.Add(time.Duration(ttl) * time.Second),
		MaxViews:     views,
		MaxAttempts:  attempts,
	}

	if req.WebauthnRegistration != nil {
		if h.Passkey == nil {
			return nil, errors.New("passkey mode is not configured on this server")
		}
		if req.WebauthnRegistration.SessionID == "" || len(req.WebauthnRegistration.ResponseJSON) == 0 {
			return nil, errors.New("webauthnRegistration requires both sessionID and response")
		}
		cred, err := h.Passkey.FinishRegistration(
			req.WebauthnRegistration.SessionID,
			req.WebauthnRegistration.ResponseJSON,
		)
		if err != nil {
			return nil, fmt.Errorf("passkey registration failed: %w", err)
		}
		s.PasskeyCred = cred
	}

	return s, nil
}

func decodeRequired(field, s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New(field + " is required")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New(field + " is not valid base64")
	}
	return b, nil
}

func decodeOptional(field, s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, errors.New(field + " is not valid base64")
	}
	return b, nil
}
