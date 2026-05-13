package handler

import (
	"net/http"
)

// passkeyRegisterBegin starts a WebAuthn registration ceremony. The browser
// uses the returned options for navigator.credentials.create() and echoes the
// sessionID back inside the /api/secrets request.
func (h *Handlers) passkeyRegisterBegin(w http.ResponseWriter, _ *http.Request) {
	if h.Passkey == nil {
		writeError(w, http.StatusServiceUnavailable, "passkey mode is not configured")
		return
	}
	res, err := h.Passkey.BeginRegistration()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not start registration")
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// authBeginRequest / passkeyAuthBegin: the recipient asks for a fresh
// challenge bound to the secret's stored credential. The returned options
// drive navigator.credentials.get(); the assertion is then POSTed to /claim.
func (h *Handlers) passkeyAuthBegin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		http.NotFound(w, r)
		return
	}
	s, ok := h.Store.Get(id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// Same network gate as claim — never reveal the secret exists off-net.
	if !h.networkAllowed(s, r) {
		http.NotFound(w, r)
		return
	}
	if !s.RequiresPasskey() {
		writeError(w, http.StatusBadRequest, "secret is not passkey-gated")
		return
	}
	if h.Passkey == nil {
		writeError(w, http.StatusServiceUnavailable, "passkey mode is not configured")
		return
	}
	res, err := h.Passkey.BeginLogin(s.PasskeyCred)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not start authentication")
		return
	}
	writeJSON(w, http.StatusOK, res)
}
