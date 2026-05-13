// Package webauthn wraps the go-webauthn library with the small amount of
// state goash needs (one credential per secret, no persistent users) and an
// in-memory session map for the begin/finish ceremonies.
//
// We only support the "self-share" pattern: the sender registers a passkey
// at create time, and the recipient (the same person on another device with
// a synced passkey provider) authenticates at claim time.
package webauthn

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	waproto "github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
)

// Credential is the stored form of a registered passkey, ready to round-trip
// through json.Marshal so it can live on a Secret record.
type Credential struct {
	UserID     []byte         `json:"userID"`
	Credential wa.Credential  `json:"credential"`
}

// BeginRegistrationResult is what handlers return to the browser to start a
// registration ceremony. SessionID must be echoed back with the response.
type BeginRegistrationResult struct {
	SessionID string                       `json:"sessionID"`
	Options   *waproto.CredentialCreation  `json:"options"`
}

// BeginLoginResult is the analogous payload for an authentication ceremony.
type BeginLoginResult struct {
	SessionID string                        `json:"sessionID"`
	Options   *waproto.CredentialAssertion  `json:"options"`
}

// Service owns the WebAuthn relying-party config and the live session map.
// MaxSessions bounds in-flight ceremonies; zero means unbounded.
type Service struct {
	wa *wa.WebAuthn

	mu          sync.Mutex
	sessions    map[string]*pendingSession
	MaxSessions int
}

// ErrTooManySessions is returned by BeginRegistration/BeginLogin when the
// session map is at MaxSessions capacity.
var ErrTooManySessions = errors.New("too many WebAuthn sessions in flight")

type sessionKind int

const (
	sessionRegister sessionKind = iota
	sessionLogin
)

type pendingSession struct {
	kind    sessionKind
	userID  []byte
	data    *wa.SessionData
	expires time.Time
}

const sessionTTL = 5 * time.Minute

// NewService constructs a Service. rpID is typically the bare hostname
// (e.g. "goash.example.com"); origin is the full origin
// (e.g. "https://goash.example.com").
func NewService(rpID, rpDisplayName, origin string) (*Service, error) {
	cfg := &wa.Config{
		RPID:          rpID,
		RPDisplayName: rpDisplayName,
		RPOrigins:     []string{origin},
	}
	w, err := wa.New(cfg)
	if err != nil {
		return nil, err
	}
	return &Service{
		wa:       w,
		sessions: make(map[string]*pendingSession),
	}, nil
}

// BeginRegistration starts a passkey registration for a freshly-minted
// ephemeral user. The caller stores the returned SessionID and presents
// Options to the browser.
func (s *Service) BeginRegistration() (*BeginRegistrationResult, error) {
	userID, err := randomBytes(16)
	if err != nil {
		return nil, err
	}
	u := &virtualUser{id: userID}
	opts, sess, err := s.wa.BeginRegistration(u,
		wa.WithAuthenticatorSelection(waproto.AuthenticatorSelection{
			ResidentKey:      waproto.ResidentKeyRequirementPreferred,
			UserVerification: waproto.VerificationPreferred,
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("begin registration: %w", err)
	}
	sid, err := s.putSession(&pendingSession{
		kind:    sessionRegister,
		userID:  userID,
		data:    sess,
		expires: time.Now().Add(sessionTTL),
	})
	if err != nil {
		return nil, err
	}
	return &BeginRegistrationResult{SessionID: sid, Options: opts}, nil
}

// FinishRegistration verifies an attestation response against a prior
// BeginRegistration session and returns the stored credential.
func (s *Service) FinishRegistration(sessionID string, responseJSON []byte) (*Credential, error) {
	sess, ok := s.takeSession(sessionID, sessionRegister)
	if !ok {
		return nil, errors.New("invalid or expired registration session")
	}
	parsed, err := waproto.ParseCredentialCreationResponseBody(bytes.NewReader(responseJSON))
	if err != nil {
		return nil, fmt.Errorf("parse attestation: %w", err)
	}
	u := &virtualUser{id: sess.userID}
	cred, err := s.wa.CreateCredential(u, *sess.data, parsed)
	if err != nil {
		return nil, fmt.Errorf("verify attestation: %w", err)
	}
	return &Credential{UserID: sess.userID, Credential: *cred}, nil
}

// BeginLogin starts an authentication ceremony against a previously-stored
// credential.
func (s *Service) BeginLogin(cred *Credential) (*BeginLoginResult, error) {
	if cred == nil {
		return nil, errors.New("no credential to authenticate against")
	}
	u := &virtualUser{id: cred.UserID, creds: []wa.Credential{cred.Credential}}
	opts, sess, err := s.wa.BeginLogin(u)
	if err != nil {
		return nil, fmt.Errorf("begin login: %w", err)
	}
	sid, err := s.putSession(&pendingSession{
		kind:    sessionLogin,
		userID:  cred.UserID,
		data:    sess,
		expires: time.Now().Add(sessionTTL),
	})
	if err != nil {
		return nil, err
	}
	return &BeginLoginResult{SessionID: sid, Options: opts}, nil
}

// FinishLogin verifies an assertion response against a prior BeginLogin
// session and the credential it targets.
func (s *Service) FinishLogin(sessionID string, cred *Credential, responseJSON []byte) error {
	sess, ok := s.takeSession(sessionID, sessionLogin)
	if !ok {
		return errors.New("invalid or expired authentication session")
	}
	if cred == nil {
		return errors.New("no credential to authenticate against")
	}
	parsed, err := waproto.ParseCredentialRequestResponseBody(bytes.NewReader(responseJSON))
	if err != nil {
		return fmt.Errorf("parse assertion: %w", err)
	}
	u := &virtualUser{id: cred.UserID, creds: []wa.Credential{cred.Credential}}
	if _, err := s.wa.ValidateLogin(u, *sess.data, parsed); err != nil {
		return fmt.Errorf("verify assertion: %w", err)
	}
	return nil
}

func (s *Service) putSession(sess *pendingSession) (string, error) {
	sid, err := randomHex(16)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked()
	if s.MaxSessions > 0 && len(s.sessions) >= s.MaxSessions {
		return "", ErrTooManySessions
	}
	s.sessions[sid] = sess
	return sid, nil
}

func (s *Service) takeSession(sid string, want sessionKind) (*pendingSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sid]
	if !ok {
		return nil, false
	}
	delete(s.sessions, sid)
	if sess.kind != want || time.Now().After(sess.expires) {
		return nil, false
	}
	return sess, true
}

func (s *Service) gcLocked() {
	now := time.Now()
	for k, v := range s.sessions {
		if now.After(v.expires) {
			delete(s.sessions, k)
		}
	}
}

// virtualUser implements the go-webauthn User interface. There is no
// persistent user record — the "user" is purely a vehicle for the credential
// list and the user.handle bytes.
type virtualUser struct {
	id    []byte
	creds []wa.Credential
}

func (u *virtualUser) WebAuthnID() []byte                          { return u.id }
func (u *virtualUser) WebAuthnName() string                        { return "goash" }
func (u *virtualUser) WebAuthnDisplayName() string                 { return "goash recipient" }
func (u *virtualUser) WebAuthnCredentials() []wa.Credential        { return u.creds }
func (u *virtualUser) WebAuthnIcon() string                        { return "" }

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func randomHex(n int) (string, error) {
	b, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
