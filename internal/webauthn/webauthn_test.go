package webauthn_test

import (
	"errors"
	"testing"

	"github.com/izm1chael/goash/internal/webauthn"
)

func newService(t *testing.T) *webauthn.Service {
	t.Helper()
	svc, err := webauthn.NewService("localhost", "goash-test", "http://localhost:8080")
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func TestBeginRegistration_HappyPath(t *testing.T) {
	svc := newService(t)
	res, err := svc.BeginRegistration()
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	if res.SessionID == "" {
		t.Fatalf("expected non-empty sessionID")
	}
	if res.Options == nil || res.Options.Response.Challenge == nil {
		t.Fatalf("expected options with a challenge")
	}
}

func TestMaxSessions_BlocksBeyondCap(t *testing.T) {
	svc := newService(t)
	svc.MaxSessions = 3

	// First three BeginRegistration calls succeed.
	for i := 0; i < 3; i++ {
		if _, err := svc.BeginRegistration(); err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
	}
	// Fourth is rejected with ErrTooManySessions.
	if _, err := svc.BeginRegistration(); !errors.Is(err, webauthn.ErrTooManySessions) {
		t.Fatalf("expected ErrTooManySessions, got %v", err)
	}
}

func TestMaxSessions_FinishFreesSlot(t *testing.T) {
	svc := newService(t)
	svc.MaxSessions = 1

	first, err := svc.BeginRegistration()
	if err != nil {
		t.Fatalf("first: %v", err)
	}

	// Next BeginRegistration is full.
	if _, err := svc.BeginRegistration(); !errors.Is(err, webauthn.ErrTooManySessions) {
		t.Fatalf("expected ErrTooManySessions on second begin, got %v", err)
	}

	// Consuming the first session (even with a bogus response that fails to
	// parse) frees the slot. We don't care that FinishRegistration errors —
	// the session is deleted before parsing the body.
	_, _ = svc.FinishRegistration(first.SessionID, []byte("{}"))

	// Now a new ceremony fits.
	if _, err := svc.BeginRegistration(); err != nil {
		t.Fatalf("after free: %v", err)
	}
}
