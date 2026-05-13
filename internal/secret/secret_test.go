package secret_test

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/goash/internal/secret"
)

func newTestSecret(maxViews, maxAttempts int, authHash []byte) *secret.Secret {
	return &secret.Secret{
		ID:          "test",
		Ciphertext:  []byte("opaque"),
		EncSalt:     []byte("salt"),
		IV:          []byte("iv"),
		AuthHash:    authHash,
		CreatedAt:   time.Now(),
		ExpiresAt:   time.Now().Add(time.Hour),
		MaxViews:    maxViews,
		MaxAttempts: maxAttempts,
	}
}

func TestTryClaim_NoAuth_BurnsAfterMaxViews(t *testing.T) {
	s := newTestSecret(3, 3, nil)

	var burnSignals int
	for i := 1; i <= 3; i++ {
		payload, burn, err := s.TryClaim(nil)
		if err != nil {
			t.Fatalf("view %d: unexpected error %v", i, err)
		}
		if string(payload.Ciphertext) != "opaque" {
			t.Fatalf("view %d: wrong ciphertext", i)
		}
		if burn {
			burnSignals++
		}
	}
	if burnSignals != 1 {
		t.Fatalf("expected exactly 1 burn signal on the last view, got %d", burnSignals)
	}

	// A fourth attempt fails — burned.
	if _, _, err := s.TryClaim(nil); err != secret.ErrBurned {
		t.Fatalf("expected ErrBurned, got %v", err)
	}
}

func TestTryClaim_WrongAuth_BurnsAfterMaxAttempts(t *testing.T) {
	s := newTestSecret(1, 3, []byte("right"))

	// Two wrong attempts: no burn yet.
	for i := 1; i <= 2; i++ {
		_, burn, err := s.TryClaim([]byte("wrong"))
		if err != secret.ErrBadAuth {
			t.Fatalf("attempt %d: expected ErrBadAuth, got %v", i, err)
		}
		if burn {
			t.Fatalf("attempt %d: should not burn yet", i)
		}
	}

	// Third wrong attempt: burns.
	_, burn, err := s.TryClaim([]byte("wrong"))
	if err != secret.ErrBurned {
		t.Fatalf("attempt 3: expected ErrBurned, got %v", err)
	}
	if !burn {
		t.Fatalf("attempt 3: expected burn=true")
	}

	// Correct passphrase now fails — already burned.
	if _, _, err := s.TryClaim([]byte("right")); err != secret.ErrBurned {
		t.Fatalf("expected ErrBurned with correct passphrase post-burn, got %v", err)
	}
}

func TestTryClaim_RightAuth_Succeeds(t *testing.T) {
	s := newTestSecret(1, 3, []byte("right"))

	_, burn, err := s.TryClaim([]byte("right"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !burn {
		t.Fatalf("expected burn=true on single-view secret")
	}
}

func TestTryClaim_ConcurrentSingleView_OnlyOneWins(t *testing.T) {
	s := newTestSecret(1, 3, nil)

	var wg sync.WaitGroup
	var successes, burns int64
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, burn, err := s.TryClaim(nil)
			if err == nil {
				atomic.AddInt64(&successes, 1)
			}
			if burn {
				atomic.AddInt64(&burns, 1)
			}
		}()
	}
	wg.Wait()

	if successes != 1 {
		t.Fatalf("expected exactly 1 success, got %d", successes)
	}
	if burns != 1 {
		t.Fatalf("expected exactly 1 burn signal, got %d", burns)
	}
}

func TestMarkBurned_BlocksFutureClaims(t *testing.T) {
	s := newTestSecret(5, 5, nil)
	s.MarkBurned()
	if !s.Burned() {
		t.Fatalf("expected Burned() == true")
	}
	if _, _, err := s.TryClaim(nil); err != secret.ErrBurned {
		t.Fatalf("expected ErrBurned, got %v", err)
	}
}
