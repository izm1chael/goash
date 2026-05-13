package store_test

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/izm1chael/goash/internal/secret"
	"github.com/izm1chael/goash/internal/store"
)

func mkSecret(id string, ttl time.Duration) *secret.Secret {
	return &secret.Secret{
		ID:          id,
		Ciphertext:  []byte("opaque"),
		ExpiresAt:   time.Now().Add(ttl),
		MaxViews:    1,
		MaxAttempts: 3,
	}
}

func TestPutGetDelete(t *testing.T) {
	st := store.New()
	s := mkSecret("a", time.Hour)
	st.Put(s)

	got, ok := st.Get("a")
	if !ok || got != s {
		t.Fatalf("Get returned %v ok=%v, want secret a", got, ok)
	}

	st.Delete("a")
	if _, ok := st.Get("a"); ok {
		t.Fatalf("expected secret gone after Delete")
	}
	if !s.Burned() {
		t.Fatalf("expected secret marked burned after Delete")
	}
}

func TestGetMissing(t *testing.T) {
	st := store.New()
	if _, ok := st.Get("nope"); ok {
		t.Fatalf("expected ok=false for unknown id")
	}
}

func TestTTLFires(t *testing.T) {
	st := store.New()
	s := mkSecret("a", 20*time.Millisecond)
	st.Put(s)

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, ok := st.Get("a"); !ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, ok := st.Get("a"); ok {
		t.Fatalf("expected TTL to expire the secret")
	}
	if !s.Burned() {
		t.Fatalf("expected secret marked burned after TTL fire")
	}
}

func TestTTLCancelledByEarlyDelete(t *testing.T) {
	st := store.New()
	s := mkSecret("a", 50*time.Millisecond)
	st.Put(s)
	st.Delete("a")

	// Wait past the original TTL — nothing should panic, and Len stays at 0.
	time.Sleep(120 * time.Millisecond)
	if st.Len() != 0 {
		t.Fatalf("expected store empty, len=%d", st.Len())
	}
}

func TestDoubleDelete(t *testing.T) {
	st := store.New()
	s := mkSecret("a", time.Hour)
	st.Put(s)
	st.Delete("a")
	st.Delete("a") // must not panic
	if st.Len() != 0 {
		t.Fatalf("expected store empty, len=%d", st.Len())
	}
}

func TestMaxSecretsCap(t *testing.T) {
	st := store.New()
	st.SetMaxSecrets(3)

	for i := 0; i < 3; i++ {
		s := mkSecret(string(rune('a'+i)), time.Hour)
		if err := st.Put(s); err != nil {
			t.Fatalf("put %d unexpectedly failed: %v", i, err)
		}
	}
	if st.Len() != 3 {
		t.Fatalf("len: got %d want 3", st.Len())
	}

	// Fourth Put rejected.
	overflow := mkSecret("overflow", time.Hour)
	if err := st.Put(overflow); err == nil {
		t.Fatalf("expected ErrFull, got nil")
	}
	if st.Len() != 3 {
		t.Fatalf("len after rejection: got %d want 3", st.Len())
	}

	// After a delete frees a slot, Put succeeds again.
	st.Delete("a")
	if err := st.Put(overflow); err != nil {
		t.Fatalf("post-delete put failed: %v", err)
	}
}

// TestMaxSecretsCap_Concurrency proves the reserve-slot-then-rollback pattern
// in Put cannot let two concurrent callers both squeeze past the limit. With
// 200 goroutines racing to insert into a cap-50 store, exactly 50 should
// succeed and Len should land on exactly 50.
func TestMaxSecretsCap_Concurrency(t *testing.T) {
	st := store.New()
	const cap = 50
	const racers = 200
	st.SetMaxSecrets(cap)

	var wg sync.WaitGroup
	var ok, rejected atomic.Int64
	for i := 0; i < racers; i++ {
		wg.Add(1)
		i := i
		go func() {
			defer wg.Done()
			s := mkSecret(fmt.Sprintf("k-%d", i), time.Hour)
			if err := st.Put(s); err == nil {
				ok.Add(1)
			} else {
				rejected.Add(1)
			}
		}()
	}
	wg.Wait()

	if ok.Load() != cap {
		t.Fatalf("successes: got %d want %d", ok.Load(), cap)
	}
	if rejected.Load() != racers-cap {
		t.Fatalf("rejections: got %d want %d", rejected.Load(), racers-cap)
	}
	if st.Len() != cap {
		t.Fatalf("len: got %d want %d", st.Len(), cap)
	}
}

func TestPutExpiredImmediately(t *testing.T) {
	st := store.New()
	s := mkSecret("a", -time.Second)
	st.Put(s)

	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, ok := st.Get("a"); !ok {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("expected immediate expiry to fire promptly")
}
