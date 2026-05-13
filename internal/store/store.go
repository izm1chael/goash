// Package store holds live secrets in memory with TTL-based expiry.
//
// The map is a sync.Map keyed by secret ID. Each entry carries its own
// time.AfterFunc timer so an early burn (via Delete) cancels the pending
// expiry. There is no persistence — a process restart wipes everything, which
// is the entire security property.
package store

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/izm1chael/goash/internal/secret"
)

// ErrFull is returned by Put when the store is at MaxSecrets capacity.
var ErrFull = errors.New("store is at capacity")

type entry struct {
	secret *secret.Secret
	// timer is set by Put after the entry is stored. A zero-TTL Put can race
	// with the timer's own Delete callback, so the field is accessed
	// atomically. A "missed" Stop (entry deleted before timer was assigned)
	// is benign — the orphan timer fires once and finds the entry already
	// gone.
	timer atomic.Pointer[time.Timer]
}

// Store is a goroutine-safe in-memory map of secrets. MaxSecrets bounds total
// live entries; zero means unbounded.
type Store struct {
	secrets     sync.Map // string -> *entry
	count       atomic.Int64
	MaxSecrets  int64
}

// New returns an empty Store with no upper bound. Use SetMaxSecrets to cap.
func New() *Store {
	return &Store{}
}

// SetMaxSecrets installs a hard cap. Calls to Put past the cap return ErrFull.
// Zero or negative restores unbounded mode.
func (st *Store) SetMaxSecrets(n int) {
	if n < 0 {
		n = 0
	}
	st.MaxSecrets = int64(n)
}

// Put inserts s and schedules its TTL-based expiry. If s.ExpiresAt is in the
// past, the timer fires immediately. Returns ErrFull if MaxSecrets is
// non-zero and the store is already at capacity.
func (st *Store) Put(s *secret.Secret) error {
	if st.MaxSecrets > 0 {
		// Reserve a slot first so two concurrent Puts can't both squeeze past
		// the limit. If we lose the race, undo the increment and reject.
		if st.count.Add(1) > st.MaxSecrets {
			st.count.Add(-1)
			return ErrFull
		}
	} else {
		st.count.Add(1)
	}

	e := &entry{secret: s}
	st.secrets.Store(s.ID, e)
	ttl := time.Until(s.ExpiresAt)
	if ttl < 0 {
		ttl = 0
	}
	e.timer.Store(time.AfterFunc(ttl, func() { st.Delete(s.ID) }))
	return nil
}

// Get returns the secret with the given ID, if present and not yet expired.
func (st *Store) Get(id string) (*secret.Secret, bool) {
	v, ok := st.secrets.Load(id)
	if !ok {
		return nil, false
	}
	return v.(*entry).secret, true
}

// Delete removes the secret, stops its expiry timer, and marks it burned.
// Idempotent — repeated calls are cheap and safe.
func (st *Store) Delete(id string) {
	v, ok := st.secrets.LoadAndDelete(id)
	if !ok {
		return
	}
	st.count.Add(-1)
	e := v.(*entry)
	if t := e.timer.Load(); t != nil {
		t.Stop()
	}
	e.secret.MarkBurned()
}

// Len returns the number of live secrets. O(1) — backed by an atomic counter.
func (st *Store) Len() int {
	return int(st.count.Load())
}
