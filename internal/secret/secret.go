// Package secret defines the in-memory record for a single burn-after-reading
// payload. The server treats the ciphertext as opaque — encryption happens in
// the browser, so a memory dump of the server reveals nothing decryptable.
package secret

import (
	"crypto/subtle"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/izm1chael/goash/internal/webauthn"
)

var (
	ErrBurned  = errors.New("secret has been consumed")
	ErrBadAuth = errors.New("incorrect passphrase")
)

// Payload is what the recipient gets when a claim succeeds.
type Payload struct {
	Ciphertext []byte
	EncSalt    []byte
	IV         []byte
}

// Secret is a single in-memory record. All exported fields are set at
// construction and must not be mutated afterwards; concurrent state lives
// behind mu.
type Secret struct {
	ID string

	// Crypto envelope — opaque to the server.
	Ciphertext []byte
	EncSalt    []byte
	AuthSalt   []byte
	IV         []byte

	// Passphrase gate. Nil when no passphrase is set.
	AuthHash []byte

	// WebAuthn (self-share) gate. Nil when not used.
	PasskeyCred *webauthn.Credential

	// Network gates. Nil/empty when not used.
	IPAllowCIDRs []*net.IPNet
	CountryAllow []string // uppercase ISO-3166-1 alpha-2 codes

	// Lifecycle parameters.
	CreatedAt   time.Time
	ExpiresAt   time.Time
	MaxViews    int
	MaxAttempts int

	mu       sync.Mutex
	views    int
	attempts int
	burned   bool
}

// TryClaim attempts to consume one view. The second return value is true when
// this call exhausts the secret's remaining lifetime (max views reached, or
// max wrong attempts reached) and the caller should remove it from the store.
func (s *Secret) TryClaim(authHash []byte) (Payload, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.burned {
		return Payload{}, false, ErrBurned
	}

	if s.AuthHash != nil {
		if subtle.ConstantTimeCompare(s.AuthHash, authHash) != 1 {
			s.attempts++
			if s.attempts >= s.MaxAttempts {
				s.burned = true
				return Payload{}, true, ErrBurned
			}
			return Payload{}, false, ErrBadAuth
		}
	}

	s.views++
	burnNow := s.views >= s.MaxViews
	if burnNow {
		s.burned = true
	}
	return Payload{
		Ciphertext: s.Ciphertext,
		EncSalt:    s.EncSalt,
		IV:         s.IV,
	}, burnNow, nil
}

// RequiresPassphrase reports whether the secret was created with a passphrase
// gate. Handlers consult this before consuming an attempt, so that a claim
// with no authHash returns a "passphrase required" hint without counting
// against the attempt budget.
func (s *Secret) RequiresPassphrase() bool {
	return len(s.AuthHash) > 0
}

// RequiresPasskey reports whether the secret is gated by a self-share passkey.
func (s *Secret) RequiresPasskey() bool {
	return s.PasskeyCred != nil
}

// Burned reports whether the secret has been consumed or otherwise invalidated.
func (s *Secret) Burned() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.burned
}

// MarkBurned forces the secret into the burned state. Idempotent.
func (s *Secret) MarkBurned() {
	s.mu.Lock()
	s.burned = true
	s.mu.Unlock()
}
