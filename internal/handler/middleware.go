package handler

import (
	"net/http"

	"golang.org/x/time/rate"
)

// SecurityHeaders sets the headers every response should carry. CSP is strict
// — no inline scripts, no remote sources. The unavoidable JS lives under
// /static/ which is same-origin.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy",
			"default-src 'self'; "+
				"script-src 'self'; "+
				"style-src 'self'; "+
				"img-src 'self' data:; "+
				"connect-src 'self'; "+
				"frame-ancestors 'none'; "+
				"base-uri 'self'; "+
				"form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "publickey-credentials-create=(self), publickey-credentials-get=(self)")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

// CreateRateLimiter caps the create endpoint to N requests per minute,
// shared across the whole process. Token-bucket with a small burst.
type CreateRateLimiter struct {
	l *rate.Limiter
}

// NewCreateRateLimiter builds a limiter that admits perMinute tokens steadily
// with a burst of up to perMinute/6 (10s worth) requests at once.
func NewCreateRateLimiter(perMinute int) *CreateRateLimiter {
	if perMinute <= 0 {
		perMinute = 30
	}
	burst := perMinute / 6
	if burst < 1 {
		burst = 1
	}
	return &CreateRateLimiter{
		l: rate.NewLimiter(rate.Limit(float64(perMinute)/60.0), burst),
	}
}

// Wrap returns an http.Handler that gates next behind the limiter, returning
// 429 with Retry-After when the bucket is empty.
func (c *CreateRateLimiter) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.l.Allow() {
			w.Header().Set("Retry-After", "10")
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}
