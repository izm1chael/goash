// Command goash runs the burn-after-reading secret-drop server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/izm1chael/goash/internal/geoupdater"
	"github.com/izm1chael/goash/internal/handler"
	"github.com/izm1chael/goash/internal/ipcheck"
	"github.com/izm1chael/goash/internal/store"
	"github.com/izm1chael/goash/internal/webauthn"
)

func main() {
	if err := run(); err != nil {
		slog.Error("server exited with error", "err", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	addr := envOr("GOASH_LISTEN", "127.0.0.1:8080")
	// Default to localhost (not the raw bind address) because WebAuthn requires
	// a registrable RP ID — IP literals like 127.0.0.1 are rejected by browsers.
	baseURL := envOr("GOASH_BASE_URL", "http://localhost:8080")

	st := store.New()
	st.SetMaxSecrets(envInt("GOASH_MAX_SECRETS", 10_000))
	h := handler.New(st, handler.Config{BaseURL: baseURL})

	if trustedRaw := os.Getenv("GOASH_TRUSTED_PROXY_CIDRS"); trustedRaw != "" {
		nets, err := ipcheck.ParseCIDRs(trustedRaw)
		if err != nil {
			return fmt.Errorf("GOASH_TRUSTED_PROXY_CIDRS: %w", err)
		}
		h.Resolver = ipcheck.Resolver{TrustedProxies: nets}
		slog.Info("trusting X-Forwarded-For from", "cidrs", trustedRaw)
	}

	if geoPath := os.Getenv("GOASH_GEOIP_PATH"); geoPath != "" {
		if err := maybeBootstrapGeoIP(ctx, geoPath); err != nil {
			return fmt.Errorf("bootstrap GeoIP: %w", err)
		}
		geo, err := ipcheck.OpenGeo(geoPath)
		if err != nil {
			return fmt.Errorf("open GeoIP database: %w", err)
		}
		defer geo.Close()
		h.Geo = geo
		slog.Info("geo allowlists enabled", "db", geoPath)

		// If a license key is set, run the background refresher so the mmdb
		// stays current without restarting the server.
		if licenseKey := os.Getenv("GOASH_GEOIP_LICENSE_KEY"); licenseKey != "" {
			edition := envOr("GOASH_GEOIP_EDITION", "GeoLite2-Country")
			interval := envDuration("GOASH_GEOIP_REFRESH_INTERVAL", 24*time.Hour)
			cfg := geoupdater.Config{
				Edition:    edition,
				LicenseKey: licenseKey,
				DestPath:   geoPath,
			}
			go geoupdater.Run(ctx, cfg, interval, func() {
				if err := geo.Replace(geoPath); err != nil {
					slog.Warn("geo hot-swap failed", "err", err)
				} else {
					slog.Info("geo database swapped", "path", geoPath)
				}
			})
		}
	}

	if rpID, origin := deriveWebAuthn(baseURL); rpID != "" {
		svc, err := webauthn.NewService(rpID, "goash", origin)
		if err != nil {
			return fmt.Errorf("init webauthn: %w", err)
		}
		svc.MaxSessions = envInt("GOASH_MAX_WEBAUTHN_SESSIONS", 1000)
		h.Passkey = svc
		slog.Info("passkey mode enabled", "rpID", rpID, "origin", origin)
	}

	pages, err := handler.LoadPages()
	if err != nil {
		return fmt.Errorf("load templates: %w", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "ok")
	})
	h.Mount(mux)
	h.MountPages(mux, pages)

	rateLimit := envInt("GOASH_RATE_LIMIT_PER_MIN", 30)
	rl := handler.NewCreateRateLimiter(rateLimit)
	// Apply rate limiting only to the create endpoint; the rest of the surface
	// is either read-only or already-rate-limited by the secret's attempt
	// counter.
	rateLimited := rl.Wrap(mux)

	srv := &http.Server{
		Addr:              addr,
		Handler:           handler.SecurityHeaders(routeWithRateLimit(mux, rateLimited)),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		slog.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// maybeBootstrapGeoIP downloads the mmdb into place if a license key is set
// AND the file is either missing or older than the refresh interval. Without
// a license key, the file must be provisioned out of band (e.g. mounted via
// a Docker volume).
func maybeBootstrapGeoIP(ctx context.Context, path string) error {
	licenseKey := os.Getenv("GOASH_GEOIP_LICENSE_KEY")
	if licenseKey == "" {
		return nil
	}
	interval := envDuration("GOASH_GEOIP_REFRESH_INTERVAL", 24*time.Hour)
	if geoupdater.FileFresh(path, interval) {
		slog.Info("geoip database is fresh, skipping initial fetch", "path", path)
		return nil
	}
	edition := envOr("GOASH_GEOIP_EDITION", "GeoLite2-Country")
	slog.Info("fetching geoip database", "edition", edition, "path", path)
	fetchCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	return geoupdater.Fetch(fetchCtx, geoupdater.Config{
		Edition:    edition,
		LicenseKey: licenseKey,
		DestPath:   path,
	})
}

// routeWithRateLimit applies the rate-limited handler only to POST /api/secrets;
// everything else passes through the bare mux. We keep this here rather than
// inside the limiter so the limiter package stays free of route knowledge.
func routeWithRateLimit(mux *http.ServeMux, limited http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/secrets" {
			limited.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// deriveWebAuthn returns the WebAuthn relying-party ID and origin for the
// configured base URL. RPID can be overridden via GOASH_RP_ID for setups
// where the WebAuthn origin differs from the canonical hostname.
func deriveWebAuthn(baseURL string) (rpID, origin string) {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return "", ""
	}
	origin = u.Scheme + "://" + u.Host
	rpID = u.Hostname()
	if override := os.Getenv("GOASH_RP_ID"); override != "" {
		rpID = override
	}
	return rpID, origin
}
