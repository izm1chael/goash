// Package geoupdater fetches MaxMind GeoLite2 mmdb databases on a schedule
// and atomically swaps them into place so the running server can pick up the
// new data without restarting.
//
// MaxMind distributes GeoLite2 as a free download keyed on an account license
// key. The download URL pattern is:
//
//	https://download.maxmind.com/app/geoip_download
//	    ?edition_id=GeoLite2-Country&license_key=KEY&suffix=tar.gz
//
// The tar.gz contains a date-stamped directory holding the actual mmdb. We
// extract the mmdb to a tempfile next to the destination and rename it into
// place so concurrent readers either see the old file or the new file —
// never a torn write.
package geoupdater

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultURL is the MaxMind GeoIP download endpoint. Override via Config.URL
// in tests.
const DefaultURL = "https://download.maxmind.com/app/geoip_download"

// Config holds everything Fetch needs.
type Config struct {
	URL         string // base URL; defaults to DefaultURL
	Edition     string // e.g. "GeoLite2-Country"
	LicenseKey  string // MaxMind account license key
	DestPath    string // final file path on disk
	HTTPClient  *http.Client
	UserAgent   string
}

// Fetch downloads the configured edition and atomically replaces the file at
// DestPath. The HTTP request is bounded by ctx.
func Fetch(ctx context.Context, cfg Config) error {
	if cfg.Edition == "" {
		return errors.New("Edition is required")
	}
	if cfg.LicenseKey == "" {
		return errors.New("LicenseKey is required")
	}
	if cfg.DestPath == "" {
		return errors.New("DestPath is required")
	}
	if cfg.URL == "" {
		cfg.URL = DefaultURL
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 5 * time.Minute}
	}
	ua := cfg.UserAgent
	if ua == "" {
		ua = "goash-geoupdater/1"
	}

	q := url.Values{}
	q.Set("edition_id", cfg.Edition)
	q.Set("license_key", cfg.LicenseKey)
	q.Set("suffix", "tar.gz")
	reqURL := cfg.URL + "?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", ua)

	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// MaxMind returns 401 for bad license keys, 403 for revoked, 404 for
		// bad edition. Surface the body for diagnosis (it's usually short HTML).
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("download: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	return extractMMDB(resp.Body, cfg.DestPath)
}

// extractMMDB streams a tar.gz, finds the first .mmdb entry, and atomically
// writes it to destPath.
func extractMMDB(body io.Reader, destPath string) error {
	gz, err := gzip.NewReader(body)
	if err != nil {
		return fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return errors.New("no .mmdb file found in archive")
		}
		if err != nil {
			return fmt.Errorf("tar: %w", err)
		}
		if !strings.HasSuffix(hdr.Name, ".mmdb") {
			continue
		}

		dir := filepath.Dir(destPath)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		tmp, err := os.CreateTemp(dir, ".mmdb-*.tmp")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		// Bound the copy so a hostile server can't fill the disk. CopyN with
		// maxMMDBBytes+1 lets us detect oversize archives by checking whether
		// the limit was hit (we keep the +1 byte and size-check below).
		const maxMMDBBytes = 200 * 1024 * 1024 // 200 MiB
		if _, err := io.CopyN(tmp, tr, maxMMDBBytes+1); err != nil && !errors.Is(err, io.EOF) {
			tmp.Close()
			os.Remove(tmpPath)
			return fmt.Errorf("copy mmdb: %w", err)
		}
		if err := tmp.Close(); err != nil {
			os.Remove(tmpPath)
			return err
		}

		fi, err := os.Stat(tmpPath)
		if err != nil {
			os.Remove(tmpPath)
			return err
		}
		if fi.Size() > maxMMDBBytes {
			os.Remove(tmpPath)
			return fmt.Errorf("mmdb exceeds %d bytes", maxMMDBBytes)
		}
		if fi.Size() == 0 {
			os.Remove(tmpPath)
			return errors.New("mmdb is empty")
		}

		if err := os.Rename(tmpPath, destPath); err != nil {
			os.Remove(tmpPath)
			return fmt.Errorf("rename: %w", err)
		}
		return nil
	}
}

// FileFresh reports whether the file at path exists and was modified within
// maxAge. Missing files are reported as stale. Used to decide whether to skip
// a fetch on startup.
func FileFresh(path string, maxAge time.Duration) bool {
	fi, err := os.Stat(path)
	if err != nil {
		return false
	}
	return time.Since(fi.ModTime()) < maxAge
}

// Run starts a background loop that refreshes the mmdb on each tick. On each
// successful fetch it calls onUpdate so the caller can swap a hot reader.
// Returns when ctx is canceled. The first refresh runs after the first tick;
// callers should run an initial Fetch themselves on startup if they want the
// file present before serving requests.
func Run(ctx context.Context, cfg Config, interval time.Duration, onUpdate func()) {
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fetchCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			err := Fetch(fetchCtx, cfg)
			cancel()
			if err != nil {
				slog.Warn("geoip refresh failed", "err", err)
				continue
			}
			slog.Info("geoip refreshed", "path", cfg.DestPath)
			if onUpdate != nil {
				onUpdate()
			}
		}
	}
}
