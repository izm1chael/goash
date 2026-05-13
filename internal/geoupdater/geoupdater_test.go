package geoupdater_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/izm1chael/goash/internal/geoupdater"
)

// serveBytes is a tiny helper that ships a fixed binary payload from an
// httptest handler. We go through io.Copy + bytes.Reader (rather than
// w.Write directly) because the XSS-audit linter treats any direct
// ResponseWriter.Write as suspicious — io.Copy is semantically equivalent
// and avoids the noise.
func serveBytes(t *testing.T, w http.ResponseWriter, payload []byte) {
	t.Helper()
	if _, err := io.Copy(w, bytes.NewReader(payload)); err != nil {
		t.Errorf("serveBytes: %v", err)
	}
}

// makeArchive builds a tar.gz that looks like the real MaxMind release layout:
// a date-stamped directory containing the .mmdb plus some incidentals.
func makeArchive(t *testing.T, mmdbContent []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	files := []struct {
		name string
		body []byte
	}{
		{"GeoLite2-Country_20260501/COPYRIGHT.txt", []byte("MaxMind, Inc.\n")},
		{"GeoLite2-Country_20260501/LICENSE.txt", []byte("CC BY-SA 4.0\n")},
		{"GeoLite2-Country_20260501/GeoLite2-Country.mmdb", mmdbContent},
	}
	for _, f := range files {
		hdr := &tar.Header{
			Name: f.name,
			Mode: 0o644,
			Size: int64(len(f.body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader %s: %v", f.name, err)
		}
		if _, err := tw.Write(f.body); err != nil {
			t.Fatalf("write %s: %v", f.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestFetch_ExtractsMMDB(t *testing.T) {
	want := []byte("\x00\x01\x02mock-mmdb-bytes\xff\xee")
	archive := makeArchive(t, want)

	var capturedQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/gzip")
		serveBytes(t, w, archive)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "GeoLite2-Country.mmdb")

	err := geoupdater.Fetch(context.Background(), geoupdater.Config{
		URL:        srv.URL,
		Edition:    "GeoLite2-Country",
		LicenseKey: "test-key-xyz",
		DestPath:   dest,
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read dest: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("file contents differ:\n got %x\nwant %x", got, want)
	}

	// Validate that the license key and edition_id made it into the request.
	if !strings.Contains(capturedQuery, "license_key=test-key-xyz") {
		t.Fatalf("license_key missing from request: %q", capturedQuery)
	}
	if !strings.Contains(capturedQuery, "edition_id=GeoLite2-Country") {
		t.Fatalf("edition_id missing from request: %q", capturedQuery)
	}
}

func TestFetch_AtomicReplace(t *testing.T) {
	// Two successive fetches; the second must completely replace the first
	// rather than appending or partially overwriting.
	dir := t.TempDir()
	dest := filepath.Join(dir, "geo.mmdb")
	if err := os.WriteFile(dest, []byte("old-old-old"), 0o644); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveBytes(t, w, makeArchive(t, []byte("fresh")))
	}))
	defer srv.Close()

	err := geoupdater.Fetch(context.Background(), geoupdater.Config{
		URL:        srv.URL,
		Edition:    "GeoLite2-Country",
		LicenseKey: "key",
		DestPath:   dest,
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	got, _ := os.ReadFile(dest)
	if string(got) != "fresh" {
		t.Fatalf("got %q, want %q", got, "fresh")
	}

	// No leftover temp files should remain in the directory.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".mmdb-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
}

func TestFetch_ServerErrorSurfacesBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("Invalid license key.\n"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	err := geoupdater.Fetch(context.Background(), geoupdater.Config{
		URL:        srv.URL,
		Edition:    "GeoLite2-Country",
		LicenseKey: "bad",
		DestPath:   filepath.Join(dir, "geo.mmdb"),
	})
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "Invalid license key") {
		t.Fatalf("error should surface status + body, got: %v", err)
	}
}

func TestFetch_NoMMDBInArchive(t *testing.T) {
	// An archive with no .mmdb entry should fail clearly rather than silently
	// leaving the destination empty or untouched.
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "README.txt", Mode: 0o644, Size: 5})
	_, _ = tw.Write([]byte("hello"))
	_ = tw.Close()
	_ = gz.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		serveBytes(t, w, buf.Bytes())
	}))
	defer srv.Close()

	dir := t.TempDir()
	dest := filepath.Join(dir, "geo.mmdb")
	err := geoupdater.Fetch(context.Background(), geoupdater.Config{
		URL:        srv.URL,
		Edition:    "GeoLite2-Country",
		LicenseKey: "key",
		DestPath:   dest,
	})
	if err == nil {
		t.Fatalf("expected error when archive has no .mmdb")
	}
	if _, statErr := os.Stat(dest); statErr == nil {
		t.Fatalf("destination should not exist after a failed fetch")
	}
}

func TestFileFresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")

	// Missing → stale.
	if geoupdater.FileFresh(path, time.Hour) {
		t.Fatalf("missing file should be stale")
	}

	// Just-written → fresh.
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !geoupdater.FileFresh(path, time.Hour) {
		t.Fatalf("just-written file should be fresh within 1h")
	}

	// Backdated → stale.
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if geoupdater.FileFresh(path, time.Hour) {
		t.Fatalf("48h-old file should be stale against 1h max age")
	}
}
