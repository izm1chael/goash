// Package web exposes the embedded HTML templates and static assets for the
// goash UI. Embedding keeps the binary self-contained — `docker run goash`
// needs no volume mounts for the UI.
package web

import "embed"

//go:embed templates static
var FS embed.FS
