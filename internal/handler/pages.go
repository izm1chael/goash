package handler

import (
	"html/template"
	"io/fs"
	"net/http"

	"github.com/izm1chael/goash/web"
)

// Pages bundles the parsed templates. Templates are parsed once at startup
// from the embedded FS so the binary stays self-contained.
type Pages struct {
	index *template.Template
	claim *template.Template
}

// LoadPages parses all templates from web.FS.
func LoadPages() (*Pages, error) {
	tpl := func(name string) (*template.Template, error) {
		b, err := fs.ReadFile(web.FS, "templates/"+name)
		if err != nil {
			return nil, err
		}
		return template.New(name).Parse(string(b))
	}
	idx, err := tpl("index.html")
	if err != nil {
		return nil, err
	}
	claim, err := tpl("claim.html")
	if err != nil {
		return nil, err
	}
	return &Pages{index: idx, claim: claim}, nil
}

// MountPages registers the page and static-asset routes.
func (h *Handlers) MountPages(mux *http.ServeMux, p *Pages) {
	staticFS, err := fs.Sub(web.FS, "static")
	if err != nil {
		panic(err) // embed contents are known at compile time; this is a bug if it happens
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = p.index.Execute(w, map[string]bool{
			"GeoConfigured":     h.GeoConfigured(),
			"PasskeyConfigured": h.PasskeyConfigured(),
		})
	})

	mux.HandleFunc("GET /s/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		// We do not check whether the secret exists here — that would leak
		// information about which IDs are live. The claim page renders the
		// same shell for valid, missing, and burned IDs; the reveal step
		// surfaces the actual outcome.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = p.claim.Execute(w, map[string]string{"ID": id})
	})
}
