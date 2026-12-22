package ui

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
)

//go:embed static/index.html
var staticFS embed.FS

// ScanFunc runs a LAN snapshot on demand.
type ScanFunc func() baseline.Snapshot

// NewHandler serves the embedded topology dashboard and JSON scan endpoint.
func NewHandler(scan ScanFunc) http.Handler {
	sub, _ := fs.Sub(staticFS, "static")
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})
	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		snap := scan()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("download") == "1" {
			w.Header().Set("Content-Disposition", `attachment; filename="airghost-scan.json"`)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(snap)
	})
	return mux
}
