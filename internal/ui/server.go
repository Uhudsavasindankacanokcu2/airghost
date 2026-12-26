package ui

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
)

//go:embed static/index.html
var staticFS embed.FS

// ScanFunc runs a LAN snapshot on demand.
type ScanFunc func() baseline.Snapshot

// NewHandler serves the embedded topology dashboard and JSON/Markdown scan endpoints.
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
	mux.HandleFunc("/api/scan.md", func(w http.ResponseWriter, r *http.Request) {
		snap := scan()
		var b strings.Builder
		fmt.Fprintf(&b, "# airghost LAN privacy report\n\n- Gateway: `%s`\n- Devices: %d\n\n", snap.Gateway, len(snap.Devices))
		b.WriteString("| IP | MAC | Vendor | Kind | Risk | Score | Reasons |\n")
		b.WriteString("| --- | --- | --- | --- | --- | ---: | --- |\n")
		for _, d := range snap.Devices {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %s |\n",
				d.IP, d.MAC, d.Vendor, d.Kind, d.Risk, d.RiskScore, strings.Join(d.Reasons, "; "))
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="airghost-scan.md"`)
		_, _ = w.Write([]byte(b.String()))
	})
	return mux
}
