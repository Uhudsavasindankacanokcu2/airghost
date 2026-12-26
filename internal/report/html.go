package report

import (
	"fmt"
	"html"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
)

// RenderHTML returns a self-contained, zero-CDN dark-theme HTML privacy report.
func RenderHTML(snap baseline.Snapshot, airbnb bool) string {
	highCams := 0
	for _, d := range snap.Devices {
		if d.Kind == "camera" && d.Risk == "high" {
			highCams++
		}
	}

	verdict := ""
	if airbnb {
		if highCams > 0 {
			verdict = fmt.Sprintf(`<div class="verdict warn">WARN &mdash; %d camera / video device(s) flagged on this network</div>`, highCams)
		} else {
			verdict = `<div class="verdict clear">CLEAR &mdash; no camera, RTSP, or ONVIF device detected</div>`
		}
	}

	var rows strings.Builder
	for _, d := range snap.Devices {
		color := "#3fb950"
		switch d.Risk {
		case "high":
			color = "#f85149"
		case "medium":
			color = "#d29922"
		}
		flags := "-"
		if len(d.Reasons) > 0 {
			flags = strings.Join(d.Reasons, "; ")
		}
		rows.WriteString(fmt.Sprintf(
			"<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td style=\"color:%s;font-weight:700\">%s</td><td>%s</td></tr>\n",
			html.EscapeString(d.IP),
			html.EscapeString(d.MAC),
			html.EscapeString(d.Vendor),
			html.EscapeString(d.Kind),
			d.RiskScore,
			color,
			html.EscapeString(strings.ToUpper(d.Risk)),
			html.EscapeString(flags),
		))
	}

	igdSection := ""
	if len(snap.PortMappings) > 0 {
		var pmRows strings.Builder
		for _, pm := range snap.PortMappings {
			pmRows.WriteString(fmt.Sprintf(
				"<tr><td>%s/%d</td><td>%s:%d</td><td>%s</td><td>%v</td></tr>\n",
				html.EscapeString(pm.Protocol),
				pm.ExternalPort,
				html.EscapeString(pm.InternalClient),
				pm.InternalPort,
				html.EscapeString(pm.Description),
				pm.Enabled,
			))
		}
		igdSection = fmt.Sprintf(
			`<h2>UPnP IGD Router Port-Forwards (%d)</h2><table><thead><tr><th>External</th><th>Internal Target</th><th>Description</th><th>Enabled</th></tr></thead><tbody>%s</tbody></table>`,
			len(snap.PortMappings), pmRows.String(),
		)
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>airghost LAN privacy report</title>
<style>
  body { background:#0d1117; color:#e6edf3; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; margin:24px; font-size:13px; }
  h1 { font-size:18px; margin:0 0 6px; } h2 { font-size:14px; margin:24px 0 8px; color:#c9d1d9; }
  .meta { color:#8b949e; margin-bottom:16px; }
  .verdict { padding:12px 16px; border-radius:8px; font-weight:600; margin-bottom:18px; border:1px solid; }
  .verdict.clear { background:#0f1d18; border-color:#238636; color:#3fb950; }
  .verdict.warn { background:#2a1215; border-color:#da3633; color:#f85149; }
  table { width:100%%; border-collapse:collapse; background:#161b22; border:1px solid #30363d; }
  th, td { padding:9px 12px; border-bottom:1px solid #21262d; text-align:left; vertical-align:top; }
  th { color:#8b949e; font-size:11px; text-transform:uppercase; }
</style>
</head>
<body>
<h1>airghost LAN privacy report</h1>
<div class="meta">Gateway: %s &middot; Devices: %d &middot; Generated: %s</div>
%s
<h2>Discovered Devices</h2>
<table>
<thead><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Kind</th><th>Score</th><th>Risk</th><th>Signals</th></tr></thead>
<tbody>
%s
</tbody>
</table>
%s
</body>
</html>
`,
		html.EscapeString(snap.Gateway),
		len(snap.Devices),
		html.EscapeString(snap.Timestamp.Format("2006-01-02 15:04:05 UTC")),
		verdict,
		rows.String(),
		igdSection,
	)
}
