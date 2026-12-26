package report

import (
	"encoding/csv"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
)

// RenderCSV serializes a scan snapshot into a flat RFC 4180 CSV inventory.
func RenderCSV(snap baseline.Snapshot) (string, error) {
	var b strings.Builder
	w := csv.NewWriter(&b)
	if err := w.Write([]string{
		"ip", "mac", "vendor", "kind", "hostname", "risk_level", "risk_score", "open_ports", "flags",
	}); err != nil {
		return "", err
	}
	for _, d := range snap.Devices {
		ports := make([]string, 0, len(d.Ports))
		for _, p := range d.Ports {
			ports = append(ports, fmt.Sprintf("%d", p.Port))
		}
		if err := w.Write([]string{
			d.IP,
			d.MAC,
			d.Vendor,
			d.Kind,
			d.Hostname,
			d.Risk,
			strconv.Itoa(d.RiskScore),
			strings.Join(ports, ";"),
			strings.Join(d.Reasons, "; "),
		}); err != nil {
			return "", err
		}
	}
	w.Flush()
	return b.String(), w.Error()
}

// WriteCSV writes the rendered CSV inventory to path with owner-only permissions.
func WriteCSV(path string, snap baseline.Snapshot) error {
	out, err := RenderCSV(snap)
	if err != nil {
		return err
	}
	return os.WriteFile(path, []byte(out), 0o600)
}
