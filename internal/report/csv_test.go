package report

import (
	"encoding/csv"
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/classify"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/probe"
)

func TestRenderCSV(t *testing.T) {
	snap := baseline.Snapshot{
		Gateway: "192.168.1.1",
		Devices: []classify.Device{
			{
				IP:        "192.168.1.50",
				MAC:       "00:12:12:AA:BB:CC",
				Vendor:    "Hikvision",
				Kind:      "camera",
				Hostname:  "cam-01.local",
				Risk:      "high",
				RiskScore: 100,
				Ports:     []probe.PortInfo{{Port: 554}, {Port: 8000}},
				Reasons:   []string{"unauthenticated RTSP", "camera OUI"},
			},
		},
	}
	out, err := RenderCSV(snap)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected header + 1 row, got %d", len(recs))
	}
	if recs[0][0] != "ip" || recs[1][0] != "192.168.1.50" || recs[1][7] != "554;8000" {
		t.Fatalf("unexpected CSV rows: %+v", recs)
	}
}
