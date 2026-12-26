package report

import (
	"encoding/json"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/classify"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/discover"
)

func TestRenderSARIF(t *testing.T) {
	snap := baseline.Snapshot{
		Gateway: "192.168.1.1",
		Devices: []classify.Device{
			{
				IP:         "192.168.1.1",
				Vendor:     "Ubiquiti",
				Kind:       "router",
				Risk:       "low",
				RiskScore:  0,
				Confidence: "low",
			},
			{
				IP:         "192.168.1.50",
				MAC:        "00:12:12:AA:BB:CC",
				Vendor:     "Hikvision",
				Kind:       "camera",
				Risk:       "high",
				RiskScore:  100,
				Confidence: "high",
				Reasons:    []string{"CRITICAL: unauthenticated RTSP video stream accessible without password"},
			},
			{
				IP:         "192.168.1.60",
				Vendor:     "Aqara (Lumi)",
				Kind:       "iot_sensor",
				Risk:       "medium",
				RiskScore:  35,
				Confidence: "medium",
				Matter:     &discover.MatterInfo{Role: "matter_commissionable", CommissioningOpen: true},
				Reasons:    []string{"Matter commissioning window open (_matterc._udp / CM!=0)"},
			},
		},
		PortMappings: []discover.PortMapping{
			{Protocol: "TCP", ExternalPort: 8080, InternalClient: "192.168.1.50", InternalPort: 80, Description: "cam-http", Enabled: true},
		},
	}

	raw, err := RenderSARIF(snap, "1.4.0")
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v\n%s", err, raw)
	}
	if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 {
		t.Fatalf("unexpected SARIF envelope: %+v", parsed)
	}
	if len(parsed.Runs[0].Results) != 3 {
		t.Fatalf("expected 3 SARIF results (camera + matter + upnp), got %d: %+v", len(parsed.Runs[0].Results), parsed.Runs[0].Results)
	}
	if parsed.Runs[0].Results[0].RuleID != "airghost/unauth-rtsp" || parsed.Runs[0].Results[0].Level != "error" {
		t.Fatalf("unexpected first result: %+v", parsed.Runs[0].Results[0])
	}
	if parsed.Runs[0].Results[1].RuleID != "airghost/matter-open-commissioning" {
		t.Fatalf("unexpected second result: %+v", parsed.Runs[0].Results[1])
	}
	if parsed.Runs[0].Results[2].RuleID != "airghost/upnp-port-forward" {
		t.Fatalf("unexpected third result: %+v", parsed.Runs[0].Results[2])
	}
}
