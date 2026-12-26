package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/classify"
)

type sarifRule struct {
	ID               string           `json:"id"`
	ShortDescription sarifMessageText `json:"shortDescription"`
}

type sarifMessageText struct {
	Text string `json:"text"`
}

// RenderSARIF serializes flagged LAN devices (medium/high risk) and active
// UPnP IGD router port-forwards into a SARIF 2.1.0 document.
func RenderSARIF(snap baseline.Snapshot, version string) (string, error) {
	if version == "" {
		version = "dev"
	}
	rules := []sarifRule{
		{ID: "airghost/unauth-rtsp", ShortDescription: sarifMessageText{Text: "Unauthenticated RTSP video stream accessible on LAN"}},
		{ID: "airghost/camera-detected", ShortDescription: sarifMessageText{Text: "Camera or video surveillance device detected on LAN"}},
		{ID: "airghost/matter-open-commissioning", ShortDescription: sarifMessageText{Text: "Matter IoT device advertising an open commissioning window"}},
		{ID: "airghost/exposed-debug-port", ShortDescription: sarifMessageText{Text: "Insecure Telnet or ADB management port exposed on LAN"}},
		{ID: "airghost/lan-device-risk", ShortDescription: sarifMessageText{Text: "Elevated LAN privacy or security exposure"}},
		{ID: "airghost/upnp-port-forward", ShortDescription: sarifMessageText{Text: "Active UPnP IGD router port-forward mapping"}},
	}

	results := make([]map[string]any, 0)
	for _, d := range snap.Devices {
		if d.Risk != "high" && d.Risk != "medium" {
			continue
		}
		level := "warning"
		if d.Risk == "high" {
			level = "error"
		}
		ruleID := chooseSARIFRuleID(d)
		summary := strings.Join(d.Reasons, "; ")
		if summary == "" {
			summary = fmt.Sprintf("%s device (%s) flagged as %s risk (score %d)", d.Kind, d.Vendor, d.Risk, d.RiskScore)
		}
		results = append(results, map[string]any{
			"ruleId": ruleID,
			"level":  level,
			"message": map[string]any{
				"text": fmt.Sprintf("%s (%s, %s): %s", d.IP, d.Vendor, d.Kind, summary),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": "lan://" + d.IP},
					},
					"logicalLocations": []map[string]any{
						{
							"name":               d.IP,
							"fullyQualifiedName": fmt.Sprintf("%s/%s", d.Vendor, d.IP),
							"kind":               d.Kind,
						},
					},
				},
			},
			"properties": map[string]any{
				"ip":         d.IP,
				"mac":        d.MAC,
				"vendor":     d.Vendor,
				"kind":       d.Kind,
				"risk":       d.Risk,
				"risk_score": d.RiskScore,
				"confidence": d.Confidence,
			},
		})
	}

	for _, pm := range snap.PortMappings {
		if !pm.Enabled {
			continue
		}
		results = append(results, map[string]any{
			"ruleId": "airghost/upnp-port-forward",
			"level":  "warning",
			"message": map[string]any{
				"text": fmt.Sprintf("UPnP IGD forwards %s/%d -> %s:%d (%s)", pm.Protocol, pm.ExternalPort, pm.InternalClient, pm.InternalPort, pm.Description),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": "lan://" + pm.InternalClient},
					},
				},
			},
			"properties": map[string]any{
				"protocol":        pm.Protocol,
				"external_port":   pm.ExternalPort,
				"internal_client": pm.InternalClient,
				"internal_port":   pm.InternalPort,
				"description":     pm.Description,
			},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "airghost",
						"version":        version,
						"informationUri": "https://github.com/Uhudsavasindankacanokcu2/airghost",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}

	buf, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(buf) + "\n", nil
}

// WriteSARIF writes the rendered SARIF 2.1.0 document to path with 0600 permissions.
func WriteSARIF(path string, snap baseline.Snapshot, version string) error {
	out, err := RenderSARIF(snap, version)
	if err != nil {
		return err
	}
	return os.WriteFile(path, []byte(out), 0o600)
}

func chooseSARIFRuleID(d classify.Device) string {
	joined := strings.ToLower(strings.Join(d.Reasons, " "))
	switch {
	case strings.Contains(joined, "unauthenticated rtsp"):
		return "airghost/unauth-rtsp"
	case d.Matter != nil && d.Matter.CommissioningOpen:
		return "airghost/matter-open-commissioning"
	case d.Kind == "camera":
		return "airghost/camera-detected"
	case strings.Contains(joined, "telnet") || strings.Contains(joined, "adb"):
		return "airghost/exposed-debug-port"
	default:
		return "airghost/lan-device-risk"
	}
}
