package classify

import (
	"strings"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/discover"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/oui"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/probe"
)

// Device represents one enriched LAN host after discovery and classification.
type Device struct {
	IP           string           `json:"ip"`
	MAC          string           `json:"mac,omitempty"`
	Vendor       string           `json:"vendor"`
	Hostname     string           `json:"hostname,omitempty"`
	FriendlyName string           `json:"friendly_name,omitempty"`
	Model        string           `json:"model,omitempty"`
	Kind         string           `json:"kind"` // camera, smart_tv, smart_speaker, iot_sensor, router, nas, printer, workstation, mobile, unknown
	IsGateway    bool             `json:"is_gateway,omitempty"`
	Services     []string         `json:"services,omitempty"`
	TXT          []string         `json:"txt,omitempty"`
	Ports        []probe.PortInfo `json:"ports,omitempty"`
	Risk         string           `json:"risk"` // low, medium, high
	Reasons      []string         `json:"reasons,omitempty"`
}

var cameraKeywords = []string{
	"camera", "ipcam", "ipc-", "nvr", "dvr", "rtsp", "onvif", "webcam",
	"hikvision", "dahua", "reolink", "wyze", "foscam", "amcrest", "ezviz", "arlo", "eufy", "ring",
}

// Classify assigns a deterministic device Kind, Risk, and explainable Reasons.
func Classify(arp discover.ARPEntry, mdns *discover.MDNSRecord, ssdp *discover.SSDPDevice, ports []probe.PortInfo, gatewayIP string, airbnbMode bool) Device {
	vendor := arp.Vendor
	if vendor.Vendor == "" && arp.MAC != "" {
		vendor = oui.Lookup(arp.MAC)
	}
	if vendor.Vendor == "" {
		vendor.Vendor = "Unknown"
		vendor.Hint = "unknown"
	}

	dev := Device{
		IP:        arp.IP,
		MAC:       arp.MAC,
		Vendor:    vendor.Vendor,
		IsGateway: gatewayIP != "" && arp.IP == gatewayIP,
		Ports:     ports,
		Risk:      "low",
	}

	if mdns != nil {
		dev.Hostname = mdns.Hostname
		dev.Services = mdns.Services
		dev.TXT = mdns.TXT
	}
	if ssdp != nil {
		dev.FriendlyName = ssdp.FriendlyName
		dev.Model = ssdp.ModelName
		if dev.Vendor == "Unknown" && ssdp.Manufacturer != "" {
			dev.Vendor = ssdp.Manufacturer
		}
	}

	// Build lowercase corpus across all gathered identity fields.
	var parts []string
	parts = append(parts, dev.Vendor, dev.Hostname, dev.FriendlyName, dev.Model)
	parts = append(parts, dev.Services...)
	parts = append(parts, dev.TXT...)
	for _, p := range ports {
		parts = append(parts, p.Title, p.Server, p.TLSCN)
	}
	corpus := strings.ToLower(strings.Join(parts, " "))

	hasRTSP := false
	hasTelnet := false
	hasADB := false
	hasMQTT := false
	for _, p := range ports {
		switch p.Port {
		case 554, 8554:
			hasRTSP = true
		case 23:
			hasTelnet = true
		case 5555:
			hasADB = true
		case 1883:
			hasMQTT = true
		}
	}

	// Kind classification.
	hasCamKeyword := false
	for _, kw := range cameraKeywords {
		if strings.Contains(corpus, kw) {
			hasCamKeyword = true
			break
		}
	}

	switch {
	case dev.IsGateway:
		dev.Kind = "router"
	case vendor.Hint == "camera" || hasRTSP || hasCamKeyword:
		dev.Kind = "camera"
	case vendor.Hint == "nas":
		dev.Kind = "nas"
	case vendor.Hint == "printer" || hasService(dev.Services, "_ipp"):
		dev.Kind = "printer"
	case vendor.Hint == "tv" || hasService(dev.Services, "_googlecast") || strings.Contains(corpus, "tv"):
		dev.Kind = "smart_tv"
	case vendor.Hint == "audio":
		dev.Kind = "smart_speaker"
	case vendor.Hint == "iot" || hasMQTT || hasService(dev.Services, "_hap"):
		dev.Kind = "iot_sensor"
	case vendor.Hint == "network":
		dev.Kind = "router"
	case vendor.Hint == "compute" || hasService(dev.Services, "_airplay") || hasService(dev.Services, "_ssh"):
		dev.Kind = "workstation"
	case vendor.Hint == "mobile":
		dev.Kind = "mobile"
	default:
		dev.Kind = "unknown"
	}

	// Explainable risk flags.
	addRisk := func(level, reason string) {
		dev.Reasons = append(dev.Reasons, reason)
		if riskRank(level) > riskRank(dev.Risk) {
			dev.Risk = level
		}
	}

	if vendor.Hint == "camera" {
		if airbnbMode {
			addRisk("high", "camera hardware vendor OUI ("+vendor.Vendor+")")
		} else {
			addRisk("medium", "camera hardware vendor OUI ("+vendor.Vendor+")")
		}
	}
	if hasRTSP {
		addRisk("high", "RTSP video streaming port open (554/8554)")
	}
	if hasCamKeyword && vendor.Hint != "camera" {
		if airbnbMode {
			addRisk("high", "camera-related service/title/certificate detected")
		} else {
			addRisk("medium", "camera-related service/title/certificate detected")
		}
	}
	if hasTelnet {
		addRisk("high", "plaintext Telnet port 23 exposed")
	}
	if hasADB {
		addRisk("high", "Android Debug Bridge (ADB) port 5555 exposed")
	}
	if hasMQTT {
		addRisk("medium", "unencrypted MQTT broker port 1883 exposed")
	}

	return dev
}

func hasService(services []string, needle string) bool {
	for _, s := range services {
		if strings.Contains(strings.ToLower(s), needle) {
			return true
		}
	}
	return false
}

func riskRank(r string) int {
	switch r {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}
