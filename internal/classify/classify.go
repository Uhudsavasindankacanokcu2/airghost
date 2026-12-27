package classify

import (
	"strings"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/discover"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/oui"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/probe"
)

// Device represents one enriched LAN host after discovery and classification.
type Device struct {
	IP           string                `json:"ip"`
	IPv6         []string              `json:"ipv6,omitempty"`
	MAC          string                `json:"mac,omitempty"`
	Vendor       string                `json:"vendor"`
	Hostname     string                `json:"hostname,omitempty"`
	FriendlyName string                `json:"friendly_name,omitempty"`
	Model        string                `json:"model,omitempty"`
	Kind         string                `json:"kind"` // camera, smart_tv, smart_speaker, iot_sensor, router, nas, printer, workstation, mobile, unknown
	IsGateway    bool                  `json:"is_gateway,omitempty"`
	Services     []string              `json:"services,omitempty"`
	TXT          []string              `json:"txt,omitempty"`
	ONVIF        *discover.ONVIFDevice `json:"onvif,omitempty"`
	Tuya         *discover.TuyaDevice  `json:"tuya,omitempty"`
	Matter       *discover.MatterInfo  `json:"matter,omitempty"`
	HomeKit      *discover.HomeKitInfo `json:"homekit,omitempty"`
	Ports        []probe.PortInfo      `json:"ports,omitempty"`
	Risk         string                `json:"risk"`       // low, medium, high
	RiskScore    int                   `json:"risk_score"` // 0..100
	Confidence   string                `json:"confidence"` // low, medium, high
	Reasons      []string              `json:"reasons,omitempty"`
}

var cameraKeywords = []string{
	"camera", "ipcam", "ipc-", "nvr", "dvr", "rtsp", "onvif", "webcam",
	"hikvision", "dahua", "reolink", "wyze", "foscam", "amcrest", "ezviz", "arlo", "eufy", "ring",
	"uniview", "lorex", "swann", "blink", "hanwha", "vivotek", "mobotix", "pelco",
}

// Classify assigns a deterministic device Kind, Risk, RiskScore, Confidence, and explainable Reasons.
func Classify(arp discover.ARPEntry, mdns *discover.MDNSRecord, ssdp *discover.SSDPDevice, ports []probe.PortInfo, gatewayIP string, airbnbMode bool) Device {
	return ClassifyFull(arp, mdns, ssdp, nil, ports, gatewayIP, airbnbMode)
}

// ClassifyFull enriches classification with optional WS-Discovery ONVIF metadata.
func ClassifyFull(arp discover.ARPEntry, mdns *discover.MDNSRecord, ssdp *discover.SSDPDevice, onvif *discover.ONVIFDevice, ports []probe.PortInfo, gatewayIP string, airbnbMode bool) Device {
	vendor := arp.Vendor
	if vendor.Vendor == "" && arp.MAC != "" {
		vendor = oui.Lookup(arp.MAC)
	}
	if vendor.Vendor == "" {
		vendor.Vendor = "Unknown"
		vendor.Hint = "unknown"
	}

	dev := Device{
		IP:         arp.IP,
		MAC:        arp.MAC,
		Vendor:     vendor.Vendor,
		IsGateway:  gatewayIP != "" && arp.IP == gatewayIP,
		ONVIF:      onvif,
		Ports:      ports,
		Risk:       "low",
		Confidence: "low",
	}

	if mdns != nil {
		dev.Hostname = mdns.Hostname
		dev.IPv6 = append(dev.IPv6, mdns.IPv6...)
		dev.Services = mdns.Services
		dev.TXT = mdns.TXT
		for _, kv := range mdns.TXT {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			kl := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			if val == "" {
				continue
			}
			if dev.MAC == "" && kl == "deviceid" {
				norm := oui.NormalizeMAC(val)
				if len(norm) == 17 {
					dev.MAC = norm
					if dev.Vendor == "Unknown" {
						vendor = oui.Lookup(norm)
						dev.Vendor = vendor.Vendor
					}
				}
			} else if dev.Model == "" && (kl == "model" || kl == "md") {
				dev.Model = val
			}
		}
		if (dev.Vendor == "Unknown" || dev.Vendor == "Private / Randomized MAC") &&
			(strings.HasPrefix(dev.Model, "Mac") ||
				strings.HasPrefix(dev.Model, "iPhone") ||
				strings.HasPrefix(dev.Model, "iPad") ||
				strings.HasPrefix(dev.Model, "AppleTV") ||
				hasService(dev.Services, "_airplay") ||
				hasService(dev.Services, "_companion-link")) {
			dev.Vendor = "Apple"
		}
		if mi := discover.ParseMatterFromMDNS(mdns.Services, mdns.TXT); mi != nil {
			dev.Matter = mi
			if (dev.Vendor == "Unknown" || dev.Vendor == "Private / Randomized MAC") && mi.VendorName != "" {
				dev.Vendor = mi.VendorName
			}
			if dev.Model == "" && mi.ModelName != "" {
				dev.Model = mi.ModelName
			}
		}
		if hk := discover.ParseHomeKitFromMDNS(mdns.Services, mdns.TXT); hk != nil {
			dev.HomeKit = hk
			if dev.Model == "" && hk.Model != "" {
				dev.Model = hk.Model
			}
		}
		if svcVendor, _ := inferFromMDNSServices(dev.Services); svcVendor != "" && (dev.Vendor == "Unknown" || dev.Vendor == "Private / Randomized MAC") {
			dev.Vendor = svcVendor
		}
	}
	if ssdp != nil {
		dev.FriendlyName = ssdp.FriendlyName
		dev.Model = ssdp.ModelName
		if dev.Vendor == "Unknown" && ssdp.Manufacturer != "" {
			dev.Vendor = ssdp.Manufacturer
		}
	}
	if onvif != nil {
		if dev.FriendlyName == "" && onvif.Name != "" {
			dev.FriendlyName = onvif.Name
		}
		if dev.Model == "" && onvif.Hardware != "" {
			dev.Model = onvif.Hardware
		}
	}

	var parts []string
	parts = append(parts, dev.Vendor, dev.Hostname, dev.FriendlyName, dev.Model)
	parts = append(parts, dev.Services...)
	parts = append(parts, dev.TXT...)
	if onvif != nil {
		parts = append(parts, onvif.Types, onvif.Name, onvif.Hardware)
		parts = append(parts, onvif.Scopes...)
	}
	for _, p := range ports {
		parts = append(parts, p.Title, p.Server, p.Banner, p.TLSCN, p.TLSOrg, p.AuthRealm)
		parts = append(parts, p.TLSSANs...)
	}
	corpus := strings.ToLower(strings.Join(parts, " "))

	// Enrich vendor/kind hints from X.509 CN/Org/SANs and mDNS service types when MAC is randomized or unknown.
	tlsVendor, tlsKind := inferFromTLSCert(ports)
	if tlsVendor != "" && (dev.Vendor == "Unknown" || dev.Vendor == "Private / Randomized MAC") {
		dev.Vendor = tlsVendor
	}
	_, svcKind := inferFromMDNSServices(dev.Services)

	hasRTSP := false
	hasRTSPBanner := false
	hasUnauthRTSP := false
	hasTelnet := false
	hasADB := false
	hasMQTT := false
	hasCamSDK := false
	hasHA := false
	for _, p := range ports {
		switch p.Port {
		case 554, 8554:
			hasRTSP = true
			if strings.Contains(strings.ToUpper(p.Banner), "RTSP/") {
				hasRTSPBanner = true
			}
			if p.RTSPAuth == "unauthenticated" {
				hasUnauthRTSP = true
			}
		case 23, 2323:
			hasTelnet = true
		case 5555:
			hasADB = true
		case 1883:
			hasMQTT = true
		case 8000, 37777:
			hasCamSDK = true
		case 8123:
			hasHA = true
		}
	}

	hasCamKeyword := false
	for _, kw := range cameraKeywords {
		if strings.Contains(corpus, kw) {
			hasCamKeyword = true
			break
		}
	}
	hasONVIF := onvif != nil || hasService(dev.Services, "_onvif") || hasService(dev.Services, "_axis-video")
	hasHomeKitCamera := dev.HomeKit != nil && (dev.HomeKit.CategoryID == 17 || dev.HomeKit.CategoryID == 18)

	switch {
	case dev.IsGateway:
		dev.Kind = "router"
	case vendor.Hint == "camera" || tlsKind == "camera" || hasRTSP || hasONVIF || hasCamSDK || hasCamKeyword || hasHomeKitCamera:
		dev.Kind = "camera"
	case vendor.Hint == "nas" || tlsKind == "nas":
		dev.Kind = "nas"
	case vendor.Hint == "printer" || svcKind == "printer" || hasService(dev.Services, "_ipp"):
		dev.Kind = "printer"
	case vendor.Hint == "tv" || tlsKind == "smart_tv" || svcKind == "smart_tv" || hasService(dev.Services, "_googlecast") || strings.Contains(corpus, "tv"):
		dev.Kind = "smart_tv"
	case vendor.Hint == "audio" || tlsKind == "smart_speaker" || svcKind == "smart_speaker":
		dev.Kind = "smart_speaker"
	case vendor.Hint == "iot" || tlsKind == "iot_sensor" || svcKind == "iot_sensor" || hasMQTT || hasHA || hasService(dev.Services, "_hap") || hasService(dev.Services, "_matter") || hasService(dev.Services, "_homekit") || (dev.Matter != nil && dev.Matter.Role != "thread_border_router"):
		dev.Kind = "iot_sensor"
	case vendor.Hint == "network" || tlsKind == "router" || (dev.Matter != nil && dev.Matter.Role == "thread_border_router"):
		dev.Kind = "router"
	case vendor.Hint == "compute" || hasService(dev.Services, "_airplay") || hasService(dev.Services, "_ssh"):
		dev.Kind = "workstation"
	case vendor.Hint == "mobile":
		dev.Kind = "mobile"
	default:
		dev.Kind = "unknown"
	}

	// Risk score & explainable reasons.
	score := 0
	signals := 0
	addRisk := func(level string, pts int, reason string) {
		dev.Reasons = append(dev.Reasons, reason)
		score += pts
		signals++
		if riskRank(level) > riskRank(dev.Risk) {
			dev.Risk = level
		}
	}

	if vendor.Hint == "camera" {
		if airbnbMode {
			addRisk("high", 45, "camera hardware vendor OUI ("+vendor.Vendor+")")
		} else {
			addRisk("medium", 35, "camera hardware vendor OUI ("+vendor.Vendor+")")
		}
	}
	if hasONVIF {
		addRisk("high", 45, "ONVIF WS-Discovery camera/NVR responded")
		signals++
	}
	if hasUnauthRTSP {
		addRisk("high", 100, "CRITICAL: unauthenticated RTSP video stream accessible without password")
		signals++
	} else if hasRTSP {
		pts := 40
		msg := "RTSP video streaming port open (554/8554)"
		if hasRTSPBanner {
			pts = 50
			msg = "confirmed RTSP video server responding (554/8554)"
			signals++
		}
		addRisk("high", pts, msg)
	}
	if dev.Tuya != nil {
		label := "Tuya local UDP beacon detected"
		if dev.Tuya.ProductKey != "" {
			label += " (productKey=" + dev.Tuya.ProductKey + ")"
		}
		if airbnbMode {
			addRisk("high", 45, label)
		} else {
			addRisk("medium", 30, label)
		}
	}
	if hasCamSDK {
		addRisk("high", 35, "proprietary camera SDK port open (8000/37777)")
	}
	if hasCamKeyword && vendor.Hint != "camera" && !hasONVIF {
		if airbnbMode {
			addRisk("high", 30, "camera-related service/title/certificate detected")
		} else {
			addRisk("medium", 25, "camera-related service/title/certificate detected")
		}
	}
	if hasTelnet {
		addRisk("high", 35, "plaintext Telnet port exposed (23/2323)")
	}
	if hasADB {
		addRisk("high", 35, "Android Debug Bridge (ADB) port 5555 exposed")
	}
	if hasMQTT {
		addRisk("medium", 20, "unencrypted MQTT broker port 1883 exposed")
	}
	if dev.Matter != nil && dev.Matter.CommissioningOpen {
		msg := "Matter commissioning window open (_matterc._udp / CM!=0)"
		if dev.Matter.VendorName != "" {
			msg += " (" + dev.Matter.VendorName + ")"
		}
		if airbnbMode {
			addRisk("high", 45, msg)
		} else {
			addRisk("medium", 35, msg)
		}
	}
	if hasHomeKitCamera {
		msg := "HomeKit camera category advertised"
		if dev.HomeKit != nil && dev.HomeKit.Category != "" {
			msg += " (" + dev.HomeKit.Category + ")"
		}
		if airbnbMode {
			addRisk("high", 40, msg)
		} else {
			addRisk("medium", 30, msg)
		}
	}
	if dev.HomeKit != nil && dev.HomeKit.Unpaired {
		msg := "HomeKit accessory unpaired (sf=1, pairing open)"
		if dev.HomeKit.Category != "" {
			msg += " [" + dev.HomeKit.Category + "]"
		}
		if airbnbMode {
			addRisk("high", 35, msg)
		} else {
			addRisk("medium", 20, msg)
		}
	}

	if score > 100 {
		score = 100
	}
	dev.RiskScore = score
	switch {
	case signals >= 2:
		dev.Confidence = "high"
	case signals == 1:
		dev.Confidence = "medium"
	default:
		dev.Confidence = "low"
	}

	if dev.Vendor == "Unknown" && len(tlsVendor) > 0 {
		dev.Vendor = tlsVendor
	}
	return dev
}

func inferFromTLSCert(ports []probe.PortInfo) (vendor, kind string) {
	var b strings.Builder
	for _, p := range ports {
		if p.TLSCN == "" && p.TLSOrg == "" && len(p.TLSSANs) == 0 {
			continue
		}
		b.WriteString(p.TLSCN)
		b.WriteByte(' ')
		b.WriteString(p.TLSOrg)
		b.WriteByte(' ')
		for _, san := range p.TLSSANs {
			b.WriteString(san)
			b.WriteByte(' ')
		}
	}
	s := strings.ToLower(b.String())
	if s == "" {
		return "", ""
	}
	switch {
	case strings.Contains(s, "hikvision"):
		return "Hikvision", "camera"
	case strings.Contains(s, "dahua"):
		return "Dahua", "camera"
	case strings.Contains(s, "reolink"):
		return "Reolink", "camera"
	case strings.Contains(s, "amcrest"):
		return "Amcrest", "camera"
	case strings.Contains(s, "axis"):
		return "Axis", "camera"
	case strings.Contains(s, "synology"):
		return "Synology", "nas"
	case strings.Contains(s, "plex.direct"):
		return "Plex", "nas"
	case strings.Contains(s, "ubiquiti") || strings.Contains(s, "ubnt"):
		return "Ubiquiti", "router"
	case strings.Contains(s, "philips-hue") || strings.Contains(s, "signify"):
		return "Philips Hue", "iot_sensor"
	case strings.Contains(s, "homeassistant"):
		return "Home Assistant", "iot_sensor"
	case strings.Contains(s, "chromecast"):
		return "Google Cast", "smart_tv"
	case strings.Contains(s, "sonos"):
		return "Sonos", "smart_speaker"
	default:
		return "", ""
	}
}

func inferFromMDNSServices(services []string) (vendor, kind string) {
	for _, s := range services {
		low := strings.ToLower(s)
		switch {
		case strings.Contains(low, "_sonos._tcp"):
			return "Sonos", "smart_speaker"
		case strings.Contains(low, "_hue._tcp"):
			return "Philips Hue", "iot_sensor"
		case strings.Contains(low, "_shelly._tcp"):
			return "Shelly", "iot_sensor"
		case strings.Contains(low, "_esphomelib._tcp"):
			return "ESPHome", "iot_sensor"
		case strings.Contains(low, "_miio._udp"):
			return "Xiaomi", "iot_sensor"
		case strings.Contains(low, "_nanoleafapi._tcp"):
			return "Nanoleaf", "iot_sensor"
		case strings.Contains(low, "_roku-rcp._tcp"):
			return "Roku", "smart_tv"
		case strings.Contains(low, "_elg._tcp"):
			return "Elgato", "iot_sensor"
		case strings.Contains(low, "_octoprint._tcp"):
			return "OctoPrint", "printer"
		case strings.Contains(low, "_bambu-3dp._udp"):
			return "Bambu Lab", "printer"
		case strings.Contains(low, "_raop._tcp"):
			return "Apple AirPlay", "smart_speaker"
		}
	}
	return "", ""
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
