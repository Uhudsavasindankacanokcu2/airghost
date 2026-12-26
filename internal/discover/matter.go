package discover

import (
	"strconv"
	"strings"
)

// MatterInfo holds decoded Matter / Thread mDNS service and TXT metadata.
type MatterInfo struct {
	Role              string `json:"role"` // matter_operational, matter_commissionable, thread_border_router
	VendorID          uint16 `json:"vendor_id,omitempty"`
	VendorName        string `json:"vendor_name,omitempty"`
	ProductID         uint16 `json:"product_id,omitempty"`
	Discriminator     string `json:"discriminator,omitempty"`
	CommissioningOpen bool   `json:"commissioning_open,omitempty"`
	ThreadNetwork     string `json:"thread_network,omitempty"`
	ModelName         string `json:"model_name,omitempty"`
}

// Curated CSA Matter Vendor IDs (decimal/hex values from CSA DCL).
var matterVendorIDs = map[uint16]string{
	0x100B: "Philips Hue (Signify)",
	0x1037: "Eve Systems",
	0x10B2: "Bosch",
	0x10F2: "Samsung",
	0x1152: "Sonos",
	0x115F: "Aqara (Lumi)",
	0x117B: "Schneider Electric",
	0x117C: "IKEA",
	0x1209: "Nanoleaf",
	0x1217: "Amazon",
	0x1286: "TP-Link Tapo",
	0x131B: "Espressif",
	0x1321: "Meross",
	0x1349: "Apple",
	0x1417: "SwitchBot",
	0x1488: "Shelly",
	0x6006: "Google",
	0xFFF1: "CSA Test Vendor",
}

// LookupMatterVendor resolves a CSA Matter Vendor ID to a human-readable vendor name.
func LookupMatterVendor(vid uint16) string {
	return matterVendorIDs[vid]
}

// ParseMatterFromMDNS decodes Matter (_matter._tcp, _matterc._udp) and Thread
// Border Router (_meshcop._udp) mDNS service names and TXT key/value pairs.
func ParseMatterFromMDNS(services, txt []string) *MatterInfo {
	var info MatterInfo
	matched := false

	for _, svc := range services {
		s := strings.ToLower(svc)
		switch {
		case strings.Contains(s, "_matterc._udp"):
			info.Role = "matter_commissionable"
			info.CommissioningOpen = true
			matched = true
		case strings.Contains(s, "_meshcop._udp"):
			if info.Role == "" {
				info.Role = "thread_border_router"
			}
			matched = true
		case strings.Contains(s, "_matter._tcp"):
			if info.Role == "" {
				info.Role = "matter_operational"
			}
			matched = true
		}
	}

	for _, kv := range txt {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		if val == "" {
			continue
		}
		switch strings.ToUpper(key) {
		case "VP":
			// Matter Vendor+Product ID: "4937+123" or "0x1349+0x0001"
			vidStr, pidStr, hasPID := strings.Cut(val, "+")
			if vid, ok := parseUint16Auto(vidStr); ok && vid != 0 {
				info.VendorID = vid
				if name := LookupMatterVendor(vid); name != "" {
					info.VendorName = name
				}
				matched = true
			}
			if hasPID {
				if pid, ok := parseUint16Auto(pidStr); ok && pid != 0 {
					info.ProductID = pid
				}
			}
		case "CM":
			// Commissioning Mode: 0=closed, 1=basic open, 2=enhanced open.
			if val == "1" || val == "2" {
				info.CommissioningOpen = true
				if info.Role == "" {
					info.Role = "matter_commissionable"
				}
				matched = true
			}
		case "D":
			if info.Role == "matter_commissionable" || info.VendorID != 0 {
				info.Discriminator = val
			}
		case "DN":
			if info.ModelName == "" && (matched || info.VendorID != 0) {
				info.ModelName = val
			}
		case "NN":
			// Thread MeshCoP network name (case-sensitive key "nn" in RFC/Thread spec).
			if key == "nn" {
				info.ThreadNetwork = val
				if info.Role == "" {
					info.Role = "thread_border_router"
				}
				matched = true
			}
		case "VN":
			if key == "vn" && info.VendorName == "" && matched {
				info.VendorName = val
			}
		case "MN":
			if key == "mn" && info.ModelName == "" && matched {
				info.ModelName = val
			}
		}
	}

	if !matched {
		return nil
	}
	if info.Role == "" {
		info.Role = "matter_operational"
	}
	return &info
}

func parseUint16Auto(s string) (uint16, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
		base = 16
	}
	n, err := strconv.ParseUint(s, base, 16)
	if err != nil {
		return 0, false
	}
	return uint16(n), true
}
