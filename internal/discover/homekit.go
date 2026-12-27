package discover

import (
	"strconv"
	"strings"
)

// HomeKitInfo holds decoded HomeKit (_hap._tcp / _homekit._tcp) TXT metadata.
type HomeKitInfo struct {
	CategoryID  uint8  `json:"category_id,omitempty"`
	Category    string `json:"category,omitempty"`
	StatusFlags uint8  `json:"status_flags,omitempty"`
	Unpaired    bool   `json:"unpaired,omitempty"`
	Model       string `json:"model,omitempty"`
}

// homeKitCategory maps HomeKit accessory category identifiers (ci) to names.
// See Apple HomeKit Accessory Protocol / HAP specification.
var homeKitCategory = map[uint8]string{
	2:  "Bridge",
	5:  "Lightbulb",
	6:  "Door Lock",
	7:  "Outlet",
	8:  "Switch",
	9:  "Thermostat",
	10: "Sensor",
	11: "Security System",
	13: "Door",
	14: "Window",
	15: "Window Covering",
	16: "Programmable Switch",
	17: "IP Camera",
	18: "Video Doorbell",
	19: "Air Purifier",
	20: "Heater",
	21: "Air Conditioner",
	22: "Humidifier",
	23: "Dehumidifier",
	28: "Sprinkler",
	29: "Faucet",
	30: "Shower System",
}

// LookupHomeKitCategory resolves a HomeKit category ID to a human-readable name.
func LookupHomeKitCategory(ci uint8) string {
	return homeKitCategory[ci]
}

// ParseHomeKitFromMDNS decodes HomeKit (_hap._tcp / _homekit._tcp) TXT records
// into structured metadata. It returns nil when the record is not a HomeKit service.
func ParseHomeKitFromMDNS(services, txt []string) *HomeKitInfo {
	matched := false
	for _, svc := range services {
		s := strings.ToLower(svc)
		if strings.Contains(s, "_hap._tcp") || strings.Contains(s, "_homekit._tcp") {
			matched = true
			break
		}
	}
	if !matched {
		return nil
	}

	info := HomeKitInfo{}
	hasField := false
	for _, kv := range txt {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		if val == "" {
			continue
		}
		switch key {
		case "ci":
			n, err := strconv.ParseUint(val, 10, 8)
			if err != nil {
				continue
			}
			info.CategoryID = uint8(n)
			info.Category = LookupHomeKitCategory(info.CategoryID)
			hasField = true
		case "sf":
			n, err := strconv.ParseUint(val, 10, 8)
			if err != nil {
				continue
			}
			info.StatusFlags = uint8(n)
			info.Unpaired = info.StatusFlags&0x01 != 0
			hasField = true
		case "md":
			info.Model = val
			hasField = true
		}
	}
	_ = hasField
	return &info
}
