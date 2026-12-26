package oui

import "strings"

// Info holds the vendor name and default category hint for a MAC OUI prefix.
type Info struct {
	Vendor string `json:"vendor"`
	Hint   string `json:"hint"` // camera, iot, tv, audio, network, nas, printer, compute
}

var vendors = map[string]Info{
	// Cameras & security video
	"00:12:12": {Vendor: "Hikvision", Hint: "camera"},
	"18:68:CB": {Vendor: "Hikvision", Hint: "camera"},
	"28:57:BE": {Vendor: "Hikvision", Hint: "camera"},
	"44:19:B6": {Vendor: "Hikvision", Hint: "camera"},
	"4C:BD:8F": {Vendor: "Hikvision", Hint: "camera"},
	"54:C4:15": {Vendor: "Hikvision", Hint: "camera"},
	"64:DB:8B": {Vendor: "Hikvision", Hint: "camera"},
	"A4:14:37": {Vendor: "Hikvision", Hint: "camera"},
	"B4:A3:82": {Vendor: "Hikvision", Hint: "camera"},
	"BC:AD:28": {Vendor: "Hikvision", Hint: "camera"},
	"C0:56:E3": {Vendor: "Hikvision", Hint: "camera"},
	"E0:50:8B": {Vendor: "Dahua", Hint: "camera"},
	"3C:EF:8C": {Vendor: "Dahua", Hint: "camera"},
	"4C:11:BF": {Vendor: "Dahua", Hint: "camera"},
	"90:02:A9": {Vendor: "Dahua", Hint: "camera"},
	"A0:BD:1D": {Vendor: "Dahua", Hint: "camera"},
	"B4:4C:3B": {Vendor: "Dahua", Hint: "camera"},
	"EC:71:DB": {Vendor: "Reolink", Hint: "camera"},
	"9C:8E:CD": {Vendor: "Amcrest", Hint: "camera"},
	"2C:AA:8E": {Vendor: "Wyze", Hint: "camera"},
	"D0:3F:27": {Vendor: "Wyze", Hint: "camera"},
	"7C:78:B2": {Vendor: "Wyze", Hint: "camera"},
	"A4:DA:22": {Vendor: "Eufy / Anker", Hint: "camera"},
	"8C:85:80": {Vendor: "Eufy / Anker", Hint: "camera"},
	"98:8E:79": {Vendor: "Ring / Amazon", Hint: "camera"},
	"34:3E:A4": {Vendor: "Ring / Amazon", Hint: "camera"},
	"B0:09:DA": {Vendor: "Ring / Amazon", Hint: "camera"},
	"00:40:8C": {Vendor: "Axis Communications", Hint: "camera"},
	"AC:CC:8E": {Vendor: "Axis Communications", Hint: "camera"},
	"B8:A4:4F": {Vendor: "Axis Communications", Hint: "camera"},
	"00:62:6E": {Vendor: "Foscam", Hint: "camera"},
	"C0:51:7E": {Vendor: "Ezviz", Hint: "camera"},
	"40:AC:BF": {Vendor: "Ezviz", Hint: "camera"},
	"1C:3B:F3": {Vendor: "Arlo", Hint: "camera"},
	"00:07:5F": {Vendor: "Bosch Security", Hint: "camera"},
	"70:EE:50": {Vendor: "Netatmo", Hint: "camera"},
	"48:EA:63": {Vendor: "Uniview", Hint: "camera"},
	"C4:79:05": {Vendor: "Uniview", Hint: "camera"},
	"6C:1C:71": {Vendor: "Uniview", Hint: "camera"},
	"00:1A:07": {Vendor: "Lorex", Hint: "camera"},
	"00:12:17": {Vendor: "Swann", Hint: "camera"},
	"EC:1A:59": {Vendor: "Swann", Hint: "camera"},
	"F4:5E:AB": {Vendor: "Blink / Amazon", Hint: "camera"},
	"A0:D0:DC": {Vendor: "Blink / Amazon", Hint: "camera"},
	"70:4E:D0": {Vendor: "Blink / Amazon", Hint: "camera"},
	"30:8C:FB": {Vendor: "Dropcam / Nest", Hint: "camera"},
	"D8:EB:46": {Vendor: "Google Nest Cam", Hint: "camera"},
	"B8:5A:F7": {Vendor: "Yi / Kami", Hint: "camera"},
	"7C:DD:90": {Vendor: "Yi / Kami", Hint: "camera"},
	"00:1C:27": {Vendor: "Hanwha / Samsung Techwin", Hint: "camera"},
	"00:09:18": {Vendor: "Hanwha Vision", Hint: "camera"},
	"00:18:AE": {Vendor: "Vivotek", Hint: "camera"},
	"00:02:D1": {Vendor: "Vivotek", Hint: "camera"},
	"00:04:7D": {Vendor: "Pelco", Hint: "camera"},
	"00:0F:7C": {Vendor: "ACTi", Hint: "camera"},
	"E8:AB:FA": {Vendor: "Reolink", Hint: "camera"},
	"00:12:41": {Vendor: "Tuya Camera", Hint: "camera"},
	"8C:CE:4E": {Vendor: "Lorex", Hint: "camera"},
	"34:20:03": {Vendor: "Eufy / Anker", Hint: "camera"},
	"50:22:67": {Vendor: "Arlo", Hint: "camera"},
	"B8:2C:A0": {Vendor: "Arlo", Hint: "camera"},
	"00:1D:63": {Vendor: "Mobotix", Hint: "camera"},
	"00:03:C5": {Vendor: "Mobotix", Hint: "camera"},
	"00:1E:42": {Vendor: "Ubiquiti UniFi Protect", Hint: "camera"},
	"FC:EC:DA": {Vendor: "Ubiquiti UniFi Protect", Hint: "camera"},

	// IoT & smart home
	"24:0A:C4": {Vendor: "Espressif", Hint: "iot"},
	"30:AE:A4": {Vendor: "Espressif", Hint: "iot"},
	"3C:61:05": {Vendor: "Espressif", Hint: "iot"},
	"40:F5:20": {Vendor: "Espressif", Hint: "iot"},
	"7C:DF:A1": {Vendor: "Espressif", Hint: "iot"},
	"84:CC:A8": {Vendor: "Espressif", Hint: "iot"},
	"94:B9:7E": {Vendor: "Espressif", Hint: "iot"},
	"A4:CF:12": {Vendor: "Espressif", Hint: "iot"},
	"AC:67:B2": {Vendor: "Espressif", Hint: "iot"},
	"B4:E6:2D": {Vendor: "Espressif", Hint: "iot"},
	"C4:4F:33": {Vendor: "Espressif", Hint: "iot"},
	"CC:50:E3": {Vendor: "Espressif", Hint: "iot"},
	"DC:4F:22": {Vendor: "Espressif", Hint: "iot"},
	"E8:DB:84": {Vendor: "Espressif", Hint: "iot"},
	"F4:CF:A2": {Vendor: "Espressif", Hint: "iot"},
	"10:D5:61": {Vendor: "Tuya", Hint: "iot"},
	"18:69:D8": {Vendor: "Tuya", Hint: "iot"},
	"50:8A:06": {Vendor: "Tuya", Hint: "iot"},
	"68:57:2D": {Vendor: "Tuya", Hint: "iot"},
	"70:89:76": {Vendor: "Tuya", Hint: "iot"},
	"A0:92:08": {Vendor: "Tuya", Hint: "iot"},
	"D4:A6:51": {Vendor: "Tuya", Hint: "iot"},
	"D8:F1:5B": {Vendor: "Tuya", Hint: "iot"},
	"00:17:88": {Vendor: "Philips Hue", Hint: "iot"},
	"EC:B5:FA": {Vendor: "Philips Hue", Hint: "iot"},
	"54:EF:44": {Vendor: "Aqara / Lumi", Hint: "iot"},
	"04:CF:8C": {Vendor: "Xiaomi", Hint: "iot"},
	"28:6C:07": {Vendor: "Xiaomi", Hint: "iot"},
	"34:CE:00": {Vendor: "Xiaomi", Hint: "iot"},
	"50:EC:50": {Vendor: "Xiaomi", Hint: "iot"},
	"64:90:C1": {Vendor: "Xiaomi", Hint: "iot"},
	"78:11:DC": {Vendor: "Xiaomi", Hint: "iot"},
	"7C:49:EB": {Vendor: "Xiaomi", Hint: "iot"},
	"4C:17:EB": {Vendor: "Meross", Hint: "iot"},
	"48:E1:E9": {Vendor: "Meross", Hint: "iot"},
	"C4:E7:AE": {Vendor: "Shelly", Hint: "iot"},
	"E0:98:06": {Vendor: "Shelly", Hint: "iot"},
	"CC:7B:5C": {Vendor: "Roborock", Hint: "iot"},
	"B0:4A:39": {Vendor: "Roborock", Hint: "iot"},
	"C8:FF:77": {Vendor: "Dyson", Hint: "iot"},
	"D0:73:D5": {Vendor: "LIFX", Hint: "iot"},
	"18:B4:30": {Vendor: "Google Nest", Hint: "iot"},
	"64:16:66": {Vendor: "Google Nest", Hint: "iot"},
	"E0:4F:43": {Vendor: "SwitchBot", Hint: "iot"},
	"C7:45:A1": {Vendor: "SwitchBot", Hint: "iot"},
	"60:74:F4": {Vendor: "Govee", Hint: "iot"},
	"D4:AD:FC": {Vendor: "Govee", Hint: "iot"},
	"A4:C1:38": {Vendor: "Tuya / Zigbee", Hint: "iot"},
	"00:55:DA": {Vendor: "Nanoleaf", Hint: "iot"},
	"44:61:32": {Vendor: "Ecobee", Hint: "iot"},
	"78:9C:85": {Vendor: "August Home", Hint: "iot"},
	"00:24:E4": {Vendor: "Withings", Hint: "iot"},
	"AC:84:C6": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"54:AF:97": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"3C:52:A1": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"1C:61:B4": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"B0:A7:B9": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"E4:FA:C4": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"D8:0D:17": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"F0:A7:31": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"98:03:8E": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"B4:B0:24": {Vendor: "TP-Link Tapo/Kasa", Hint: "iot"},
	"34:EA:34": {Vendor: "Sonoff / eWeLink", Hint: "iot"},
	"60:01:94": {Vendor: "Sonoff / Espressif", Hint: "iot"},
	"D8:B0:4C": {Vendor: "Home Assistant / Nabu Casa", Hint: "iot"},
	"74:4D:BD": {Vendor: "Espressif", Hint: "iot"},
	"EC:62:60": {Vendor: "Espressif", Hint: "iot"},
	"08:3A:F2": {Vendor: "Espressif", Hint: "iot"},
	"C0:49:EF": {Vendor: "Espressif", Hint: "iot"},
	"24:6F:28": {Vendor: "Espressif", Hint: "iot"},
	"30:C6:F7": {Vendor: "Espressif", Hint: "iot"},
	"40:22:D8": {Vendor: "Espressif", Hint: "iot"},
	"94:3C:C6": {Vendor: "Espressif", Hint: "iot"},
	"A0:A3:B3": {Vendor: "Espressif", Hint: "iot"},
	"C8:F0:9E": {Vendor: "Espressif", Hint: "iot"},
	"D4:8A:FC": {Vendor: "Espressif", Hint: "iot"},
	"E0:5A:1B": {Vendor: "Espressif", Hint: "iot"},
	"00:1D:C9": {Vendor: "Yale Smart Lock", Hint: "iot"},
	"74:24:9F": {Vendor: "Ring Alarm", Hint: "iot"},
	"90:A8:22": {Vendor: "Amazon Echo", Hint: "audio"},
	"0C:47:C9": {Vendor: "Amazon Echo", Hint: "audio"},
	"68:54:FD": {Vendor: "Amazon Fire TV", Hint: "tv"},
	"74:75:48": {Vendor: "Amazon Fire TV", Hint: "tv"},
	"F0:F0:A4": {Vendor: "Amazon Echo", Hint: "audio"},
	"A0:6A:44": {Vendor: "Vizio Smart TV", Hint: "tv"},
	"D0:03:DF": {Vendor: "Vizio Smart TV", Hint: "tv"},
	"00:26:B6": {Vendor: "Vizio Smart TV", Hint: "tv"},
	"38:E7:C0": {Vendor: "TCL TV", Hint: "tv"},
	"D8:47:32": {Vendor: "Hisense TV", Hint: "tv"},
	"00:1A:11": {Vendor: "Google", Hint: "compute"},
	"3C:28:6D": {Vendor: "Google Nest Hub", Hint: "audio"},
	"F4:03:04": {Vendor: "Google Home", Hint: "audio"},
	"D4:F5:47": {Vendor: "Google Nest", Hint: "audio"},
	"74:24:9E": {Vendor: "Starlink", Hint: "network"},
	"2C:26:17": {Vendor: "Oculus / Meta", Hint: "compute"},
	"2C:AA:8F": {Vendor: "Wyze", Hint: "camera"},
	"D8:3A:DD": {Vendor: "Raspberry Pi 5", Hint: "compute"},
	"2C:CF:67": {Vendor: "Raspberry Pi 5", Hint: "compute"},
	"00:08:9B": {Vendor: "QNAP", Hint: "nas"},
	"00:11:D9": {Vendor: "TiVo", Hint: "tv"},
	"00:04:4B": {Vendor: "NVIDIA Shield", Hint: "tv"},
	"48:B0:2D": {Vendor: "NVIDIA", Hint: "compute"},
	"3C:84:6A": {Vendor: "TP-Link Deco", Hint: "network"},
	"5C:E9:31": {Vendor: "TP-Link Deco", Hint: "network"},
	"B0:95:75": {Vendor: "TP-Link Deco", Hint: "network"},
	"9C:53:22": {Vendor: "TP-Link Deco", Hint: "network"},
	"E4:F0:42": {Vendor: "Google Nest WiFi", Hint: "network"},
	"F0:72:EA": {Vendor: "eero", Hint: "network"},
	"FC:3F:DB": {Vendor: "eero", Hint: "network"},
	"68:9A:87": {Vendor: "eero", Hint: "network"},
	"78:D6:DC": {Vendor: "Linksys", Hint: "network"},
	"C0:56:27": {Vendor: "Linksys", Hint: "network"},
	"00:18:F8": {Vendor: "Cisco / Linksys", Hint: "network"},
	"D4:6A:6A": {Vendor: "Hon Hai / IoT", Hint: "iot"},
	"50:02:91": {Vendor: "Tuya", Hint: "iot"},
	"B4:43:0D": {Vendor: "BroadLink", Hint: "iot"},
	"34:EA:35": {Vendor: "BroadLink", Hint: "iot"},
	"78:0F:77": {Vendor: "BroadLink", Hint: "iot"},
	"C8:F7:42": {Vendor: "BroadLink", Hint: "iot"},
	"24:DF:A7": {Vendor: "BroadLink", Hint: "iot"},
	"00:1F:E2": {Vendor: "Hon Hai", Hint: "compute"},
	"7C:2E:BD": {Vendor: "Google Nest", Hint: "iot"},
	"E4:38:83": {Vendor: "Ubiquiti", Hint: "network"},
	"28:70:4E": {Vendor: "Ubiquiti", Hint: "network"},
	"60:22:32": {Vendor: "Ubiquiti", Hint: "network"},
	"70:A7:41": {Vendor: "Ubiquiti", Hint: "network"},
	"D0:21:F9": {Vendor: "Ubiquiti", Hint: "network"},
	"AC:8B:A9": {Vendor: "Ubiquiti", Hint: "network"},
	"F4:92:BF": {Vendor: "Ubiquiti", Hint: "network"},
	"00:27:22": {Vendor: "Ubiquiti", Hint: "network"},
	"24:A4:3C": {Vendor: "Ubiquiti", Hint: "network"},
	"B0:F1:EC": {Vendor: "Amcrest / Dahua", Hint: "camera"},
	"00:1E:B8": {Vendor: "TP-Link", Hint: "network"},

	// Smart TVs & streaming
	"B8:3E:59": {Vendor: "Roku", Hint: "tv"},
	"D8:31:34": {Vendor: "Roku", Hint: "tv"},
	"C8:3A:6B": {Vendor: "Roku", Hint: "tv"},
	"00:02:C7": {Vendor: "Samsung TV", Hint: "tv"},
	"28:39:5E": {Vendor: "Samsung", Hint: "tv"},
	"50:85:69": {Vendor: "Samsung", Hint: "tv"},
	"70:2A:D5": {Vendor: "Samsung", Hint: "tv"},
	"84:25:DB": {Vendor: "Samsung", Hint: "tv"},
	"A0:82:1F": {Vendor: "Samsung", Hint: "tv"},
	"00:E0:91": {Vendor: "LG Electronics", Hint: "tv"},
	"10:F9:6F": {Vendor: "LG Electronics", Hint: "tv"},
	"38:8C:50": {Vendor: "LG Electronics", Hint: "tv"},
	"64:99:5D": {Vendor: "LG Electronics", Hint: "tv"},
	"A8:23:FE": {Vendor: "LG Electronics", Hint: "tv"},
	"00:1D:BA": {Vendor: "Sony", Hint: "tv"},
	"30:52:CB": {Vendor: "Sony", Hint: "tv"},
	"FC:F1:52": {Vendor: "Sony", Hint: "tv"},
	"F4:F5:D8": {Vendor: "Google Chromecast", Hint: "tv"},
	"54:60:09": {Vendor: "Google", Hint: "audio"},
	"44:07:0B": {Vendor: "Google", Hint: "audio"},
	"00:0E:58": {Vendor: "Sonos", Hint: "audio"},
	"5C:AA:FD": {Vendor: "Sonos", Hint: "audio"},
	"78:28:CA": {Vendor: "Sonos", Hint: "audio"},
	"94:9F:3E": {Vendor: "Sonos", Hint: "audio"},
	"B8:E9:37": {Vendor: "Sonos", Hint: "audio"},
	"60:AB:D2": {Vendor: "Bose", Hint: "audio"},
	"2C:41:A1": {Vendor: "Bose", Hint: "audio"},
	"40:B4:CD": {Vendor: "Amazon", Hint: "audio"},
	"74:C2:46": {Vendor: "Amazon", Hint: "audio"},
	"A0:02:DC": {Vendor: "Amazon", Hint: "audio"},
	"FC:65:DE": {Vendor: "Amazon", Hint: "audio"},

	// Networking & routers
	"00:15:6D": {Vendor: "Ubiquiti", Hint: "network"},
	"04:18:D6": {Vendor: "Ubiquiti", Hint: "network"},
	"18:E8:29": {Vendor: "Ubiquiti", Hint: "network"},
	"24:5A:4C": {Vendor: "Ubiquiti", Hint: "network"},
	"44:D9:E7": {Vendor: "Ubiquiti", Hint: "network"},
	"68:72:51": {Vendor: "Ubiquiti", Hint: "network"},
	"74:83:C2": {Vendor: "Ubiquiti", Hint: "network"},
	"78:8A:20": {Vendor: "Ubiquiti", Hint: "network"},
	"80:2A:A8": {Vendor: "Ubiquiti", Hint: "network"},
	"B4:FB:E4": {Vendor: "Ubiquiti", Hint: "network"},
	"DC:9F:DB": {Vendor: "Ubiquiti", Hint: "network"},
	"F0:9F:C2": {Vendor: "Ubiquiti", Hint: "network"},
	"14:CC:20": {Vendor: "TP-Link", Hint: "network"},
	"50:C7:BF": {Vendor: "TP-Link", Hint: "network"},
	"60:32:B1": {Vendor: "TP-Link", Hint: "network"},
	"70:4F:57": {Vendor: "TP-Link", Hint: "network"},
	"98:DA:C4": {Vendor: "TP-Link", Hint: "network"},
	"B0:BE:76": {Vendor: "TP-Link", Hint: "network"},
	"C0:06:C3": {Vendor: "TP-Link", Hint: "network"},
	"E8:DE:27": {Vendor: "TP-Link", Hint: "network"},
	"04:D4:C4": {Vendor: "ASUS", Hint: "network"},
	"10:7B:44": {Vendor: "ASUS", Hint: "network"},
	"2C:FD:A1": {Vendor: "ASUS", Hint: "network"},
	"AC:9E:17": {Vendor: "ASUS", Hint: "network"},
	"00:14:6C": {Vendor: "Netgear", Hint: "network"},
	"20:4E:7F": {Vendor: "Netgear", Hint: "network"},
	"28:C6:8E": {Vendor: "Netgear", Hint: "network"},
	"A0:63:91": {Vendor: "Netgear", Hint: "network"},
	"4C:5E:0C": {Vendor: "MikroTik", Hint: "network"},
	"64:D1:54": {Vendor: "MikroTik", Hint: "network"},
	"B8:69:F4": {Vendor: "MikroTik", Hint: "network"},
	"CC:2D:E0": {Vendor: "MikroTik", Hint: "network"},

	// NAS & printers
	"00:11:32": {Vendor: "Synology", Hint: "nas"},
	"90:09:D0": {Vendor: "Synology", Hint: "nas"},
	"24:5E:BE": {Vendor: "QNAP", Hint: "nas"},
	"00:00:48": {Vendor: "Epson", Hint: "printer"},
	"00:1B:A9": {Vendor: "Brother", Hint: "printer"},
	"30:05:5C": {Vendor: "Brother", Hint: "printer"},
	"00:17:C8": {Vendor: "Kyocera", Hint: "printer"},
	"3C:D9:2B": {Vendor: "HP", Hint: "printer"},

	// Compute & Apple / Raspberry Pi / Intel / Gaming
	"B8:27:EB": {Vendor: "Raspberry Pi", Hint: "compute"},
	"DC:A6:32": {Vendor: "Raspberry Pi", Hint: "compute"},
	"E4:5F:01": {Vendor: "Raspberry Pi", Hint: "compute"},
	"28:CD:C1": {Vendor: "Raspberry Pi", Hint: "compute"},
	"00:1B:63": {Vendor: "Apple", Hint: "compute"},
	"00:1C:B3": {Vendor: "Apple", Hint: "compute"},
	"00:1E:52": {Vendor: "Apple", Hint: "compute"},
	"00:25:00": {Vendor: "Apple", Hint: "compute"},
	"14:7D:DA": {Vendor: "Apple", Hint: "compute"},
	"28:CF:E9": {Vendor: "Apple", Hint: "compute"},
	"3C:07:54": {Vendor: "Apple", Hint: "compute"},
	"40:6C:8F": {Vendor: "Apple", Hint: "compute"},
	"5C:F9:38": {Vendor: "Apple", Hint: "compute"},
	"60:03:08": {Vendor: "Apple", Hint: "compute"},
	"70:56:81": {Vendor: "Apple", Hint: "compute"},
	"8C:85:90": {Vendor: "Apple", Hint: "compute"},
	"A4:83:E7": {Vendor: "Apple", Hint: "compute"},
	"AC:BC:32": {Vendor: "Apple", Hint: "compute"},
	"BC:D0:74": {Vendor: "Apple", Hint: "compute"},
	"D0:03:4B": {Vendor: "Apple", Hint: "compute"},
	"F0:18:98": {Vendor: "Apple", Hint: "compute"},
	"F4:5C:89": {Vendor: "Apple", Hint: "compute"},
	"00:1B:21": {Vendor: "Intel", Hint: "compute"},
	"3C:97:0E": {Vendor: "Intel", Hint: "compute"},
	"80:86:F2": {Vendor: "Intel", Hint: "compute"},
	"A0:36:9F": {Vendor: "Intel", Hint: "compute"},
	"00:E0:4C": {Vendor: "Realtek", Hint: "compute"},
	"00:10:18": {Vendor: "Broadcom", Hint: "compute"},
	"7C:BB:8A": {Vendor: "Nintendo", Hint: "tv"},
	"98:B6:E9": {Vendor: "Nintendo", Hint: "tv"},
	"00:D9:D1": {Vendor: "Sony PlayStation", Hint: "tv"},
}

// NormalizeMAC converts varied MAC representations (e.g. a-b-c or a:b:c:d:e:f)
// into uppercase zero-padded colon-separated form (AA:BB:CC:DD:EE:FF).
func NormalizeMAC(mac string) string {
	s := strings.TrimSpace(strings.ToUpper(mac))
	s = strings.ReplaceAll(s, "-", ":")
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return s
	}
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}

// Lookup returns vendor info for a MAC address. Randomized/locally administered
// MACs (bit 1 of first octet set) are labeled accordingly.
func Lookup(mac string) Info {
	norm := NormalizeMAC(mac)
	if len(norm) < 8 {
		return Info{Vendor: "Unknown", Hint: "unknown"}
	}
	prefix := norm[:8]
	if info, ok := vendors[prefix]; ok {
		return info
	}
	if IsRandomized(norm) {
		return Info{Vendor: "Private / Randomized MAC", Hint: "mobile"}
	}
	return Info{Vendor: "Unknown", Hint: "unknown"}
}

// IsRandomized returns true when the IEEE locally-administered bit (0x02) is set.
func IsRandomized(normMAC string) bool {
	if len(normMAC) < 2 {
		return false
	}
	hi := hexVal(normMAC[0])
	lo := hexVal(normMAC[1])
	if hi < 0 || lo < 0 {
		return false
	}
	return ((hi<<4 | lo) & 0x02) != 0
}

// PrefixCount returns the number of curated OUI prefixes.
func PrefixCount() int {
	return len(vendors)
}

func hexVal(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'A' && b <= 'F':
		return int(b-'A') + 10
	case b >= 'a' && b <= 'f':
		return int(b-'a') + 10
	default:
		return -1
	}
}
