package discover

import (
	"encoding/binary"
	"testing"
)

func TestParseDarwinAndLinuxARP(t *testing.T) {
	darwin := `? (192.168.1.1) at 14:cc:20:1:2:3 on en0 ifscope [ethernet]
? (192.168.1.25) at (incomplete) on en0 ifscope [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
`
	de := ParseDarwinARP([]byte(darwin))
	if len(de) != 1 || de[0].IP != "192.168.1.1" || de[0].MAC != "14:CC:20:01:02:03" || de[0].Vendor.Vendor != "TP-Link" {
		t.Fatalf("unexpected darwin arp: %+v", de)
	}

	linux := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.10     0x1         0x2         00:12:12:aa:bb:cc     *        wlan0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0
`
	le := ParseLinuxARP([]byte(linux))
	if len(le) != 1 || le[0].Vendor.Vendor != "Hikvision" {
		t.Fatalf("unexpected linux arp: %+v", le)
	}
}

func TestParseMDNSPacket(t *testing.T) {
	var pkt []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[6:8], 3) // ANCOUNT=3
	pkt = append(pkt, hdr...)

	// RR 1: A record for cam.local -> 192.168.1.50
	pkt = append(pkt, 3, 'c', 'a', 'm', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 168, 1, 50)
	// RR 2: PTR _rtsp._tcp.local
	rdataPTR := []byte{5, '_', 'r', 't', 's', 'p', 4, '_', 't', 'c', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0}
	pkt = append(pkt, 0, 0, 12, 0, 1, 0, 0, 0, 60, 0, byte(len(rdataPTR)))
	pkt = append(pkt, rdataPTR...)
	// RR 3: TXT "md=IPCam-X1"
	txt := "md=IPCam-X1"
	pkt = append(pkt, 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, byte(len(txt)+1), byte(len(txt)))
	pkt = append(pkt, txt...)

	rec := ParseMDNSPacket(pkt)
	if rec.IP != "192.168.1.50" || len(rec.Services) != 1 || len(rec.TXT) != 1 || rec.TXT[0] != "md=IPCam-X1" {
		t.Fatalf("unexpected mdns record: %+v", rec)
	}
}

func TestSSDPXMLAndSSRFGuard(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.20:8080/desc.xml\r\nSERVER: Linux/UPnP/1.0\r\n\r\n"
	dev := ParseSSDPResponse("192.168.1.20", []byte(raw))
	if dev.Location != "http://192.168.1.20:8080/desc.xml" {
		t.Fatalf("unexpected ssdp location: %q", dev.Location)
	}
	ParseUPnPXML(`<root><device><friendlyName>Living Room TV</friendlyName><manufacturer>LG</manufacturer><modelName>OLED C4</modelName></device></root>`, dev)
	if dev.FriendlyName != "Living Room TV" || dev.ModelName != "OLED C4" {
		t.Fatalf("unexpected upnp parse: %+v", dev)
	}
	if !IsSafeLocalURL("http://192.168.1.20:8080/desc.xml") {
		t.Fatalf("expected RFC1918 URL allowed")
	}
	if IsSafeLocalURL("http://169.254.169.254/latest/meta-data/") || IsSafeLocalURL("http://8.8.8.8/x") {
		t.Fatalf("SSRF guard failed to block metadata/public URL")
	}
}

func TestONVIFProbeMatchAndLocalSubnets(t *testing.T) {
	xml := `<?xml version="1.0"?><soap:Envelope><soap:Body><d:ProbeMatches><d:ProbeMatch>` +
		`<d:Types>dn:NetworkVideoTransmitter</d:Types>` +
		`<d:XAddrs>http://192.168.1.50:8000/onvif/device_service</d:XAddrs>` +
		`<d:Scopes>onvif://www.onvif.org/name/Lobby%20Cam onvif://www.onvif.org/hardware/DS-2CD2143</d:Scopes>` +
		`</d:ProbeMatch></d:ProbeMatches></soap:Body></soap:Envelope>`
	dev := ParseONVIFProbeMatch("192.168.1.50", []byte(xml))
	if dev == nil || dev.Name != "Lobby Cam" || dev.Hardware != "DS-2CD2143" || dev.XAddrs == "" {
		t.Fatalf("unexpected onvif parse: %+v", dev)
	}
	_ = LocalSubnets()
}
