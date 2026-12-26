package discover

import (
	"crypto/aes"
	"encoding/binary"
	"testing"
)

func TestParseTuyaPlainAndEncrypted(t *testing.T) {
	plain := []byte(`{"ip":"192.168.1.44","gwId":"bf1234567890","productKey":"pk_cam_01","version":"3.1"}`)
	dev := ParseTuyaBeacon("192.168.1.44", plain, false)
	if dev == nil || dev.GwID != "bf1234567890" || dev.ProductKey != "pk_cam_01" {
		t.Fatalf("plaintext tuya parse failed: %+v", dev)
	}

	// Build a PKCS7-padded AES-128-ECB v3.3 frame.
	jsonBody := []byte(`{"ip":"192.168.1.45","gwId":"bf_enc_99","productKey":"pk_plug_02","version":"3.3"}`)
	padLen := aes.BlockSize - (len(jsonBody) % aes.BlockSize)
	padded := append([]byte(nil), jsonBody...)
	for i := 0; i < padLen; i++ {
		padded = append(padded, byte(padLen))
	}
	block, err := aes.NewCipher(tuyaUDPKey[:])
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(padded))
	for i := 0; i < len(padded); i += aes.BlockSize {
		block.Encrypt(ct[i:i+aes.BlockSize], padded[i:i+aes.BlockSize])
	}
	frame := make([]byte, 20)
	binary.BigEndian.PutUint32(frame[0:4], 0x000055aa)
	frame = append(frame, ct...)
	frame = append(frame, make([]byte, 8)...)
	devEnc := ParseTuyaBeacon("192.168.1.45", frame, true)
	if devEnc == nil || devEnc.GwID != "bf_enc_99" || !devEnc.Encrypted {
		t.Fatalf("encrypted tuya parse failed: %+v", devEnc)
	}
}

func TestParseDarwinARPSingleDigitOctet(t *testing.T) {
	raw := []byte("? (192.168.1.103) at 86:f7:d2:9:9c:a9 on en0 ifscope [ethernet]\n")
	entries := ParseDarwinARP(raw)
	if len(entries) != 1 || entries[0].MAC != "86:F7:D2:09:9C:A9" {
		t.Fatalf("expected zero-padded MAC, got %+v", entries)
	}
}

func TestIGDControlURLAndMapping(t *testing.T) {
	xml := `<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ipc</controlURL></service></serviceList></device></root>`
	st, cu := ExtractIGDControlURL(xml, "http://192.168.1.1:5000/rootDesc.xml")
	if st != "urn:schemas-upnp-org:service:WANIPConnection:1" || cu != "http://192.168.1.1:5000/ipc" {
		t.Fatalf("unexpected IGD controlURL: %q %q", st, cu)
	}
	soap := `<s:Body><u:GetGenericPortMappingEntryResponse><NewExternalPort>5544</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>554</NewInternalPort><NewInternalClient>192.168.1.50</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>cam_rtsp</NewPortMappingDescription></u:GetGenericPortMappingEntryResponse></s:Body>`
	pm := ParseIGDMappingResponse(soap)
	if pm == nil || pm.ExternalPort != 5544 || pm.InternalClient != "192.168.1.50" || !pm.Enabled {
		t.Fatalf("unexpected IGD mapping: %+v", pm)
	}
}

func FuzzParseDarwinARP(f *testing.F) {
	f.Add([]byte("? (192.168.1.1) at 20:23:51:cc:1d:e8 on en0 ifscope [ethernet]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseDarwinARP(data)
	})
}

func FuzzParseONVIFProbeMatch(f *testing.F) {
	f.Add("192.168.1.50", []byte(`<d:ProbeMatch><d:XAddrs>http://192.168.1.50/onvif</d:XAddrs></d:ProbeMatch>`))
	f.Fuzz(func(t *testing.T, ip string, data []byte) {
		_ = ParseONVIFProbeMatch(ip, data)
	})
}

func FuzzParseSSDPResponse(f *testing.F) {
	f.Add("192.168.1.1", []byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\n\r\n"))
	f.Fuzz(func(t *testing.T, ip string, data []byte) {
		_ = ParseSSDPResponse(ip, data)
	})
}

func FuzzParseTuyaBeacon(f *testing.F) {
	f.Add("192.168.1.44", []byte(`{"gwId":"abc","productKey":"xyz"}`), false)
	f.Fuzz(func(t *testing.T, ip string, data []byte, enc bool) {
		_ = ParseTuyaBeacon(ip, data, enc)
	})
}

func FuzzParseNetBIOSResponse(f *testing.F) {
	f.Add([]byte{0x13, 0x37, 0x84, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseNetBIOSResponse(data)
	})
}
