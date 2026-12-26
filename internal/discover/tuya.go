package discover

import (
	"crypto/aes"
	"crypto/md5"
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"sync"
	"time"
)

// TuyaDevice holds metadata decoded from a passive Tuya LAN UDP beacon (6666/6667).
type TuyaDevice struct {
	IP         string `json:"ip"`
	GwID       string `json:"gw_id,omitempty"`
	ProductKey string `json:"product_key,omitempty"`
	Version    string `json:"version,omitempty"`
	Encrypted  bool   `json:"encrypted,omitempty"`
}

var tuyaUDPKey = md5.Sum([]byte("yGAdlopoPVldABfn"))

// ListenTuya passively listens for Tuya smart-home/camera UDP broadcast beacons
// on ports 6666 (plaintext JSON) and 6667 (AES-128-ECB v3.3+). Gracefully skips a
// port if already bound by another process.
func ListenTuya(timeout time.Duration) map[string]*TuyaDevice {
	out := make(map[string]*TuyaDevice)
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, spec := range []struct {
		port      int
		encrypted bool
	}{
		{6666, false},
		{6667, true},
	} {
		wg.Add(1)
		go func(port int, enc bool) {
			defer wg.Done()
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(timeout))
			buf := make([]byte, 2048)
			for {
				n, src, err := conn.ReadFromUDP(buf)
				if err != nil {
					break
				}
				dev := ParseTuyaBeacon(src.IP.String(), buf[:n], enc)
				if dev == nil {
					continue
				}
				mu.Lock()
				out[dev.IP] = dev
				mu.Unlock()
			}
		}(spec.port, spec.encrypted)
	}
	wg.Wait()
	return out
}

// ParseTuyaBeacon decodes a single Tuya v3.1 (plaintext) or v3.3 (AES-128-ECB)
// UDP broadcast frame into TuyaDevice metadata.
func ParseTuyaBeacon(ip string, raw []byte, encrypted bool) *TuyaDevice {
	payload := raw
	// Standard Tuya UDP frame: 0x000055aa (4B) + seq (4B) + cmd (4B) + len (4B) + retcode (4B) + body + crc (4B) + 0x0000aa55 (4B).
	if len(raw) >= 28 && binary.BigEndian.Uint32(raw[0:4]) == 0x000055aa {
		end := len(raw) - 8
		if end > 20 {
			payload = raw[20:end]
		} else if len(raw) > 16 && end > 16 {
			payload = raw[16:end]
		}
	}
	if encrypted {
		dec := decryptTuyaECB(payload)
		if len(dec) == 0 {
			return nil
		}
		payload = dec
	}
	s := strings.TrimSpace(string(payload))
	if !strings.HasPrefix(s, "{") {
		idx := strings.IndexByte(s, '{')
		if idx < 0 {
			return nil
		}
		s = s[idx:]
	}
	if end := strings.LastIndexByte(s, '}'); end >= 0 {
		s = s[:end+1]
	}

	var parsed struct {
		IP         string `json:"ip"`
		GwID       string `json:"gwId"`
		ProductKey string `json:"productKey"`
		Version    string `json:"version"`
	}
	if err := json.Unmarshal([]byte(s), &parsed); err != nil {
		return nil
	}
	if parsed.GwID == "" && parsed.ProductKey == "" {
		return nil
	}
	devIP := ip
	if devIP == "" {
		devIP = parsed.IP
	}
	return &TuyaDevice{
		IP:         devIP,
		GwID:       parsed.GwID,
		ProductKey: parsed.ProductKey,
		Version:    parsed.Version,
		Encrypted:  encrypted,
	}
}

func decryptTuyaECB(ct []byte) []byte {
	if len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil
	}
	block, err := aes.NewCipher(tuyaUDPKey[:])
	if err != nil {
		return nil
	}
	out := make([]byte, len(ct))
	for i := 0; i < len(ct); i += aes.BlockSize {
		block.Decrypt(out[i:i+aes.BlockSize], ct[i:i+aes.BlockSize])
	}
	pad := int(out[len(out)-1])
	if pad > 0 && pad <= aes.BlockSize && pad <= len(out) {
		valid := true
		for i := len(out) - pad; i < len(out); i++ {
			if out[i] != byte(pad) {
				valid = false
				break
			}
		}
		if valid {
			out = out[:len(out)-pad]
		}
	}
	return out
}
