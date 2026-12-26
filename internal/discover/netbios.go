package discover

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

// NetBIOSInfo stores hostname, workgroup, and adapter MAC decoded from UDP/137 NBSTAT.
type NetBIOSInfo struct {
	Hostname  string `json:"hostname,omitempty"`
	Workgroup string `json:"workgroup,omitempty"`
	MAC       string `json:"mac,omitempty"`
}

// QueryNetBIOS sends an RFC 1002 NBSTAT query strictly to private RFC1918/loopback IPs.
func QueryNetBIOS(ipStr string, timeout time.Duration) *NetBIOSInfo {
	ip := net.ParseIP(ipStr)
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil
	}
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(ipStr, "137"), timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(buildNBSTATQuery()); err != nil {
		return nil
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n < 57 {
		return nil
	}
	return ParseNetBIOSResponse(buf[:n])
}

func buildNBSTATQuery() []byte {
	pkt := make([]byte, 50)
	binary.BigEndian.PutUint16(pkt[0:2], 0x1337) // TX ID
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000) // Flags
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT
	pkt[12] = 0x20                               // encoded wildcard length (32)
	copy(pkt[13:45], []byte("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	pkt[45] = 0x00
	binary.BigEndian.PutUint16(pkt[46:48], 0x0021) // NBSTAT
	binary.BigEndian.PutUint16(pkt[48:50], 0x0001) // IN
	return pkt
}

// ParseNetBIOSResponse extracts unique hostname, workgroup, and unit MAC from an NBSTAT reply.
func ParseNetBIOSResponse(raw []byte) *NetBIOSInfo {
	if len(raw) < 57 {
		return nil
	}
	// Skip 12B header + encoded question name + type(2) + class(2) + ttl(4) + rdlen(2)
	pos := 12
	for pos < len(raw) {
		l := int(raw[pos])
		if l == 0 {
			pos++
			break
		}
		if l&0xC0 == 0xC0 {
			pos += 2
			break
		}
		pos += 1 + l
	}
	// type(2) + class(2) + ttl(4) + rdlen(2) = 10 bytes
	pos += 10
	if pos >= len(raw) {
		return nil
	}
	numNames := int(raw[pos])
	pos++
	if numNames <= 0 || numNames > 64 {
		return nil
	}

	info := &NetBIOSInfo{}
	for i := 0; i < numNames; i++ {
		if pos+18 > len(raw) {
			return nil
		}
		name := strings.TrimSpace(string(raw[pos : pos+15]))
		suffix := raw[pos+15]
		flags := binary.BigEndian.Uint16(raw[pos+16 : pos+18])
		isGroup := (flags & 0x8000) != 0
		pos += 18
		if name == "" {
			continue
		}
		if !isGroup && suffix == 0x00 && info.Hostname == "" {
			info.Hostname = name
		} else if isGroup && suffix == 0x00 && info.Workgroup == "" {
			info.Workgroup = name
		}
	}
	if pos+6 <= len(raw) {
		m := raw[pos : pos+6]
		if m[0]|m[1]|m[2]|m[3]|m[4]|m[5] != 0 {
			info.MAC = fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5])
		}
	}
	if info.Hostname == "" && info.Workgroup == "" && info.MAC == "" {
		return nil
	}
	return info
}
