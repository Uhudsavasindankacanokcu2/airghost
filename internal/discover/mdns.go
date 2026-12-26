package discover

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"time"
)

// MDNSRecord describes a service or host discovered via multicast DNS.
type MDNSRecord struct {
	IP       string   `json:"ip"`
	IPv6     []string `json:"ipv6,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	Services []string `json:"services,omitempty"`
	TXT      []string `json:"txt,omitempty"`
}

var mdnsQueryServices = []string{
	"_services._dns-sd._udp.local",
	"_airplay._tcp.local",
	"_raop._tcp.local",
	"_googlecast._tcp.local",
	"_hap._tcp.local",
	"_homekit._tcp.local",
	"_matter._tcp.local",
	"_matterc._udp.local",
	"_meshcop._udp.local",
	"_rtsp._tcp.local",
	"_onvif._tcp.local",
	"_axis-video._tcp.local",
	"_sonos._tcp.local",
	"_hue._tcp.local",
	"_shelly._tcp.local",
	"_nanoleafapi._tcp.local",
	"_elg._tcp.local",
	"_octoprint._tcp.local",
	"_esphomelib._tcp.local",
	"_miio._udp.local",
	"_http._tcp.local",
	"_ssh._tcp.local",
	"_smb._tcp.local",
	"_ipp._tcp.local",
}

// QueryMDNS sends multicast DNS PTR queries on 224.0.0.251:5353 and parses replies.
func QueryMDNS(timeout time.Duration) map[string]*MDNSRecord {
	results := make(map[string]*MDNSRecord)
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	maddr, err := net.ResolveUDPAddr("udp4", "224.0.0.251:5353")
	if err != nil {
		return results
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return results
	}
	defer conn.Close()

	for i, svc := range mdnsQueryServices {
		pkt := buildMDNSQuery(uint16(i+1), svc, 12) // PTR
		_, _ = conn.WriteToUDP(pkt, maddr)
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		rec := ParseMDNSPacket(buf[:n])
		ip := src.IP.String()
		if rec.IP != "" {
			ip = rec.IP
		}
		cur := results[ip]
		if cur == nil {
			cur = &MDNSRecord{IP: ip}
			results[ip] = cur
		}
		if rec.Hostname != "" {
			cur.Hostname = rec.Hostname
		}
		cur.IPv6 = appendUnique(cur.IPv6, rec.IPv6...)
		cur.Services = appendUnique(cur.Services, rec.Services...)
		cur.TXT = appendUnique(cur.TXT, rec.TXT...)
	}
	return results
}

// ParseMDNSPacket parses PTR, SRV, TXT, and A records from a raw DNS/mDNS packet.
func ParseMDNSPacket(pkt []byte) MDNSRecord {
	var rec MDNSRecord
	if len(pkt) < 12 {
		return rec
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))

	pos := 12
	for i := 0; i < qd; i++ {
		_, next, err := decodeDNSName(pkt, pos)
		if err != nil || next+4 > len(pkt) {
			return rec
		}
		pos = next + 4
	}

	totalRR := an + ns + ar
	for i := 0; i < totalRR && i < 64; i++ {
		_, next, err := decodeDNSName(pkt, pos)
		if err != nil || next+10 > len(pkt) {
			break
		}
		typ := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataOff := next + 10
		if rdataOff+rdlen > len(pkt) {
			break
		}

		switch typ {
		case 1: // A
			if rdlen == 4 && rec.IP == "" {
				rec.IP = net.IP(pkt[rdataOff : rdataOff+4]).String()
			}
		case 28: // AAAA
			if rdlen == 16 {
				v6 := net.IP(pkt[rdataOff : rdataOff+16]).String()
				if v6 != "" && v6 != "::1" && !strings.HasPrefix(strings.ToLower(v6), "ff") {
					rec.IPv6 = appendUnique(rec.IPv6, v6)
				}
			}
		case 12: // PTR
			if name, _, err := decodeDNSName(pkt, rdataOff); err == nil && name != "" {
				rec.Services = appendUnique(rec.Services, name)
			}
		case 16: // TXT
			end := rdataOff + rdlen
			tpos := rdataOff
			for tpos < end {
				l := int(pkt[tpos])
				tpos++
				if tpos+l > end {
					break
				}
				if l > 0 {
					rec.TXT = appendUnique(rec.TXT, string(pkt[tpos:tpos+l]))
				}
				tpos += l
			}
		case 33: // SRV
			if rdlen >= 6 {
				if target, _, err := decodeDNSName(pkt, rdataOff+6); err == nil && target != "" {
					rec.Hostname = target
				}
			}
		}
		pos = rdataOff + rdlen
	}
	return rec
}

func buildMDNSQuery(id uint16, name string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	pkt = append(pkt, tail[:]...)
	return pkt
}

func decodeDNSName(pkt []byte, offset int) (string, int, error) {
	var labels []string
	pos := offset
	nextOffset := 0
	jumped := false
	jumps := 0
	for {
		if pos >= len(pkt) {
			return "", 0, errors.New("dns name oob")
		}
		l := int(pkt[pos])
		if l == 0 {
			if !jumped {
				nextOffset = pos + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if pos+1 >= len(pkt) {
				return "", 0, errors.New("truncated pointer")
			}
			ptr := ((l & 0x3F) << 8) | int(pkt[pos+1])
			if ptr >= len(pkt) {
				return "", 0, errors.New("pointer oob")
			}
			if !jumped {
				nextOffset = pos + 2
				jumped = true
			}
			pos = ptr
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("pointer loop")
			}
			continue
		}
		if l > 63 || pos+1+l > len(pkt) {
			return "", 0, errors.New("invalid label")
		}
		labels = append(labels, string(pkt[pos+1:pos+1+l]))
		pos += 1 + l
	}
	return strings.Join(labels, "."), nextOffset, nil
}

func appendUnique(dst []string, items ...string) []string {
	for _, item := range items {
		exists := false
		for _, d := range dst {
			if d == item {
				exists = true
				break
			}
		}
		if !exists && len(dst) < 24 {
			dst = append(dst, item)
		}
	}
	return dst
}
