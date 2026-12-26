package discover

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// ONVIFDevice describes an IP camera or NVR discovered via WS-Discovery multicast.
type ONVIFDevice struct {
	IP       string   `json:"ip"`
	XAddrs   string   `json:"xaddrs,omitempty"`
	Types    string   `json:"types,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
	Name     string   `json:"name,omitempty"`
	Hardware string   `json:"hardware,omitempty"`
}

const onvifProbeTemplate = `<?xml version="1.0" encoding="UTF-8"?>` +
	`<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" ` +
	`xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
	`xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" ` +
	`xmlns:dn="http://www.onvif.org/ver10/network/wsdl">` +
	`<e:Header>` +
	`<w:MessageID>uuid:%s</w:MessageID>` +
	`<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>` +
	`<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>` +
	`</e:Header>` +
	`<e:Body><d:Probe><d:Types>%s</d:Types></d:Probe></e:Body>` +
	`</e:Envelope>`

// QueryONVIF sends SOAP WS-Discovery probes to 239.255.255.250:3702 to detect
// ONVIF cameras and NVRs natively without root privileges.
func QueryONVIF(timeout time.Duration) map[string]*ONVIFDevice {
	results := make(map[string]*ONVIFDevice)
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	maddr, err := net.ResolveUDPAddr("udp4", "239.255.255.250:3702")
	if err != nil {
		return results
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return results
	}
	defer conn.Close()

	now := time.Now().UnixNano()
	probes := []string{
		fmt.Sprintf(onvifProbeTemplate, fmt.Sprintf("a1b2c3d4-%012x", now&0xffffffffffff), "dn:NetworkVideoTransmitter"),
		fmt.Sprintf(onvifProbeTemplate, fmt.Sprintf("e5f6a7b8-%012x", (now+1)&0xffffffffffff), "tds:Device"),
	}
	for _, p := range probes {
		_, _ = conn.WriteToUDP([]byte(p), maddr)
	}

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 8192)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		dev := ParseONVIFProbeMatch(src.IP.String(), buf[:n])
		if dev != nil {
			results[src.IP.String()] = dev
		}
	}
	return results
}

// ParseONVIFProbeMatch parses a WS-Discovery SOAP ProbeMatch response.
func ParseONVIFProbeMatch(ip string, raw []byte) *ONVIFDevice {
	xml := string(raw)
	low := strings.ToLower(xml)
	if !strings.Contains(low, "probematch") && !strings.Contains(low, "onvif") {
		return nil
	}
	dev := &ONVIFDevice{IP: ip}
	dev.XAddrs = extractXMLTagNS(xml, "XAddrs")
	dev.Types = extractXMLTagNS(xml, "Types")
	rawScopes := extractXMLTagNS(xml, "Scopes")
	for _, s := range strings.Fields(rawScopes) {
		if len(dev.Scopes) < 24 {
			dev.Scopes = append(dev.Scopes, s)
		}
		sl := strings.ToLower(s)
		if idx := strings.Index(sl, "/name/"); idx >= 0 && dev.Name == "" {
			if un, err := url.PathUnescape(s[idx+len("/name/"):]); err == nil {
				dev.Name = un
			}
		}
		if idx := strings.Index(sl, "/hardware/"); idx >= 0 && dev.Hardware == "" {
			if un, err := url.PathUnescape(s[idx+len("/hardware/"):]); err == nil {
				dev.Hardware = un
			}
		}
	}
	return dev
}

// extractXMLTagNS finds <tag>...</tag> or <prefix:tag>...</prefix:tag> case-insensitively.
func extractXMLTagNS(xml, localName string) string {
	low := strings.ToLower(xml)
	needle := strings.ToLower(localName)
	pos := 0
	for pos < len(low) {
		lt := strings.IndexByte(low[pos:], '<')
		if lt < 0 {
			return ""
		}
		lt += pos
		gt := strings.IndexByte(low[lt:], '>')
		if gt < 0 {
			return ""
		}
		gt += lt
		tag := strings.TrimSpace(low[lt+1 : gt])
		if !strings.HasPrefix(tag, "/") && !strings.HasPrefix(tag, "?") {
			namePart := tag
			if sp := strings.IndexAny(namePart, " \t\r\n"); sp >= 0 {
				namePart = namePart[:sp]
			}
			if colon := strings.LastIndexByte(namePart, ':'); colon >= 0 {
				namePart = namePart[colon+1:]
			}
			if namePart == needle {
				// Find matching closing tag.
				contentStart := gt + 1
				closeIdx := findCloseTagNS(low, contentStart, needle)
				if closeIdx > contentStart {
					return strings.TrimSpace(xml[contentStart:closeIdx])
				}
				return ""
			}
		}
		pos = gt + 1
	}
	return ""
}

func findCloseTagNS(low string, start int, needle string) int {
	pos := start
	for pos < len(low) {
		lt := strings.Index(low[pos:], "</")
		if lt < 0 {
			return -1
		}
		lt += pos
		gt := strings.IndexByte(low[lt:], '>')
		if gt < 0 {
			return -1
		}
		gt += lt
		namePart := strings.TrimSpace(low[lt+2 : gt])
		if colon := strings.LastIndexByte(namePart, ':'); colon >= 0 {
			namePart = namePart[colon+1:]
		}
		if namePart == needle {
			return lt
		}
		pos = gt + 1
	}
	return -1
}
