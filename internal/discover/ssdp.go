package discover

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SSDPDevice holds metadata parsed from SSDP M-SEARCH replies and local UPnP XML.
type SSDPDevice struct {
	IP           string `json:"ip"`
	Location     string `json:"location,omitempty"`
	Server       string `json:"server,omitempty"`
	FriendlyName string `json:"friendly_name,omitempty"`
	Manufacturer string `json:"manufacturer,omitempty"`
	ModelName    string `json:"model_name,omitempty"`
	DeviceType   string `json:"device_type,omitempty"`
}

// QuerySSDP sends multicast M-SEARCH to 239.255.255.250:1900 and fetches
// UPnP device descriptors strictly from private RFC1918/loopback hosts.
func QuerySSDP(timeout time.Duration) map[string]*SSDPDevice {
	out := make(map[string]*SSDPDevice)
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}

	maddr, err := net.ResolveUDPAddr("udp4", "239.255.255.250:1900")
	if err != nil {
		return out
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return out
	}
	defer conn.Close()

	req := "M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: ssdp:all\r\n\r\n"
	_, _ = conn.WriteToUDP([]byte(req), maddr)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	client := &http.Client{Timeout: 600 * time.Millisecond}

	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			break
		}
		ip := src.IP.String()
		dev := ParseSSDPResponse(ip, buf[:n])
		if existing, ok := out[ip]; ok {
			if existing.FriendlyName != "" {
				continue
			}
		}
		if dev.Location != "" && IsSafeLocalURL(dev.Location) {
			fetchUPnPXML(client, dev)
		}
		out[ip] = dev
	}
	return out
}

// ParseSSDPResponse parses headers from a single SSDP UDP reply.
func ParseSSDPResponse(ip string, raw []byte) *SSDPDevice {
	dev := &SSDPDevice{IP: ip}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "LOCATION":
			dev.Location = v
		case "SERVER":
			dev.Server = v
		}
	}
	return dev
}

// IsSafeLocalURL allows fetching UPnP XML strictly from RFC1918/loopback IPs
// (never public IPs or link-local cloud metadata 169.254.169.254).
func IsSafeLocalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback()
}

func fetchUPnPXML(client *http.Client, dev *SSDPDevice) {
	resp, err := client.Get(dev.Location)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return
	}
	ParseUPnPXML(string(body), dev)
}

// ParseUPnPXML extracts common UPnP identity tags from an XML descriptor.
func ParseUPnPXML(xml string, dev *SSDPDevice) {
	if v := extractXMLTag(xml, "friendlyName"); v != "" {
		dev.FriendlyName = v
	}
	if v := extractXMLTag(xml, "manufacturer"); v != "" {
		dev.Manufacturer = v
	}
	if v := extractXMLTag(xml, "modelName"); v != "" {
		dev.ModelName = v
	}
	if v := extractXMLTag(xml, "deviceType"); v != "" {
		dev.DeviceType = v
	}
}

func extractXMLTag(xml, tag string) string {
	open := "<" + tag + ">"
	closeTag := "</" + tag + ">"
	s := strings.Index(xml, open)
	if s < 0 {
		return ""
	}
	rest := xml[s+len(open):]
	e := strings.Index(rest, closeTag)
	if e < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:e])
}
