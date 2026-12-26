package probe

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// PortInfo captures service metadata safely gathered from a local LAN port.
type PortInfo struct {
	Port       int      `json:"port"`
	Service    string   `json:"service"`
	Banner     string   `json:"banner,omitempty"`
	Title      string   `json:"title,omitempty"`
	Server     string   `json:"server,omitempty"`
	AuthRealm  string   `json:"auth_realm,omitempty"`
	RTSPAuth   string   `json:"rtsp_auth,omitempty"` // "unauthenticated" or "required"
	TLSCN      string   `json:"tls_cn,omitempty"`
	TLSOrg     string   `json:"tls_org,omitempty"`
	TLSSANs    []string `json:"tls_sans,omitempty"`
	TLSIssuer  string   `json:"tls_issuer,omitempty"`
	SelfSigned bool     `json:"self_signed,omitempty"`
	TLSExpiry  string   `json:"tls_expiry,omitempty"`
}

var defaultPorts = []struct {
	port int
	svc  string
}{
	{22, "ssh"},
	{23, "telnet"},
	{80, "http"},
	{443, "https"},
	{445, "smb"},
	{554, "rtsp"},
	{1883, "mqtt"},
	{2323, "telnet-alt"},
	{5000, "upnp-http"},
	{5555, "adb"},
	{8000, "hikvision-sdk"},
	{8009, "google-cast-tls"},
	{8080, "http-alt"},
	{8123, "home-assistant"},
	{8443, "https-alt"},
	{8554, "rtsp-alt"},
	{9100, "printer"},
	{37777, "dahua-sdk"},
}

var (
	titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	realmRe = regexp.MustCompile(`(?i)realm="([^"]+)"`)
)

// Host safely probes common service ports on a private RFC1918/loopback host.
// Non-private IPs are rejected immediately.
func Host(ipStr string, timeout time.Duration) []PortInfo {
	ip := net.ParseIP(ipStr)
	if ip == nil || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return nil
	}
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}

	var mu sync.Mutex
	var results []PortInfo
	var wg sync.WaitGroup

	for _, p := range defaultPorts {
		wg.Add(1)
		go func(port int, svc string) {
			defer wg.Done()
			info, ok := probePort(ipStr, port, svc, timeout)
			if !ok {
				return
			}
			mu.Lock()
			results = append(results, info)
			mu.Unlock()
		}(p.port, p.svc)
	}
	wg.Wait()
	return results
}

func probePort(ip string, port int, svc string, timeout time.Duration) (PortInfo, bool) {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return PortInfo{}, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	info := PortInfo{Port: port, Service: svc}
	switch port {
	case 22:
		if line, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
			info.Banner = strings.TrimSpace(line)
		}
	case 554, 8554:
		fillRTSPOptions(conn, ip, port, &info)
		fillRTSPDescribe(ip, port, timeout, &info)
	case 80, 5000, 8080, 8123:
		fillHTTPInfo(ip, port, false, timeout, &info)
	case 443, 8009, 8443:
		fillTLSAndHTTPInfo(ip, port, timeout, &info)
	}
	return info, true
}

func fillRTSPOptions(conn net.Conn, ip string, port int, info *PortInfo) {
	req := fmt.Sprintf("OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: airghost/1.1\r\n\r\n", ip, port)
	if _, err := conn.Write([]byte(req)); err != nil {
		return
	}
	br := bufio.NewReader(conn)
	var parts []string
	for i := 0; i < 16; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		low := strings.ToLower(line)
		if i == 0 && strings.HasPrefix(low, "rtsp/") {
			parts = append(parts, line)
		} else if strings.HasPrefix(low, "server:") || strings.HasPrefix(low, "public:") {
			parts = append(parts, line)
		}
	}
	if len(parts) > 0 {
		info.Banner = strings.Join(parts, " | ")
	}
}

func fillRTSPDescribe(ip string, port int, timeout time.Duration, info *PortInfo) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("DESCRIBE rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 2\r\nAccept: application/sdp\r\nUser-Agent: airghost/1.2\r\n\r\n", ip, port)
	if _, err := conn.Write([]byte(req)); err != nil {
		return
	}
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	statusLine = strings.TrimSpace(statusLine)
	upper := strings.ToUpper(statusLine)
	var bodyBuf strings.Builder
	for i := 0; i < 20; i++ {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			break
		}
		trimmed := strings.TrimSpace(line)
		low := strings.ToLower(trimmed)
		if strings.HasPrefix(low, "www-authenticate:") && info.AuthRealm == "" {
			wa := strings.TrimSpace(trimmed[len("www-authenticate:"):])
			if m := realmRe.FindStringSubmatch(wa); len(m) == 2 {
				info.AuthRealm = m[1]
			} else {
				info.AuthRealm = wa
			}
		}
		bodyBuf.WriteString(low)
		bodyBuf.WriteByte('\n')
	}
	if strings.Contains(upper, " 401") || strings.Contains(upper, " 403") {
		info.RTSPAuth = "required"
	} else if strings.Contains(upper, " 200") || (strings.Contains(bodyBuf.String(), "v=0") && strings.Contains(bodyBuf.String(), "m=video")) {
		info.RTSPAuth = "unauthenticated"
	}
}

func fillHTTPInfo(ip string, port int, useTLS bool, timeout time.Duration, info *PortInfo) {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	client := &http.Client{
		Timeout: timeout + 200*time.Millisecond,
		Transport: &http.Transport{
			// unhack:ignore ast/go-tls-insecure read-only RFC1918 LAN probe reads self-signed device headers
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get(fmt.Sprintf("%s://%s:%d/", scheme, ip, port))
	if err != nil {
		return
	}
	defer resp.Body.Close()
	info.Server = resp.Header.Get("Server")
	if wa := resp.Header.Get("WWW-Authenticate"); wa != "" {
		if m := realmRe.FindStringSubmatch(wa); len(m) == 2 {
			info.AuthRealm = m[1]
		} else {
			info.AuthRealm = wa
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return
	}
	if m := titleRe.FindSubmatch(body); len(m) == 2 {
		t := strings.Join(strings.Fields(string(m[1])), " ")
		if len(t) > 80 {
			t = t[:80]
		}
		info.Title = t
	}
}

func fillTLSAndHTTPInfo(ip string, port int, timeout time.Duration, info *PortInfo) {
	dialer := &net.Dialer{Timeout: timeout}
	// unhack:ignore ast/go-tls-insecure RFC1918 LAN probe extracts X.509 CN/Org/SAN from self-signed certs
	tconn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err == nil {
		state := tconn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			info.TLSCN = cert.Subject.CommonName
			if len(cert.Subject.Organization) > 0 {
				info.TLSOrg = cert.Subject.Organization[0]
			}
			if len(cert.DNSNames) > 0 {
				limit := len(cert.DNSNames)
				if limit > 4 {
					limit = 4
				}
				info.TLSSANs = append([]string{}, cert.DNSNames[:limit]...)
			}
			if info.TLSCN == "" && len(cert.DNSNames) > 0 {
				info.TLSCN = cert.DNSNames[0]
			}
			if info.TLSCN == "" && info.TLSOrg != "" {
				info.TLSCN = info.TLSOrg
			}
			info.TLSIssuer = cert.Issuer.CommonName
			if info.TLSIssuer == "" && len(cert.Issuer.Organization) > 0 {
				info.TLSIssuer = cert.Issuer.Organization[0]
			}
			info.SelfSigned = cert.Subject.String() == cert.Issuer.String()
			if !cert.NotAfter.IsZero() {
				info.TLSExpiry = cert.NotAfter.UTC().Format("2006-01-02")
			}
		}
		_ = tconn.Close()
	}
	if port != 8009 {
		fillHTTPInfo(ip, port, true, timeout, info)
	}
}
