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
	Port      int    `json:"port"`
	Service   string `json:"service"`
	Banner    string `json:"banner,omitempty"`
	Title     string `json:"title,omitempty"`
	Server    string `json:"server,omitempty"`
	TLSCN     string `json:"tls_cn,omitempty"`
	TLSIssuer string `json:"tls_issuer,omitempty"`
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
	{5555, "adb"},
	{8080, "http-alt"},
	{8443, "https-alt"},
	{8554, "rtsp-alt"},
	{9100, "printer"},
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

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
	case 80, 8080:
		fillHTTPInfo(ip, port, false, timeout, &info)
	case 443, 8443:
		fillTLSAndHTTPInfo(ip, port, timeout, &info)
	}
	return info, true
}

func fillHTTPInfo(ip string, port int, useTLS bool, timeout time.Duration, info *PortInfo) {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	client := &http.Client{
		Timeout: timeout + 200*time.Millisecond,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // local LAN self-signed certs
		},
	}
	resp, err := client.Get(fmt.Sprintf("%s://%s:%d/", scheme, ip, port))
	if err != nil {
		return
	}
	defer resp.Body.Close()
	info.Server = resp.Header.Get("Server")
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
	tconn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)), &tls.Config{
		InsecureSkipVerify: true, // local LAN certificate inspection
	})
	if err == nil {
		state := tconn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			info.TLSCN = cert.Subject.CommonName
			if info.TLSCN == "" && len(cert.DNSNames) > 0 {
				info.TLSCN = cert.DNSNames[0]
			}
			if info.TLSCN == "" && len(cert.Subject.Organization) > 0 {
				info.TLSCN = cert.Subject.Organization[0]
			}
			info.TLSIssuer = cert.Issuer.CommonName
			if info.TLSIssuer == "" && len(cert.Issuer.Organization) > 0 {
				info.TLSIssuer = cert.Issuer.Organization[0]
			}
		}
		_ = tconn.Close()
	}
	fillHTTPInfo(ip, port, true, timeout, info)
}
