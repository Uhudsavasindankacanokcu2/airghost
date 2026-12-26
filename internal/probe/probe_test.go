package probe

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRTSPDescribeAuthCheck(t *testing.T) {
	startMock := func(describeResp string) (string, int, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					br := bufio.NewReader(conn)
					first, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if strings.HasPrefix(first, "OPTIONS ") {
						_, _ = conn.Write([]byte("RTSP/1.0 200 OK\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n"))
					} else if strings.HasPrefix(first, "DESCRIBE ") {
						_, _ = conn.Write([]byte(describeResp))
					}
				}(c)
			}
		}()
		host, portStr, _ := net.SplitHostPort(ln.Addr().String())
		var p int
		for i := 0; i < len(portStr); i++ {
			p = p*10 + int(portStr[i]-'0')
		}
		return host, p, func() { _ = ln.Close() }
	}

	h1, p1, close1 := startMock("RTSP/1.0 200 OK\r\nContent-Type: application/sdp\r\n\r\nv=0\r\nm=video 0 RTP/AVP 96\r\n")
	defer close1()
	info1 := PortInfo{Port: p1, Service: "rtsp"}
	fillRTSPDescribe(h1, p1, time.Second, &info1)
	if info1.RTSPAuth != "unauthenticated" {
		t.Fatalf("expected unauthenticated, got %+v", info1)
	}

	h2, p2, close2 := startMock("RTSP/1.0 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"IPCam\"\r\n\r\n")
	defer close2()
	info2 := PortInfo{Port: p2, Service: "rtsp"}
	fillRTSPDescribe(h2, p2, time.Second, &info2)
	if info2.RTSPAuth != "required" || info2.AuthRealm != "IPCam" {
		t.Fatalf("expected required+IPCam realm, got %+v", info2)
	}
}

func TestTLSCertFingerprintExtraction(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nvr-01.local", Organization: []string{"Reolink Tech"}},
		DNSNames:     []string{"nvr-01.local", "reolink.lan"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<title>NVR</title>"))
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	srv.StartTLS()
	defer srv.Close()

	host, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	info := PortInfo{Port: port, Service: "https"}
	fillTLSAndHTTPInfo(host, port, time.Second, &info)
	if info.TLSCN != "nvr-01.local" || info.TLSOrg != "Reolink Tech" || len(info.TLSSANs) != 2 {
		t.Fatalf("unexpected TLS fingerprint: %+v", info)
	}
}
