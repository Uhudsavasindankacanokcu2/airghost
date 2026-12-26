package probe

import (
	"bufio"
	"net"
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
