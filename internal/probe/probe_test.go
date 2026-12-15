package probe

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestProbeBlocksPublicIP(t *testing.T) {
	if res := Host("8.8.8.8", 100*time.Millisecond); res != nil {
		t.Fatalf("expected public IP refused, got %+v", res)
	}
}

func TestFillTLSAndHTTPInfoLocalServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "CamOS/2.1")
		_, _ = fmt.Fprint(w, "<html><head><title>Hallway IP Camera</title></head></html>")
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	var info PortInfo
	fillTLSAndHTTPInfo(u.Hostname(), port, 500*time.Millisecond, &info)
	if info.Server != "CamOS/2.1" || info.Title != "Hallway IP Camera" {
		t.Fatalf("unexpected http metadata: %+v", info)
	}
	if info.TLSCN == "" && info.TLSIssuer == "" {
		t.Fatalf("expected TLS cert metadata extracted, got %+v", info)
	}
}
