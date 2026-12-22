package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/classify"
)

func TestUIEndpoints(t *testing.T) {
	h := NewHandler(func() baseline.Snapshot {
		return baseline.Snapshot{
			Timestamp: time.Now().UTC(),
			Gateway:   "192.168.1.1",
			Devices:   []classify.Device{{IP: "192.168.1.50", Kind: "camera", Vendor: "Hikvision", Risk: "high"}},
		}
	})

	r1 := httptest.NewRecorder()
	h.ServeHTTP(r1, httptest.NewRequest(http.MethodGet, "/", nil))
	if r1.Code != http.StatusOK || !strings.Contains(r1.Body.String(), "airghost") {
		t.Fatalf("GET / failed: %d", r1.Code)
	}

	r2 := httptest.NewRecorder()
	h.ServeHTTP(r2, httptest.NewRequest(http.MethodGet, "/api/scan", nil))
	if r2.Code != http.StatusOK || !strings.Contains(r2.Body.String(), "Hikvision") {
		t.Fatalf("GET /api/scan failed: %d %s", r2.Code, r2.Body.String())
	}
}
