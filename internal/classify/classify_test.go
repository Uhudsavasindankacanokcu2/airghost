package classify

import (
	"testing"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/discover"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/oui"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/probe"
)

func TestClassifyCameraAirbnbAndRisks(t *testing.T) {
	arp := discover.ARPEntry{
		IP:     "192.168.1.50",
		MAC:    "00:12:12:AA:BB:CC",
		Vendor: oui.Lookup("00:12:12:AA:BB:CC"),
	}
	dev := Classify(arp, nil, nil, []probe.PortInfo{{Port: 554, Service: "rtsp"}}, "192.168.1.1", true)
	if dev.Kind != "camera" || dev.Risk != "high" || len(dev.Reasons) < 2 {
		t.Fatalf("expected high-risk camera, got %+v", dev)
	}

	gw := Classify(discover.ARPEntry{IP: "192.168.1.1", MAC: "14:CC:20:01:02:03"}, nil, nil, []probe.PortInfo{{Port: 23, Service: "telnet"}}, "192.168.1.1", false)
	if !gw.IsGateway || gw.Kind != "router" || gw.Risk != "high" {
		t.Fatalf("expected high-risk gateway with telnet, got %+v", gw)
	}

	adb := Classify(discover.ARPEntry{IP: "192.168.1.77", MAC: "D8:31:34:11:22:33"}, nil, nil, []probe.PortInfo{{Port: 5555, Service: "adb"}}, "192.168.1.1", false)
	if adb.Risk != "high" {
		t.Fatalf("expected exposed ADB flagged high, got %+v", adb)
	}
}
