package classify

import (
	"strings"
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

func TestClassifyMDNSTXTEnrichment(t *testing.T) {
	mdns := &discover.MDNSRecord{
		Hostname: "MacBook-Pro.local",
		Services: []string{"_airplay._tcp.local", "_companion-link._tcp.local"},
		TXT:      []string{"deviceid=c6:87:d8:ad:3e:54", "model=Mac15,6"},
	}
	dev := Classify(discover.ARPEntry{IP: "192.168.1.105"}, mdns, nil, nil, "192.168.1.1", false)
	if dev.MAC != "C6:87:D8:AD:3E:54" {
		t.Fatalf("expected MAC from mDNS deviceid, got %q", dev.MAC)
	}
	if dev.Model != "Mac15,6" {
		t.Fatalf("expected model Mac15,6, got %q", dev.Model)
	}
	if dev.Vendor != "Apple" {
		t.Fatalf("expected Apple vendor enrichment, got %q", dev.Vendor)
	}
	if dev.Kind != "workstation" {
		t.Fatalf("expected workstation kind, got %q", dev.Kind)
	}
}

func TestClassifyTLSCertEnrichment(t *testing.T) {
	ports := []probe.PortInfo{{
		Port:    443,
		Service: "https",
		TLSCN:   "nas-home.local",
		TLSOrg:  "Synology Inc.",
		TLSSANs: []string{"nas-home.local"},
	}}
	dev := Classify(discover.ARPEntry{IP: "192.168.1.90"}, nil, nil, ports, "192.168.1.1", false)
	if dev.Vendor != "Synology" || dev.Kind != "nas" {
		t.Fatalf("expected Synology NAS from TLS cert, got %+v", dev)
	}
}

func TestClassifyHomeKitCameraAndUnpaired(t *testing.T) {
	// HomeKit IP camera (ci=17) behind a randomized MAC with sf=1 (unpaired).
	mdns := &discover.MDNSRecord{
		Hostname: "Camera._hap._tcp.local",
		Services: []string{"_hap._tcp.local"},
		TXT:      []string{"sf=1", "ci=17", "md=Unbranded Cam"},
	}
	dev := Classify(discover.ARPEntry{IP: "192.168.1.90", MAC: "A2:3B:4C:5D:6E:7F"}, mdns, nil, nil, "192.168.1.1", true)
	if dev.Kind != "camera" {
		t.Fatalf("expected HomeKit ci=17 to classify as camera, got kind=%q", dev.Kind)
	}
	if dev.HomeKit == nil || !dev.HomeKit.Unpaired || dev.HomeKit.CategoryID != 17 {
		t.Fatalf("expected parsed HomeKit metadata with unpaired sf=1, got %+v", dev.HomeKit)
	}
	foundUnpaired := false
	for _, r := range dev.Reasons {
		if strings.Contains(r, "sf=1") && strings.Contains(strings.ToLower(r), "unpaired") {
			foundUnpaired = true
			break
		}
	}
	if !foundUnpaired {
		t.Fatalf("expected unpaired sf=1 reason, got %+v", dev.Reasons)
	}
	if dev.Risk != "high" {
		t.Fatalf("expected high risk for unpaired HomeKit camera in airbnb mode, got %+v", dev)
	}

	// Video doorbell (ci=18) should also classify as camera.
	doorbell := &discover.MDNSRecord{
		Services: []string{"_hap._tcp.local"},
		TXT:      []string{"ci=18", "sf=0", "md=Doorbell"},
	}
	d := Classify(discover.ARPEntry{IP: "192.168.1.91", MAC: "A2:00:00:00:00:01"}, doorbell, nil, nil, "192.168.1.1", false)
	if d.Kind != "camera" {
		t.Fatalf("expected HomeKit ci=18 to classify as camera, got kind=%q", d.Kind)
	}
	if d.HomeKit == nil || d.HomeKit.Unpaired {
		t.Fatalf("expected paired HomeKit doorbell metadata, got %+v", d.HomeKit)
	}
}
