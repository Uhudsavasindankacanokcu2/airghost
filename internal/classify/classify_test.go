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
