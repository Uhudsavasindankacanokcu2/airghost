package discover

import "testing"

func TestParseHomeKitFromMDNS(t *testing.T) {
	// Unpaired IP camera (_hap._tcp, sf=1, ci=17).
	info := ParseHomeKitFromMDNS(
		[]string{"MyCam._hap._tcp.local"},
		[]string{"sf=1", "ci=17", "md=Doorbell Cam Pro", "id=AA:BB:CC:DD:EE:FF"},
	)
	if info == nil {
		t.Fatal("expected HomeKitInfo, got nil")
	}
	if info.CategoryID != 17 || info.Category != "IP Camera" {
		t.Fatalf("unexpected category: %+v", info)
	}
	if !info.Unpaired || info.StatusFlags != 1 {
		t.Fatalf("expected unpaired sf=1, got %+v", info)
	}
	if info.Model != "Doorbell Cam Pro" {
		t.Fatalf("unexpected model: %+v", info)
	}

	// Video doorbell (ci=18), paired (sf=0).
	doorbell := ParseHomeKitFromMDNS(
		[]string{"FrontDoor._hap._tcp.local"},
		[]string{"ci=18", "sf=0", "md=Video Doorbell"},
	)
	if doorbell == nil || doorbell.CategoryID != 18 || doorbell.Category != "Video Doorbell" {
		t.Fatalf("unexpected doorbell decode: %+v", doorbell)
	}
	if doorbell.Unpaired || doorbell.StatusFlags != 0 {
		t.Fatalf("expected paired doorbell (sf=0), got %+v", doorbell)
	}

	// Door lock (ci=6) keeps category metadata.
	lock := ParseHomeKitFromMDNS(
		[]string{"Lock._homekit._tcp.local"},
		[]string{"ci=6", "sf=1", "md=Smart Lock"},
	)
	if lock == nil || lock.CategoryID != 6 || lock.Category != "Door Lock" || !lock.Unpaired {
		t.Fatalf("unexpected lock decode: %+v", lock)
	}

	// Non-HomeKit service returns nil.
	if got := ParseHomeKitFromMDNS([]string{"_ssh._tcp.local"}, []string{"sf=1", "ci=17"}); got != nil {
		t.Fatalf("expected nil for non-HomeKit service, got %+v", got)
	}
}
