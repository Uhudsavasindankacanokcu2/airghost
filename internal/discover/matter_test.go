package discover

import "testing"

func TestParseMatterFromMDNS(t *testing.T) {
	// 1. Open commissioning Matter device (_matterc._udp + VP=4447+100 + CM=1 + D=3840).
	m := ParseMatterFromMDNS(
		[]string{"1234._matterc._udp.local"},
		[]string{"VP=4447+100", "CM=1", "D=3840", "DN=Aqara Camera G3"},
	)
	if m == nil {
		t.Fatal("expected MatterInfo, got nil")
	}
	if m.Role != "matter_commissionable" || !m.CommissioningOpen {
		t.Fatalf("expected commissionable open Matter node, got %+v", m)
	}
	if m.VendorID != 0x115F || m.VendorName != "Aqara (Lumi)" || m.ProductID != 100 {
		t.Fatalf("unexpected VP decode: %+v", m)
	}
	if m.Discriminator != "3840" || m.ModelName != "Aqara Camera G3" {
		t.Fatalf("unexpected discriminator/model: %+v", m)
	}

	// 2. Thread Border Router (_meshcop._udp + nn/vn/mn).
	tr := ParseMatterFromMDNS(
		[]string{"HomePod._meshcop._udp.local"},
		[]string{"nn=MyThreadNet", "vn=Apple Inc.", "mn=HomePod mini"},
	)
	if tr == nil || tr.Role != "thread_border_router" || tr.CommissioningOpen {
		t.Fatalf("unexpected Thread Border Router decode: %+v", tr)
	}
	if tr.ThreadNetwork != "MyThreadNet" || tr.VendorName != "Apple Inc." || tr.ModelName != "HomePod mini" {
		t.Fatalf("unexpected Thread TXT fields: %+v", tr)
	}

	// 3. Unrelated mDNS service returns nil.
	if got := ParseMatterFromMDNS([]string{"_ssh._tcp.local"}, []string{"foo=bar"}); got != nil {
		t.Fatalf("expected nil for non-Matter service, got %+v", got)
	}
}
