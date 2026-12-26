package oui

import "testing"

func TestNormalizeAndLookup(t *testing.T) {
	if got := NormalizeMAC("0:12:12:a:b:c"); got != "00:12:12:0A:0B:0C" {
		t.Fatalf("unexpected norm mac: %q", got)
	}
	hik := Lookup("00:12:12:ab:cd:ef")
	if hik.Vendor != "Hikvision" || hik.Hint != "camera" {
		t.Fatalf("unexpected hikvision lookup: %+v", hik)
	}
	randInfo := Lookup("da:a1:19:01:02:03")
	if randInfo.Hint != "mobile" {
		t.Fatalf("expected randomized mac detected, got %+v", randInfo)
	}
	if PrefixCount() < 280 {
		t.Fatalf("expected >=280 OUI prefixes, got %d", PrefixCount())
	}
}
