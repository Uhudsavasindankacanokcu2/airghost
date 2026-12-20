package baseline

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/classify"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/probe"
)

func TestSaveLoadAndCompare(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "base.json")

	oldSnap := Snapshot{
		Timestamp: time.Now().UTC(),
		Gateway:   "192.168.1.1",
		Devices: []classify.Device{
			{IP: "192.168.1.1", MAC: "14:CC:20:01:02:03", Ports: []probe.PortInfo{{Port: 80}}},
			{IP: "192.168.1.20", MAC: "00:11:22:33:44:55"},
		},
	}
	if err := Save(path, oldSnap); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	newSnap := Snapshot{
		Timestamp: time.Now().UTC(),
		Gateway:   "192.168.1.1",
		Devices: []classify.Device{
			{IP: "192.168.1.1", MAC: "14:CC:20:01:02:03", Ports: []probe.PortInfo{{Port: 80}, {Port: 23}}},
			{IP: "192.168.1.50", MAC: "00:12:12:AA:BB:CC", Kind: "camera"},
		},
	}
	d := Compare(loaded, newSnap)
	if len(d.NewDevices) != 1 || len(d.GoneDevices) != 1 || len(d.NewPorts) != 1 || d.NewPorts[0].Port != 23 {
		t.Fatalf("unexpected diff: %+v", d)
	}
}
