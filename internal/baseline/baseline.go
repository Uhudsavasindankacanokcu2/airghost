package baseline

import (
	"encoding/json"
	"os"
	"time"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/classify"
)

// Snapshot stores a point-in-time LAN inventory for drift detection.
type Snapshot struct {
	Timestamp time.Time         `json:"timestamp"`
	Gateway   string            `json:"gateway,omitempty"`
	Devices   []classify.Device `json:"devices"`
}

// Diff summarizes changes between a saved baseline and a fresh scan.
type Diff struct {
	NewDevices  []classify.Device `json:"new_devices,omitempty"`
	GoneDevices []classify.Device `json:"gone_devices,omitempty"`
	NewPorts    []PortChange      `json:"new_ports,omitempty"`
}

// PortChange records a newly opened port on a previously known host.
type PortChange struct {
	Key  string `json:"key"`
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

// Save writes snap to path as formatted JSON.
func Save(path string, snap Snapshot) error {
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Load reads a Snapshot from path.
func Load(path string) (Snapshot, error) {
	var snap Snapshot
	b, err := os.ReadFile(path)
	if err != nil {
		return snap, err
	}
	err = json.Unmarshal(b, &snap)
	return snap, err
}

// Compare computes deterministic differences between oldSnap and newSnap,
// keying devices by MAC when known (otherwise IP).
func Compare(oldSnap, newSnap Snapshot) Diff {
	key := func(d classify.Device) string {
		if d.MAC != "" {
			return d.MAC
		}
		return d.IP
	}

	oldMap := make(map[string]classify.Device, len(oldSnap.Devices))
	for _, d := range oldSnap.Devices {
		oldMap[key(d)] = d
	}
	newMap := make(map[string]classify.Device, len(newSnap.Devices))
	for _, d := range newSnap.Devices {
		newMap[key(d)] = d
	}

	var diff Diff
	for k, nd := range newMap {
		od, existed := oldMap[k]
		if !existed {
			diff.NewDevices = append(diff.NewDevices, nd)
			continue
		}
		oldPorts := make(map[int]bool, len(od.Ports))
		for _, p := range od.Ports {
			oldPorts[p.Port] = true
		}
		for _, p := range nd.Ports {
			if !oldPorts[p.Port] {
				diff.NewPorts = append(diff.NewPorts, PortChange{Key: k, IP: nd.IP, Port: p.Port})
			}
		}
	}
	for k, od := range oldMap {
		if _, exists := newMap[k]; !exists {
			diff.GoneDevices = append(diff.GoneDevices, od)
		}
	}
	return diff
}
