package discover

import (
	"bufio"
	"bytes"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/oui"
)

// ARPEntry represents a neighbor discovered from the local OS ARP table.
type ARPEntry struct {
	IP     string
	MAC    string
	Iface  string
	Vendor oui.Info
}

var darwinARPRe = regexp.MustCompile(`\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]+)\s+on\s+(\S+)`)

// ReadARP returns normalized non-incomplete entries from the local ARP cache.
func ReadARP() []ARPEntry {
	if runtime.GOOS == "linux" {
		if raw, err := os.ReadFile("/proc/net/arp"); err == nil {
			return ParseLinuxARP(raw)
		}
	}
	out, err := exec.Command("arp", "-an").Output()
	if err != nil {
		return nil
	}
	return ParseDarwinARP(out)
}

// ParseDarwinARP parses BSD/macOS `arp -an` output.
func ParseDarwinARP(raw []byte) []ARPEntry {
	var out []ARPEntry
	seen := make(map[string]bool)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, "(incomplete)") {
			continue
		}
		m := darwinARPRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		ip := m[1]
		mac := oui.NormalizeMAC(m[2])
		if seen[ip] || mac == "FF:FF:FF:FF:FF:FF" || strings.HasPrefix(ip, "224.") || strings.HasPrefix(ip, "239.") || strings.HasSuffix(ip, ".255") {
			continue
		}
		seen[ip] = true
		out = append(out, ARPEntry{
			IP:     ip,
			MAC:    mac,
			Iface:  m[3],
			Vendor: oui.Lookup(mac),
		})
	}
	return out
}

// ParseLinuxARP parses Linux `/proc/net/arp`.
func ParseLinuxARP(raw []byte) []ARPEntry {
	var out []ARPEntry
	seen := make(map[string]bool)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		ip := fields[0]
		mac := oui.NormalizeMAC(fields[3])
		if seen[ip] || mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
			continue
		}
		seen[ip] = true
		out = append(out, ARPEntry{
			IP:     ip,
			MAC:    mac,
			Iface:  fields[5],
			Vendor: oui.Lookup(mac),
		})
	}
	return out
}

// DetectGateway returns the default IPv4 gateway if discoverable.
func DetectGateway() string {
	switch runtime.GOOS {
	case "darwin":
		if out, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if strings.HasPrefix(line, "gateway:") {
					return strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
				}
			}
		}
	case "linux":
		if out, err := exec.Command("ip", "route", "show", "default").Output(); err == nil {
			fields := strings.Fields(string(out))
			for i := 0; i+1 < len(fields); i++ {
				if fields[i] == "via" {
					return fields[i+1]
				}
			}
		}
	}
	return ""
}
