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
	for _, bin := range []string{"arp", "/usr/sbin/arp", "/sbin/arp"} {
		if out, err := exec.Command(bin, "-an").Output(); err == nil && len(out) > 0 {
			return ParseDarwinARP(out)
		}
	}
	return nil
}

// ReadNDP returns IPv6 neighbor entries mapped to normalized MAC addresses.
func ReadNDP() map[string]string {
	out := make(map[string]string)
	if runtime.GOOS == "linux" {
		if raw, err := exec.Command("ip", "-6", "neigh").Output(); err == nil {
			return ParseLinuxNDP(raw)
		}
		return out
	}
	for _, bin := range []string{"ndp", "/usr/sbin/ndp"} {
		if raw, err := exec.Command(bin, "-an").Output(); err == nil && len(raw) > 0 {
			return ParseDarwinNDP(raw)
		}
	}
	return out
}

// ParseDarwinNDP parses macOS/BSD `ndp -an` lines into IPv6 -> MAC map,
// stripping zone suffixes (%en0) and skipping loopback or multicast entries.
func ParseDarwinNDP(raw []byte) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || fields[1] == "(incomplete)" {
			continue
		}
		if strings.Contains(fields[0], ":") && strings.Contains(fields[1], ":") {
			ip := stripIPv6Zone(fields[0])
			if isIgnoredIPv6(ip) {
				continue
			}
			mac := oui.NormalizeMAC(fields[1])
			if len(mac) == 17 && mac != "FF:FF:FF:FF:FF:FF" && mac != "00:00:00:00:00:00" {
				out[ip] = mac
			}
		}
	}
	return out
}

// ParseLinuxNDP parses Linux `ip -6 neigh` lines into IPv6 -> MAC map.
func ParseLinuxNDP(raw []byte) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		ip := stripIPv6Zone(fields[0])
		if isIgnoredIPv6(ip) {
			continue
		}
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "lladdr" {
				mac := oui.NormalizeMAC(fields[i+1])
				if len(mac) == 17 && mac != "FF:FF:FF:FF:FF:FF" && mac != "00:00:00:00:00:00" {
					out[ip] = mac
				}
				break
			}
		}
	}
	return out
}

func stripIPv6Zone(ip string) string {
	if idx := strings.IndexByte(ip, '%'); idx > 0 {
		return ip[:idx]
	}
	return ip
}

func isIgnoredIPv6(ip string) bool {
	low := strings.ToLower(strings.TrimSpace(ip))
	return low == "" || low == "::1" || strings.HasPrefix(low, "ff")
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
		for _, bin := range []string{"route", "/sbin/route", "/usr/sbin/route"} {
			if out, err := exec.Command(bin, "-n", "get", "default").Output(); err == nil && len(out) > 0 {
				sc := bufio.NewScanner(bytes.NewReader(out))
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					if strings.HasPrefix(line, "gateway:") {
						return strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
					}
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
