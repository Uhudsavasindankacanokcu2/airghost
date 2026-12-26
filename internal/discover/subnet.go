package discover

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// LocalSubnets returns up to 2 active non-loopback RFC1918 IPv4 /24 prefixes
// (e.g. "192.168.1") derived from local network interfaces.
func LocalSubnets() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var prefixes []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || !ip4.IsPrivate() || ip4.IsLoopback() {
				continue
			}
			prefix := fmt.Sprintf("%d.%d.%d", ip4[0], ip4[1], ip4[2])
			if seen[prefix] {
				continue
			}
			seen[prefix] = true
			prefixes = append(prefixes, prefix)
			if len(prefixes) >= 2 {
				return prefixes
			}
		}
	}
	return prefixes
}

// WarmARP sends lightweight UDP/TCP probes across up to 2 local RFC1918 /24
// subnets so the OS kernel populates its ARP cache with silent or firewalled LAN hosts.
// Requires zero root privileges.
func WarmARP(timeout time.Duration) int {
	prefixes := LocalSubnets()
	if len(prefixes) == 0 {
		return 0
	}
	if timeout <= 0 {
		timeout = 120 * time.Millisecond
	}

	var ips []string
	for _, p := range prefixes {
		for host := 1; host <= 254; host++ {
			ips = append(ips, fmt.Sprintf("%s.%d", p, host))
		}
	}

	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			// UDP poke triggers ARP resolution without waiting for any reply.
			if c, err := net.DialTimeout("udp4", net.JoinHostPort(addr, "9"), 40*time.Millisecond); err == nil {
				_, _ = c.Write([]byte{0})
				_ = c.Close()
			}
			// Quick TCP SYN on port 80 also triggers ARP on devices dropping UDP.
			if c, err := net.DialTimeout("tcp4", net.JoinHostPort(addr, "80"), timeout); err == nil {
				_ = c.Close()
			}
		}(ip)
	}
	wg.Wait()
	return len(ips)
}
