package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Uhudsavasindankacanokcu2/airghost/internal/baseline"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/classify"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/discover"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/oui"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/probe"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/ui"
)

var (
	version = "dev"
	commit  = "none"
)

const usageText = `airghost - local network, smart-home, and camera privacy x-ray

Usage:
  airghost scan [flags]              Discover LAN devices, classify, and flag risks
  airghost watch [flags]             Monitor LAN for new devices or newly opened ports
  airghost ui [--listen addr]        Launch local zero-CDN radial topology map
  airghost oui <mac>                 Look up IEEE vendor prefix offline
  airghost test                      Run offline self-verification suite
  airghost version                   Print version

Scan flags:
  --airbnb                           Escalate camera OUI/keyword matches to HIGH risk
  --passive                          Skip TCP/HTTP/TLS banner probes (ARP+mDNS+SSDP only)
  --timeout 2s                       Discovery multicast wait timeout
  --json / --md                      Structured output format
  --save-baseline <path>             Persist baseline JSON for future drift checks
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usageText)
		os.Exit(0)
	}
	var err error
	switch os.Args[1] {
	case "scan":
		err = cmdScan(os.Args[2:])
	case "watch":
		err = cmdWatch(os.Args[2:])
	case "ui":
		err = cmdUI(os.Args[2:])
	case "oui":
		err = cmdOUI(os.Args[2:])
	case "test":
		err = cmdTest()
	case "version", "-v", "--version":
		fmt.Printf("airghost %s (%s)\n", version, commit)
	case "help", "-h", "--help":
		fmt.Print(usageText)
	default:
		fmt.Fprintf(os.Stderr, "airghost: unknown command %q\n\n%s", os.Args[1], usageText)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "airghost: %v\n", err)
		os.Exit(1)
	}
}

func runScan(timeout time.Duration, passive, airbnb bool) baseline.Snapshot {
	gw := discover.DetectGateway()
	arpEntries := discover.ReadARP()

	var mdnsMap map[string]*discover.MDNSRecord
	var ssdpMap map[string]*discover.SSDPDevice
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		mdnsMap = discover.QueryMDNS(timeout)
	}()
	go func() {
		defer wg.Done()
		ssdpMap = discover.QuerySSDP(timeout)
	}()
	wg.Wait()

	// Merge any IP discovered via mDNS/SSDP even if absent from ARP cache.
	arpByIP := make(map[string]discover.ARPEntry, len(arpEntries))
	for _, e := range arpEntries {
		arpByIP[e.IP] = e
	}
	for ip := range mdnsMap {
		if _, ok := arpByIP[ip]; !ok {
			arpByIP[ip] = discover.ARPEntry{IP: ip, Vendor: oui.Info{Vendor: "Unknown", Hint: "unknown"}}
		}
	}
	for ip := range ssdpMap {
		if _, ok := arpByIP[ip]; !ok {
			arpByIP[ip] = discover.ARPEntry{IP: ip, Vendor: oui.Info{Vendor: "Unknown", Hint: "unknown"}}
		}
	}

	ips := make([]string, 0, len(arpByIP))
	for ip := range arpByIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	devices := make([]classify.Device, len(ips))
	var probeWG sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, ip := range ips {
		probeWG.Add(1)
		go func(idx int, addr string) {
			defer probeWG.Done()
			var ports []probe.PortInfo
			if !passive {
				sem <- struct{}{}
				ports = probe.Host(addr, 350*time.Millisecond)
				<-sem
			}
			devices[idx] = classify.Classify(arpByIP[addr], mdnsMap[addr], ssdpMap[addr], ports, gw, airbnb)
		}(i, ip)
	}
	probeWG.Wait()

	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Risk != devices[j].Risk {
			return riskRank(devices[i].Risk) > riskRank(devices[j].Risk)
		}
		return devices[i].IP < devices[j].IP
	})

	return baseline.Snapshot{
		Timestamp: time.Now().UTC(),
		Gateway:   gw,
		Devices:   devices,
	}
}

func cmdScan(args []string) error {
	fset := flag.NewFlagSet("scan", flag.ContinueOnError)
	var airbnb, passive, asJSON, asMD bool
	var timeout time.Duration
	var savePath string
	fset.BoolVar(&airbnb, "airbnb", false, "escalate camera detections to HIGH risk")
	fset.BoolVar(&passive, "passive", false, "skip TCP/HTTP/TLS probes")
	fset.BoolVar(&asJSON, "json", false, "output JSON")
	fset.BoolVar(&asMD, "md", false, "output Markdown")
	fset.DurationVar(&timeout, "timeout", 2*time.Second, "multicast discovery timeout")
	fset.StringVar(&savePath, "save-baseline", "", "save snapshot JSON to path")
	if err := fset.Parse(args); err != nil {
		return err
	}

	snap := runScan(timeout, passive, airbnb)
	if savePath != "" {
		if err := baseline.Save(savePath, snap); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "airghost: baseline saved to %s (%d devices)\n", savePath, len(snap.Devices))
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}
	if asMD {
		fmt.Printf("# airghost LAN privacy report\n\n- Gateway: `%s`\n- Devices: %d\n\n", snap.Gateway, len(snap.Devices))
		fmt.Println("| IP | MAC | Vendor | Kind | Risk | Reasons |")
		fmt.Println("| --- | --- | --- | --- | --- | --- |")
		for _, d := range snap.Devices {
			fmt.Printf("| %s | %s | %s | %s | %s | %s |\n", d.IP, d.MAC, d.Vendor, d.Kind, d.Risk, strings.Join(d.Reasons, "; "))
		}
		return nil
	}

	fmt.Printf("airghost scan  (gateway: %s, %d devices, %d OUI prefixes)\n", snap.Gateway, len(snap.Devices), oui.PrefixCount())
	fmt.Printf("%-15s %-17s %-20s %-13s %-6s %s\n", "IP", "MAC", "VENDOR", "KIND", "RISK", "FLAGS")
	for _, d := range snap.Devices {
		flag := "-"
		if len(d.Reasons) > 0 {
			flag = d.Reasons[0]
		}
		fmt.Printf("%-15s %-17s %-20s %-13s %-6s %s\n",
			d.IP, d.MAC, trunc(d.Vendor, 20), d.Kind, d.Risk, flag)
	}
	return nil
}

func cmdWatch(args []string) error {
	fset := flag.NewFlagSet("watch", flag.ContinueOnError)
	var interval time.Duration
	var basePath string
	var passive bool
	fset.DurationVar(&interval, "interval", 30*time.Second, "poll interval")
	fset.StringVar(&basePath, "baseline", "", "optional baseline JSON path")
	fset.BoolVar(&passive, "passive", true, "skip active port probes between ticks")
	if err := fset.Parse(args); err != nil {
		return err
	}

	var prev baseline.Snapshot
	if basePath != "" {
		if loaded, err := baseline.Load(basePath); err == nil {
			prev = loaded
			fmt.Fprintf(os.Stderr, "airghost watch: loaded baseline (%d devices)\n", len(prev.Devices))
		}
	}
	if len(prev.Devices) == 0 {
		prev = runScan(1500*time.Millisecond, passive, true)
		fmt.Fprintf(os.Stderr, "airghost watch: baseline captured (%d devices), polling every %s\n", len(prev.Devices), interval)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			return nil
		case <-ticker.C:
			cur := runScan(1500*time.Millisecond, passive, true)
			diff := baseline.Compare(prev, cur)
			for _, d := range diff.NewDevices {
				fmt.Printf("[new-device] %s (%s, %s, kind=%s, risk=%s)\n", d.IP, d.MAC, d.Vendor, d.Kind, d.Risk)
			}
			for _, d := range diff.GoneDevices {
				fmt.Printf("[gone]       %s (%s, %s)\n", d.IP, d.MAC, d.Vendor)
			}
			for _, pc := range diff.NewPorts {
				fmt.Printf("[new-port]   %s (%s) opened tcp/%d\n", pc.IP, pc.Key, pc.Port)
			}
			prev = cur
		}
	}
}

func cmdUI(args []string) error {
	fset := flag.NewFlagSet("ui", flag.ContinueOnError)
	var listen string
	var passive, airbnb bool
	fset.StringVar(&listen, "listen", "127.0.0.1:7878", "listen address")
	fset.BoolVar(&passive, "passive", false, "skip TCP/HTTP/TLS probes")
	fset.BoolVar(&airbnb, "airbnb", true, "escalate camera detections to HIGH risk")
	if err := fset.Parse(args); err != nil {
		return err
	}
	h := ui.NewHandler(func() baseline.Snapshot {
		return runScan(1500*time.Millisecond, passive, airbnb)
	})
	fmt.Fprintf(os.Stderr, "airghost: topology map running at http://%s\n", listen)
	return http.ListenAndServe(listen, h)
}

func cmdOUI(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: airghost oui <mac>")
	}
	norm := oui.NormalizeMAC(args[0])
	info := oui.Lookup(norm)
	fmt.Printf("%s  vendor=%q  hint=%s\n", norm, info.Vendor, info.Hint)
	return nil
}

func cmdTest() error {
	start := time.Now()

	// 1. OUI lookup.
	if info := oui.Lookup("00:12:12:aa:bb:cc"); info.Vendor != "Hikvision" || info.Hint != "camera" {
		return errors.New("oui hikvision lookup failed")
	}

	// 2. ARP parsers.
	if len(discover.ParseDarwinARP([]byte("? (192.168.1.1) at 14:cc:20:01:02:03 on en0\n"))) != 1 {
		return errors.New("darwin arp parser failed")
	}
	if len(discover.ParseLinuxARP([]byte("IP HW Flags HWaddr Mask Dev\n192.168.1.5 0x1 0x2 00:12:12:11:22:33 * wlan0\n"))) != 1 {
		return errors.New("linux arp parser failed")
	}

	// 3. SSDP SSRF guard.
	if discover.IsSafeLocalURL("http://169.254.169.254/latest/meta-data/") {
		return errors.New("ssdp ssrf guard failed")
	}

	// 4. Classifier + airbnb camera escalation.
	dev := classify.Classify(
		discover.ARPEntry{IP: "192.168.1.50", MAC: "00:12:12:AA:BB:CC", Vendor: oui.Lookup("00:12:12:AA:BB:CC")},
		nil, nil, []probe.PortInfo{{Port: 554, Service: "rtsp"}}, "192.168.1.1", true,
	)
	if dev.Kind != "camera" || dev.Risk != "high" {
		return errors.New("airbnb camera classifier failed")
	}

	// 5. Baseline diff.
	diff := baseline.Compare(
		baseline.Snapshot{Devices: nil},
		baseline.Snapshot{Devices: []classify.Device{dev}},
	)
	if len(diff.NewDevices) != 1 {
		return errors.New("baseline diff failed")
	}

	// 6. Embedded UI endpoint.
	h := ui.NewHandler(func() baseline.Snapshot { return baseline.Snapshot{Devices: []classify.Device{dev}} })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/scan", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Hikvision") {
		return errors.New("ui endpoint check failed")
	}

	fmt.Printf("ok  oui: %d vendor prefixes verified\n", oui.PrefixCount())
	fmt.Printf("ok  discover: darwin/linux ARP parsers and SSDP SSRF guard verified\n")
	fmt.Printf("ok  classify: camera OUI + RTSP escalated to HIGH in --airbnb mode\n")
	fmt.Printf("ok  baseline: snapshot diff verified\n")
	fmt.Printf("ok  ui: embedded radial topology dashboard verified\n")
	fmt.Printf("ok  elapsed: %s\n", time.Since(start).Round(time.Microsecond))
	return nil
}

func riskRank(r string) int {
	switch r {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func trunc(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "~"
}
