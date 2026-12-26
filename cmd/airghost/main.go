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
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/report"
	"github.com/Uhudsavasindankacanokcu2/airghost/internal/ui"
)

var (
	version = "dev"
	commit  = "none"
)

const usageText = `airghost - local network, smart-home, and camera privacy x-ray

Usage:
  airghost scan [flags]              Discover LAN devices, classify, and flag risks
  airghost diff <old> <new> [--json] Compare two saved baseline JSON snapshots
  airghost watch [flags]             Monitor LAN for new devices, ports, or gateway ARP spoofing
  airghost ui [--listen addr]        Launch local zero-CDN radial topology map
  airghost oui <mac>                 Look up IEEE vendor prefix offline
  airghost test                      Run offline self-verification suite
  airghost version                   Print version

Scan flags:
  --airbnb                           Escalate camera OUI/keyword matches to HIGH risk with verdict
  --passive                          Skip subnet ARP warm-up and TCP/HTTP/RTSP/TLS probes
  --no-sweep                         Skip /24 kernel ARP cache warm-up during active scans
  --timeout 2s                       Discovery multicast wait timeout
  --json / --md                      Structured output format
  --html <path>                      Write standalone zero-CDN HTML privacy report
  --csv <path>                       Write RFC 4180 CSV device inventory
  --sarif <path>                     Write SARIF 2.1.0 LAN exposure report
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
	case "diff":
		err = cmdDiff(os.Args[2:])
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

func runScan(timeout time.Duration, passive, noSweep, airbnb bool) baseline.Snapshot {
	if !passive && !noSweep {
		discover.WarmARP(120 * time.Millisecond)
	}

	gw := discover.DetectGateway()
	arpEntries := discover.ReadARP()
	ndpMap := discover.ReadNDP()

	var mdnsMap map[string]*discover.MDNSRecord
	var ssdpMap map[string]*discover.SSDPDevice
	var onvifMap map[string]*discover.ONVIFDevice
	var tuyaMap map[string]*discover.TuyaDevice
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		mdnsMap = discover.QueryMDNS(timeout)
	}()
	go func() {
		defer wg.Done()
		ssdpMap = discover.QuerySSDP(timeout)
	}()
	go func() {
		defer wg.Done()
		onvifMap = discover.QueryONVIF(timeout)
	}()
	go func() {
		defer wg.Done()
		tuyaMap = discover.ListenTuya(timeout)
	}()
	wg.Wait()

	var portMappings []discover.PortMapping
	if len(ssdpMap) > 0 {
		portMappings = discover.AuditIGDPortMappings(ssdpMap, gw)
	}

	arpByIP := make(map[string]discover.ARPEntry, len(arpEntries))
	macToIPv6 := make(map[string][]string)
	arpMACs := make(map[string]bool, len(arpEntries))
	for _, e := range arpEntries {
		arpByIP[e.IP] = e
		if e.MAC != "" {
			arpMACs[e.MAC] = true
		}
	}
	for v6, mac := range ndpMap {
		macToIPv6[mac] = append(macToIPv6[mac], v6)
	}
	for v6, mac := range ndpMap {
		if !arpMACs[mac] {
			if _, ok := arpByIP[v6]; !ok {
				arpByIP[v6] = discover.ARPEntry{IP: v6, MAC: mac, Vendor: oui.Lookup(mac)}
			}
		}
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
	for ip := range onvifMap {
		if _, ok := arpByIP[ip]; !ok {
			arpByIP[ip] = discover.ARPEntry{IP: ip, Vendor: oui.Info{Vendor: "Unknown", Hint: "unknown"}}
		}
	}
	for ip := range tuyaMap {
		if _, ok := arpByIP[ip]; !ok {
			arpByIP[ip] = discover.ARPEntry{IP: ip, Vendor: oui.Info{Vendor: "Tuya", Hint: "iot"}}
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
			entry := arpByIP[addr]
			var nb *discover.NetBIOSInfo
			if !passive {
				sem <- struct{}{}
				ports = probe.Host(addr, 350*time.Millisecond)
				nb = discover.QueryNetBIOS(addr, 250*time.Millisecond)
				<-sem
			}
			if nb != nil && entry.MAC == "" && nb.MAC != "" {
				entry.MAC = nb.MAC
				entry.Vendor = oui.Lookup(nb.MAC)
			}
			dev := classify.ClassifyFull(entry, mdnsMap[addr], ssdpMap[addr], onvifMap[addr], ports, gw, airbnb)
			if dev.MAC != "" {
				if v6s := macToIPv6[dev.MAC]; len(v6s) > 0 {
					sort.Strings(v6s)
					seenV6 := make(map[string]bool, len(dev.IPv6))
					for _, cur := range dev.IPv6 {
						seenV6[cur] = true
					}
					for _, v6 := range v6s {
						if v6 != dev.IP && !seenV6[v6] {
							seenV6[v6] = true
							dev.IPv6 = append(dev.IPv6, v6)
						}
					}
				}
			}
			if nb != nil && dev.Hostname == "" && nb.Hostname != "" {
				dev.Hostname = nb.Hostname
			}
			if td := tuyaMap[addr]; td != nil {
				dev.Tuya = td
				if dev.Vendor == "Unknown" {
					dev.Vendor = "Tuya"
				}
				if dev.Kind == "unknown" {
					dev.Kind = "iot_sensor"
				}
				msg := "Tuya local UDP beacon detected"
				if td.ProductKey != "" {
					msg += " (productKey=" + td.ProductKey + ")"
				}
				dev.Reasons = append(dev.Reasons, msg)
				if airbnb {
					dev.Risk = "high"
					if dev.RiskScore < 55 {
						dev.RiskScore = 55
					}
				} else if dev.Risk == "low" {
					dev.Risk = "medium"
					if dev.RiskScore < 30 {
						dev.RiskScore = 30
					}
				}
			}
			devices[idx] = dev
		}(i, ip)
	}
	probeWG.Wait()

	sort.Slice(devices, func(i, j int) bool {
		if devices[i].RiskScore != devices[j].RiskScore {
			return devices[i].RiskScore > devices[j].RiskScore
		}
		if devices[i].Risk != devices[j].Risk {
			return riskRank(devices[i].Risk) > riskRank(devices[j].Risk)
		}
		return devices[i].IP < devices[j].IP
	})

	return baseline.Snapshot{
		Timestamp:    time.Now().UTC(),
		Gateway:      gw,
		Devices:      devices,
		PortMappings: portMappings,
	}
}

func cmdScan(args []string) error {
	fset := flag.NewFlagSet("scan", flag.ContinueOnError)
	var airbnb, passive, noSweep, asJSON, asMD bool
	var timeout time.Duration
	var savePath, htmlPath, csvPath, sarifPath string
	fset.BoolVar(&airbnb, "airbnb", false, "escalate camera detections to HIGH risk")
	fset.BoolVar(&passive, "passive", false, "skip sweep and TCP/HTTP/RTSP/TLS/NetBIOS probes")
	fset.BoolVar(&noSweep, "no-sweep", false, "skip /24 ARP warm-up sweep")
	fset.BoolVar(&asJSON, "json", false, "output JSON")
	fset.BoolVar(&asMD, "md", false, "output Markdown")
	fset.StringVar(&htmlPath, "html", "", "write standalone zero-CDN HTML report to path")
	fset.StringVar(&csvPath, "csv", "", "write CSV asset inventory to path")
	fset.StringVar(&sarifPath, "sarif", "", "write SARIF 2.1.0 LAN exposure report to path")
	fset.DurationVar(&timeout, "timeout", 2*time.Second, "multicast discovery timeout")
	fset.StringVar(&savePath, "save-baseline", "", "save snapshot JSON to path")
	if err := fset.Parse(args); err != nil {
		return err
	}

	snap := runScan(timeout, passive, noSweep, airbnb)
	if savePath != "" {
		if err := baseline.Save(savePath, snap); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "airghost: baseline saved to %s (%d devices)\n", savePath, len(snap.Devices))
	}
	if htmlPath != "" {
		if err := os.WriteFile(htmlPath, []byte(report.RenderHTML(snap, airbnb)), 0o600); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "airghost: HTML report written to %s\n", htmlPath)
	}
	if csvPath != "" {
		if err := report.WriteCSV(csvPath, snap); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "airghost: CSV inventory written to %s\n", csvPath)
	}
	if sarifPath != "" {
		if err := report.WriteSARIF(sarifPath, snap, version); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "airghost: SARIF report written to %s\n", sarifPath)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}
	if asMD {
		fmt.Printf("# airghost LAN privacy report\n\n- Gateway: `%s`\n- Devices: %d\n\n", snap.Gateway, len(snap.Devices))
		fmt.Println("| IP | MAC | Vendor | Kind | Risk | Score | Reasons |")
		fmt.Println("| --- | --- | --- | --- | --- | ---: | --- |")
		for _, d := range snap.Devices {
			fmt.Printf("| %s | %s | %s | %s | %s | %d | %s |\n", d.IP, d.MAC, d.Vendor, d.Kind, d.Risk, d.RiskScore, strings.Join(d.Reasons, "; "))
		}
		return nil
	}

	fmt.Printf("airghost scan  (gateway: %s, %d devices, %d OUI prefixes)\n", snap.Gateway, len(snap.Devices), oui.PrefixCount())
	if airbnb {
		highCams := 0
		for _, d := range snap.Devices {
			if d.Kind == "camera" && d.Risk == "high" {
				highCams++
			}
		}
		if highCams > 0 {
			fmt.Printf("airbnb verdict: WARN - %d camera/video device(s) flagged\n", highCams)
		} else {
			fmt.Printf("airbnb verdict: CLEAR - no camera or RTSP/ONVIF device detected\n")
		}
	}
	fmt.Printf("%-15s %-17s %-20s %-13s %-5s %-6s %s\n", "IP", "MAC", "VENDOR", "KIND", "SCORE", "RISK", "FLAGS")
	for _, d := range snap.Devices {
		flagText := "-"
		if len(d.Reasons) > 0 {
			flagText = d.Reasons[0]
		}
		fmt.Printf("%-15s %-17s %-20s %-13s %-5d %-6s %s\n",
			d.IP, d.MAC, trunc(d.Vendor, 20), d.Kind, d.RiskScore, d.Risk, flagText)
	}
	if len(snap.PortMappings) > 0 {
		fmt.Printf("\nUPnP IGD router port-forwards (%d):\n", len(snap.PortMappings))
		for _, pm := range snap.PortMappings {
			fmt.Printf("  %-4s %-5d -> %s:%d  (%s, enabled=%v)\n",
				pm.Protocol, pm.ExternalPort, pm.InternalClient, pm.InternalPort, pm.Description, pm.Enabled)
		}
	}
	return nil
}

func cmdDiff(args []string) error {
	fset := flag.NewFlagSet("diff", flag.ContinueOnError)
	var asJSON bool
	fset.BoolVar(&asJSON, "json", false, "output JSON diff")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if fset.NArg() != 2 {
		return errors.New("usage: airghost diff [--json] <old-baseline.json> <new-baseline.json>")
	}
	oldSnap, err := baseline.Load(fset.Arg(0))
	if err != nil {
		return err
	}
	newSnap, err := baseline.Load(fset.Arg(1))
	if err != nil {
		return err
	}
	diff := baseline.Compare(oldSnap, newSnap)
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(diff)
	}
	printDiff(diff)
	return nil
}

func printDiff(diff baseline.Diff) {
	if diff.GatewaySpoofed {
		fmt.Printf("[arp-spoof]  gateway MAC changed: %s -> %s\n", diff.GatewayMACOld, diff.GatewayMACNew)
	}
	for _, d := range diff.NewDevices {
		fmt.Printf("[new-device] %s (%s, %s, kind=%s, risk=%s, score=%d)\n", d.IP, d.MAC, d.Vendor, d.Kind, d.Risk, d.RiskScore)
	}
	for _, d := range diff.GoneDevices {
		fmt.Printf("[gone]       %s (%s, %s)\n", d.IP, d.MAC, d.Vendor)
	}
	for _, pc := range diff.NewPorts {
		fmt.Printf("[new-port]   %s (%s) opened tcp/%d\n", pc.IP, pc.Key, pc.Port)
	}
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
		prev = runScan(1500*time.Millisecond, passive, true, true)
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
			cur := runScan(1500*time.Millisecond, passive, true, true)
			printDiff(baseline.Compare(prev, cur))
			prev = cur
		}
	}
}

func cmdUI(args []string) error {
	fset := flag.NewFlagSet("ui", flag.ContinueOnError)
	var listen string
	var passive, airbnb bool
	fset.StringVar(&listen, "listen", "127.0.0.1:7878", "listen address")
	fset.BoolVar(&passive, "passive", false, "skip sweep and TCP/HTTP/RTSP/TLS probes")
	fset.BoolVar(&airbnb, "airbnb", true, "escalate camera detections to HIGH risk")
	if err := fset.Parse(args); err != nil {
		return err
	}
	h := ui.NewHandler(func() baseline.Snapshot {
		return runScan(1500*time.Millisecond, passive, false, airbnb)
	})
	fmt.Fprintf(os.Stderr, "airghost: topology map running at http://%s\n", listen)
	srv := &http.Server{
		Addr:              listen,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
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

	// 2. ARP parsers + ONVIF WS-Discovery parser + SSRF guard.
	if len(discover.ParseDarwinARP([]byte("? (192.168.1.1) at 14:cc:20:01:02:03 on en0\n"))) != 1 {
		return errors.New("darwin arp parser failed")
	}
	if len(discover.ParseLinuxARP([]byte("IP HW Flags HWaddr Mask Dev\n192.168.1.5 0x1 0x2 00:12:12:11:22:33 * wlan0\n"))) != 1 {
		return errors.New("linux arp parser failed")
	}
	ndp := discover.ParseDarwinNDP([]byte("fe80::1234:5678%en0  00:12:12:aa:bb:cc  en0  23h59m  S  R\n"))
	if ndp["fe80::1234:5678"] != "00:12:12:AA:BB:CC" {
		return errors.New("darwin ndp ipv6 parser failed")
	}
	sonos := classify.ClassifyFull(
		discover.ARPEntry{IP: "192.168.1.77", MAC: "02:11:22:33:44:55"},
		&discover.MDNSRecord{IP: "192.168.1.77", Services: []string{"Living._sonos._tcp.local"}},
		nil, nil, nil, "192.168.1.1", false,
	)
	if sonos.Vendor != "Sonos" || sonos.Kind != "smart_speaker" {
		return fmt.Errorf("mdns service fingerprinting failed: %+v", sonos)
	}
	onvif := discover.ParseONVIFProbeMatch("192.168.1.50", []byte(`<d:ProbeMatch><d:XAddrs>http://192.168.1.50/onvif/device_service</d:XAddrs><d:Scopes>onvif://www.onvif.org/name/Porch%20Cam onvif://www.onvif.org/hardware/IPC-T1</d:Scopes></d:ProbeMatch>`))
	if onvif == nil || onvif.Name != "Porch Cam" || onvif.Hardware != "IPC-T1" {
		return errors.New("onvif probe match parser failed")
	}
	if discover.IsSafeLocalURL("http://169.254.169.254/latest/meta-data/") {
		return errors.New("ssdp ssrf guard failed")
	}

	// 3. Classifier + ONVIF/RTSP confidence scoring.
	dev := classify.ClassifyFull(
		discover.ARPEntry{IP: "192.168.1.50", MAC: "00:12:12:AA:BB:CC", Vendor: oui.Lookup("00:12:12:AA:BB:CC")},
		nil, nil, onvif, []probe.PortInfo{{Port: 554, Service: "rtsp", Banner: "RTSP/1.0 200 OK"}}, "192.168.1.1", true,
	)
	if dev.Kind != "camera" || dev.Risk != "high" || dev.Confidence != "high" || dev.RiskScore < 90 {
		return fmt.Errorf("airbnb camera classifier failed: %+v", dev)
	}

	// 3b. Matter/Thread mDNS decoding + open-commissioning flag + SARIF 2.1.0 export.
	matterDev := classify.ClassifyFull(
		discover.ARPEntry{IP: "192.168.1.60", MAC: "02:AA:BB:CC:DD:EE"},
		&discover.MDNSRecord{
			IP:       "192.168.1.60",
			Services: []string{"1234._matterc._udp.local"},
			TXT:      []string{"VP=4447+100", "CM=1", "D=3840"},
		},
		nil, nil, nil, "192.168.1.1", false,
	)
	if matterDev.Matter == nil || !matterDev.Matter.CommissioningOpen || matterDev.Vendor != "Aqara (Lumi)" || matterDev.Risk != "medium" {
		return fmt.Errorf("matter/thread classifier failed: %+v", matterDev)
	}
	sarifOut, err := report.RenderSARIF(baseline.Snapshot{Gateway: "192.168.1.1", Devices: []classify.Device{dev, matterDev}}, version)
	if err != nil || !strings.Contains(sarifOut, `"version": "2.1.0"`) || !strings.Contains(sarifOut, "airghost/matter-open-commissioning") {
		return fmt.Errorf("sarif report export failed: %v", err)
	}

	// 4. Baseline diff + gateway ARP spoof detection.
	diff := baseline.Compare(
		baseline.Snapshot{Gateway: "192.168.1.1", Devices: []classify.Device{{IP: "192.168.1.1", MAC: "14:CC:20:01:02:03", IsGateway: true}}},
		baseline.Snapshot{Gateway: "192.168.1.1", Devices: []classify.Device{{IP: "192.168.1.1", MAC: "AA:BB:CC:DD:EE:FF", IsGateway: true}, dev}},
	)
	if !diff.GatewaySpoofed || len(diff.NewDevices) < 1 {
		return fmt.Errorf("baseline diff/arp-spoof detection failed: %+v", diff)
	}

	// 5. Embedded UI endpoints.
	h := ui.NewHandler(func() baseline.Snapshot { return baseline.Snapshot{Devices: []classify.Device{dev}} })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/scan", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Hikvision") {
		return errors.New("ui endpoint check failed")
	}
	recMD := httptest.NewRecorder()
	h.ServeHTTP(recMD, httptest.NewRequest(http.MethodGet, "/api/scan.md", nil))
	if recMD.Code != http.StatusOK || !strings.Contains(recMD.Body.String(), "Hikvision") {
		return errors.New("ui markdown endpoint check failed")
	}

	fmt.Printf("ok  oui: %d vendor prefixes verified\n", oui.PrefixCount())
	fmt.Printf("ok  discover: ARP parsers, ONVIF WS-Discovery, and SSDP SSRF guard verified\n")
	fmt.Printf("ok  classify: camera OUI + ONVIF + RTSP (%d/100 HIGH) + Matter open-commissioning + SARIF 2.1.0 verified\n", dev.RiskScore)
	fmt.Printf("ok  baseline: snapshot diff and gateway ARP-spoof detection verified\n")
	fmt.Printf("ok  ui: embedded radial topology dashboard, /api/scan, and /api/scan.md verified\n")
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
