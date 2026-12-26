<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="airghost" src="assets/logo-light.svg" width="460">
</picture>

Zero-root LAN discovery, passive IoT beacon decoding, UPnP IGD port-forward auditing, and RTSP exposure checks in a single Go stdlib binary with an embedded radial topology UI.

[![CI](https://github.com/Uhudsavasindankacanokcu2/airghost/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/airghost/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/airghost?style=flat)](https://github.com/Uhudsavasindankacanokcu2/airghost/releases)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/airghost/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/airghost/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Security advisories](https://github.com/Uhudsavasindankacanokcu2/airghost/security/advisories/new) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Sponsor](https://github.com/sponsors/Uhudsavasindankacanokcu2)

<p align="center">
  <img src="assets/terminal.svg" alt="Sample airghost scan output with Airbnb verdict, Tuya beacon, TLS SAN enrichment, and CSV export" width="880">
</p>

## Discovery and risk signals

- **Multi-protocol discovery without root:** reads kernel IPv4 ARP (`arp -an` / `/proc/net/arp`) and IPv6 NDP neighbors (`ndp -an` / `ip -6 neigh`), warms RFC1918 `/24` caches optionally, and runs pure-Go mDNS (`224.0.0.251:5353`, including `AAAA`, Matter `_matter._tcp` / `_matterc._udp`, Thread `_meshcop._udp`, Sonos/Hue/Shelly/ESPHome/Nanoleaf/Elgato/OctoPrint), SSDP (`239.255.255.250:1900`, SSRF-guarded), ONVIF WS-Discovery (`239.255.255.250:3702`), passive Tuya UDP beacons (`6666` plaintext and `6667` AES-128-ECB), and NetBIOS `UDP/137` NBSTAT probes.
- **Router exposure & stream checks:** queries UPnP IGD `GetGenericPortMappingEntry` (local-URL validated) for silent port-forwards, flags open Matter commissioning windows (`_matterc._udp` / `CM=1|2`), and follows RTSP `OPTIONS` with one read-only `DESCRIBE` on `554`/`8554` to distinguish `401` auth-protected cameras from open unauthenticated feeds (`200 OK` / SDP `m=video`).
- **Offline fingerprinting behind randomized MACs:** pairs 300 curated IEEE OUI prefixes with Matter CSA Vendor IDs (`VP=<vid>+<pid>`), mDNS TXT hints (`deviceid`, `model`, `md`, Thread `nn`/`vn`/`mn`), and X.509 certificate CN, Organization, and SAN extraction on `443`, `8009` (Google Cast TLS), and `8443` to identify vendors such as Hikvision, Dahua, Reolink, Axis, Synology, Ubiquiti, Philips Hue, Aqara, Home Assistant, and Sonos.
- **Explainable scoring & exports:** `0–100` `risk_score`, `--airbnb` `CLEAR`/`WARN` summary, baseline `diff` / `watch` with gateway MAC-spoof alerts, standalone zero-CDN `--html`, RFC 4180 `--csv` inventory, SARIF 2.1.0 `--sarif`, and live `airghost ui` on `127.0.0.1:7878`.

<p align="center">
  <img src="assets/console.svg" alt="airghost radial topology dashboard and protocol stack" width="880">
</p>

## Install

```sh
brew install Uhudsavasindankacanokcu2/tap/airghost
```

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/airghost/main/scripts/install.sh | sh
```

```sh
go install github.com/Uhudsavasindankacanokcu2/airghost/cmd/airghost@latest
```

## Usage

```sh
airghost scan
airghost scan --airbnb --html lan-audit.html --csv lan-audit.csv --sarif lan-audit.sarif
airghost scan --passive --save-baseline home.json
airghost diff home.json current.json
airghost watch --baseline home.json --interval 30s
airghost ui --listen 127.0.0.1:7878
airghost oui 00:12:12:ab:cd:ef
airghost test
```

Only run `airghost` on networks you own or have explicit permission to inspect.

## Design notes

`nmap` and `arp-scan` remain much broader general-purpose network scanners when you have raw-socket privileges and want custom NSE scripting. `airghost` stays intentionally constrained to unprivileged RFC1918/link-local discovery for quick home/travel checks, passive Tuya/mDNS hints, router UPnP pinholes, and readable JSON/CSV/HTML inventories. Note that the two `InsecureSkipVerify: true` calls in `internal/probe/probe.go` are strictly scoped to private LAN self-signed certificates and documented with inline `// unhack:ignore` reasons.

## License

[MIT](LICENSE) · More zero-dependency CLI tools in [homebrew-tap](https://github.com/Uhudsavasindankacanokcu2/homebrew-tap).
