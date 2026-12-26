# airghost

Local network, smart-home, and camera privacy x-ray. Zero root, zero Docker, single zero-dependency Go binary with an embedded radial topology map.

[![CI](https://github.com/Uhudsavasindankacanokcu2/airghost/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/airghost/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/airghost)](https://github.com/Uhudsavasindankacanokcu2/airghost/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<p align="center">
  <img src="assets/demo.svg" alt="airghost scan showing flagged IP camera and IoT device" width="840">
</p>

## Features

- **Zero-root discovery:** reads macOS `arp -an` / Linux `/proc/net/arp`, sends pure-Go mDNS (`224.0.0.251:5353`) PTR queries, and runs SSDP `M-SEARCH` (`239.255.255.250:1900`) with a strict RFC1918/loopback SSRF guard when fetching UPnP XML descriptors.
- **Offline vendor intelligence:** 182 curated IEEE OUI prefixes covering cameras (Hikvision, Dahua, Reolink, Wyze, Eufy, Ring, Axis, Foscam, Ezviz, Arlo), IoT (Espressif, Tuya, Xiaomi, Philips Hue, Aqara, Shelly, Meross, Roborock, Dyson), smart TVs, routers, NAS, printers, and randomized MAC detection.
- **Safe local banner & TLS probe:** opt-out with `--passive`. Inspects only private LAN IPs for RTSP (`554`/`8554`), Telnet (`23`), ADB (`5555`), MQTT (`1883`), SSH (`22`), HTTP `<title>`/`Server`, and self-signed TLS cert CN/SAN/O metadata.
- **Explainable risk engine & `--airbnb` mode:** flags camera OUIs, open RTSP streams, camera keywords in mDNS/SSDP/titles/certs, exposed Telnet/ADB, and unencrypted MQTT with clear human-readable reasons.
- **Drift monitor & embedded topology UI:** `airghost watch` alerts on new devices or newly opened ports; `airghost ui` serves a zero-CDN interactive SVG radial topology map at `127.0.0.1:7878`.

## Install

**Install script (macOS / Linux, verifies `SHA256SUMS`):**

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/airghost/main/scripts/install.sh | sh
```

**Homebrew:**

```sh
brew install Uhudsavasindankacanokcu2/airghost/airghost
```

**Go:**

```sh
go install github.com/Uhudsavasindankacanokcu2/airghost/cmd/airghost@latest
```

## Quick start

```sh
airghost scan
airghost scan --airbnb --md > lan-audit.md
airghost scan --passive --save-baseline home.json
airghost watch --baseline home.json --interval 30s
airghost ui --listen 127.0.0.1:7878
airghost oui 00:12:12:ab:cd:ef
airghost test
```

Use only on networks you own or have permission to scan.

## License

[MIT](LICENSE)
