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

- **Zero-root discovery:** reads macOS `arp -an` / Linux `/proc/net/arp` (with active RFC1918 `/24` ARP warm-up unless `--passive`/`--no-sweep`), sends pure-Go mDNS (`224.0.0.251:5353`, incl. `_onvif`, `_axis-video`, `_matter`, `_esphomelib`, `_homekit`, `_miio`), SSDP `M-SEARCH` (`239.255.255.250:1900`, SSRF-guarded), and WS-Discovery ONVIF camera probes (`239.255.255.250:3702`).
- **Offline vendor intelligence:** 280+ curated IEEE OUI prefixes covering cameras (Hikvision, Dahua, Reolink, Uniview, Lorex, Swann, Wyze, Eufy, Ring, Blink, Nest, Axis, Foscam, Ezviz, Arlo, Hanwha, Vivotek, Mobotix), IoT (Espressif, Tuya, TP-Link Tapo/Kasa, Xiaomi, Philips Hue, Aqara, Shelly, Meross, Roborock, Dyson, SwitchBot, Govee, Nanoleaf, Ecobee, August, Yale, BroadLink), smart TVs, routers, NAS, printers, and randomized MAC detection.
- **Safe local banner, RTSP & TLS probe:** opt-out with `--passive`. Inspects only private LAN IPs for RTSP `OPTIONS` (`554`/`8554`), Hikvision/Dahua SDK (`8000`/`37777`), Home Assistant (`8123`), Telnet (`23`/`2323`), ADB (`5555`), MQTT (`1883`), SSH (`22`), HTTP `<title>`/`Server`/`WWW-Authenticate` realm, and TLS CN/SAN/self-signed/expiry metadata.
- **Explainable risk scoring & `--airbnb` verdict:** computes `0-100` `risk_score` and `confidence` (`low`/`medium`/`high`), printing a clear `CLEAR`/`WARN` verdict in `--airbnb` mode.
- **Drift monitor, ARP-spoof alerts & topology UI:** `airghost diff <old> <new>`, `airghost watch` (alerts on new devices, new ports, and `[arp-spoof]` gateway MAC changes), and `airghost ui` serving a zero-CDN interactive SVG radial topology map at `127.0.0.1:7878` with `/api/scan.md` export.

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
