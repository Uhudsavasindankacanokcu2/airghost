# airghost

Local network, smart-home, and camera privacy x-ray. Zero root, zero Docker, single zero-dependency Go binary with passive Tuya beacon decoding, UPnP IGD port-forward auditing, RTSP auth checks, and an embedded radial topology map.

[![GitHub Stars](https://img.shields.io/github/stars/Uhudsavasindankacanokcu2/airghost?style=flat&logo=github)](https://github.com/Uhudsavasindankacanokcu2/airghost/stargazers)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/airghost/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/airghost/releases)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/airghost?style=flat)](https://github.com/Uhudsavasindankacanokcu2/airghost/releases)
[![CI](https://github.com/Uhudsavasindankacanokcu2/airghost/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/airghost/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<p align="center">
  <img src="assets/demo.svg" alt="airghost scan showing flagged IP camera, Tuya beacon, and UPnP IGD port-forwards" width="840">
</p>

## Features

- **Zero-root multi-protocol discovery:** macOS `arp -an` / Linux `/proc/net/arp` (with `/usr/sbin/arp` fallback & IPv6 NDP helpers), optional RFC1918 `/24` ARP warm-up, pure-Go mDNS (`224.0.0.251:5353`), SSDP `M-SEARCH` (`239.255.255.250:1900`, SSRF-guarded), WS-Discovery ONVIF camera probes (`239.255.255.250:3702`), **passive Tuya smart-home/camera UDP beacon listener (`6666` plaintext + `6667` AES-128-ECB)**, and **NetBIOS `UDP/137` NBSTAT** hostname/workgroup/MAC probes.
- **UPnP IGD router pinhole auditor:** queries `WANIPConnection`/`WANPPPConnection` `GetGenericPortMappingEntry` (strictly validated local URL) to uncover silent router port-forwards opened by cameras, IoT hubs, or malware.
- **Safe RTSP `DESCRIBE` unauthenticated-stream check:** after `OPTIONS`, sends one read-only `DESCRIBE` to ports `554`/`8554` to distinguish `401 Unauthorized` from **open unauthenticated video streams** (`200 OK` / SDP `m=video` -> `CRITICAL`, score `100`).
- **Offline vendor intelligence:** 300 curated IEEE OUI prefixes covering IP cameras, smart-home ecosystems, TVs, routers, NAS, printers, and randomized MAC detection.
- **Explainable risk scoring, HTML export & topology UI:** `0-100` `risk_score` and `confidence`, `--airbnb` `CLEAR`/`WARN` verdict, standalone zero-CDN `--html report.html`, `airghost diff` / `watch` (with `[arp-spoof]` gateway MAC alerts), and `airghost ui` at `127.0.0.1:7878`.

## How it compares

| Capability | `airghost` | `nmap` | `arp-scan` | `Fing` |
| --- | :---: | :---: | :---: | :---: |
| Zero root required | yes | partial | no | app/cloud |
| Single zero-dependency binary | yes | C + scripts | C + libpcap | closed app |
| Passive Tuya UDP `6666`/`6667` decoder | yes | no | no | no |
| UPnP IGD hidden port-forward audit | yes | NSE script | no | partial |
| Unauthenticated RTSP `DESCRIBE` check | yes | NSE script | no | no |
| `--airbnb` camera verdict + HTML/UI map | yes | no | no | partial |

## Install

**Homebrew:**

```sh
brew install Uhudsavasindankacanokcu2/tap/airghost
```

**Install script (macOS / Linux, verifies `SHA256SUMS`):**

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/airghost/main/scripts/install.sh | sh
```

**Go:**

```sh
go install github.com/Uhudsavasindankacanokcu2/airghost/cmd/airghost@latest
```

## Quick start

```sh
airghost scan
airghost scan --airbnb --html lan-audit.html
airghost scan --passive --save-baseline home.json
airghost watch --baseline home.json --interval 30s
airghost ui --listen 127.0.0.1:7878
airghost oui 00:12:12:ab:cd:ef
airghost test
```

Use only on networks you own or have permission to scan.

## Common use cases

- **Zero-root Airbnb & hotel Wi-Fi camera check:** run `airghost scan --airbnb --html report.html` to get a clear `CLEAR`/`WARN` verdict flagging IP camera OUIs, ONVIF WS-Discovery devices, and open RTSP streams without root or Docker.
- **Passively uncover Tuya smart-home & camera beacons:** decode plaintext (`UDP/6666`) and AES-128-ECB (`UDP/6667`) Tuya local broadcasts automatically, even in `--passive` mode.
- **Audit router exposure & unauthenticated video feeds:** query UPnP IGD `GetGenericPortMappingEntry` for hidden port-forwards opened on your gateway, and safely probe RTSP `DESCRIBE` to catch unauthenticated `200 OK` camera streams.

## Related zero-dependency security tools

Install any tool via `brew tap Uhudsavasindankacanokcu2/tap`:

| Tool | Purpose | Stack |
| --- | --- | --- |
| [unleak](https://github.com/Uhudsavasindankacanokcu2/unleak) | Local secret, PII, and stdio/HTTP MCP firewall for AI coding agents | Go (stdlib) |
| [unphone](https://github.com/Uhudsavasindankacanokcu2/unphone) | CLI egress monitor, telemetry snitch, and encrypted DoH/DoT DNS sinkhole | Go (stdlib) |
| [reproof](https://github.com/Uhudsavasindankacanokcu2/reproof) | Binary supply-chain diff & hardening verifier for ELF, Mach-O/Fat, PE | Rust (stdlib) |
| [airghost](https://github.com/Uhudsavasindankacanokcu2/airghost) | Zero-root LAN, Tuya IoT, UPnP IGD, and hidden camera scanner | Go (stdlib) |

## Star History

<a href="https://star-history.com/#Uhudsavasindankacanokcu2/airghost&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/airghost&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/airghost&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=Uhudsavasindankacanokcu2/airghost&type=Date" />
 </picture>
</a>

## License

[MIT](LICENSE)
