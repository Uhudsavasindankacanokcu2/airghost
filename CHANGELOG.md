# Changelog

## [1.2.1] - 2026-12-26

- **Slow-header DoS hardening:** replaces bare `http.ListenAndServe` in `airghost ui` with `&http.Server{ReadHeaderTimeout: 10 * time.Second}`, caught while dogfooding `unhack code`.

## [1.2.0] - 2026-12-26

- **Passive Tuya UDP beacon decoder:** listens non-root on `UDP/6666` (plaintext) and `UDP/6667` (AES-128-ECB) to uncover smart-home devices and cameras automatically.
- **UPnP IGD router pinhole auditor:** queries `WANIPConnection`/`WANPPPConnection` `GetGenericPortMappingEntry` (SSRF-guarded) to expose active router port-forwards.
- **RTSP `DESCRIBE` unauthenticated stream check:** detects open `200 OK` / SDP `m=video` streams (CRITICAL, score `100`) vs `401 Unauthorized` realms.
- **NetBIOS, mDNS TXT enrichment, NDP & HTML export:** adds `UDP/137` NBSTAT probes, mDNS `deviceid=`/`model=`/`md=` + Apple vendor enrichment, IPv6 NDP helpers, standalone `--html report.html`, fuzz tests, and Node 24 CI workflows.

## v1.1.0 - 2026-12-26

- **Zero-root `/24` ARP cache warm-up:** actively pokes private RFC1918 subnets (max 2 `/24`s, disable with `--no-sweep` or `--passive`) to uncover silent firewalled cameras absent from cold ARP tables.
- **ONVIF WS-Discovery camera probe:** pure-Go SOAP UDP multicast (`239.255.255.250:3702`) detecting `NetworkVideoTransmitter` cameras and NVRs with URL-unescaped `name` and `hardware` scopes.
- **Protocol-aware safe probing:** adds read-only RTSP `OPTIONS` handshakes on `554`/`8554`, HTTP `WWW-Authenticate` realm parsing, TLS `self_signed` + expiry date extraction, and ports `2323`/`5000`/`8000`/`8123`/`37777`; expands mDNS discovery with `_onvif`, `_axis-video`, `_matter`, `_esphomelib`, `_homekit`, and `_miio`.
- **280+ OUI prefixes, scoring & ARP-spoof detection:** adds numeric `risk_score` (0-100), `confidence` (`low`/`medium`/`high`), clear `--airbnb` verdict banner, `airghost diff <old> <new>`, and gateway MAC spoofing alerts (`[arp-spoof]`) in `airghost watch`.
- **Interactive topology UI:** adds `/api/scan.md`, category filter pills (`All`, `High Risk`, `Cameras`, `IoT`), and enriched inspector drawer showing RTSP/HTTP/AuthRealm/TLS/ONVIF/TXT details.

## v1.0.0 - 2026-12-26

Initial production release.

- Pure-Go LAN discovery using OS ARP tables (macOS `arp -an`, Linux `/proc/net/arp`), RFC 6762 mDNS multicast (`224.0.0.251:5353`), and SSDP `M-SEARCH` (`239.255.255.250:1900`) with strict private-IP SSRF guard on UPnP XML fetching.
- Embedded offline IEEE MAC OUI vendor database (182 curated prefixes covering cameras, smart TVs, IoT, routers, NAS, printers, and compute) plus randomized MAC detection.
- Bounded local-only service probe (`ssh`, `telnet`, `http`, `https` + TLS cert CN/SAN/O, `rtsp`, `mqtt`, `adb`, `smb`, `printer`) with `--passive` opt-out.
- Deterministic device classifier and explainable risk engine with `--airbnb` camera escalation.
- Baseline snapshot persistence and drift monitor (`airghost watch`).
- Embedded zero-CDN dark-mode SVG radial topology map (`airghost ui`).
