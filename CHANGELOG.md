# Changelog

## v1.0.0 - 2026-12-26

Initial production release.

- Pure-Go LAN discovery using OS ARP tables (macOS `arp -an`, Linux `/proc/net/arp`), RFC 6762 mDNS multicast (`224.0.0.251:5353`), and SSDP `M-SEARCH` (`239.255.255.250:1900`) with strict private-IP SSRF guard on UPnP XML fetching.
- Embedded offline IEEE MAC OUI vendor database (182 curated prefixes covering cameras, smart TVs, IoT, routers, NAS, printers, and compute) plus randomized MAC detection.
- Bounded local-only service probe (`ssh`, `telnet`, `http`, `https` + TLS cert CN/SAN/O, `rtsp`, `mqtt`, `adb`, `smb`, `printer`) with `--passive` opt-out.
- Deterministic device classifier and explainable risk engine with `--airbnb` camera escalation.
- Baseline snapshot persistence and drift monitor (`airghost watch`).
- Embedded zero-CDN dark-mode SVG radial topology map (`airghost ui`).
