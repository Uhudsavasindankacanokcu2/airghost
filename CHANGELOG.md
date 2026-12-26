# Changelog

## 1.4.0 - 2026-12-26

- Added Matter (`_matter._tcp`, `_matterc._udp`) and Thread Border Router (`_meshcop._udp`) mDNS discovery and TXT decoding (`VP=<vid>+<pid>`, `CM=1|2`, `D=<discriminator>`, Thread `nn`/`vn`/`mn`) with curated CSA Vendor ID lookup and open-commissioning risk flagging (`medium` 35 pts, `high` 45 pts in `--airbnb`).
- Added `--sarif <path>` SARIF 2.1.0 exporter (`internal/report/sarif.go`) covering flagged LAN devices and active UPnP IGD router port-forwards.

## 1.3.0 - 2026-12-26

- Added X.509 certificate CN, Organization, and SAN (up to 4 DNS names) extraction in `internal/probe` (including Google Cast TLS port `8009`) and used those signals in `internal/classify` to fingerprint devices behind randomized or unlisted MACs.
- Added `--csv <path>` RFC 4180 device inventory export to `airghost scan` (`internal/report/csv.go`).
- Added `workflow_dispatch` trigger in CI.

## 1.2.1 - 2026-12-26

- Replaced bare `http.ListenAndServe` in `airghost ui` with `&http.Server{ReadHeaderTimeout: 10 * time.Second}` (caught via `unhack code`).

## 1.2.0 - 2026-12-26

- Added passive Tuya UDP beacon decoder (`6666` plaintext + `6667` AES-128-ECB) and NetBIOS `UDP/137` NBSTAT hostname/workgroup/MAC probing.
- Added UPnP IGD `GetGenericPortMappingEntry` router port-forward auditing (`WANIPConnection`/`WANPPPConnection`, local-URL validated).
- Added safe RTSP `DESCRIBE` check to distinguish `401` auth-protected cameras from open unauthenticated video streams.
- Added mDNS TXT `deviceid=`/`model=`/`md=` enrichment, standalone `--html` export, and protocol fuzz tests.

## 1.1.0 - 2026-12-26

- Added RFC1918 `/24` ARP cache warm-up, ONVIF WS-Discovery (`239.255.255.250:3702`), RTSP `OPTIONS`, gateway ARP-spoof alerting, and expanded OUI table to 300 entries.

## 1.0.0 - 2026-12-26

Initial release: zero-root mDNS/SSDP/ARP discovery, IEEE OUI lookup, `--airbnb` camera flagging, `diff`/`watch`, and embedded SVG radial topology UI.
