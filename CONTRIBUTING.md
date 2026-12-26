# Contributing

`airghost` uses the Go standard library only (`go 1.22`, zero external dependencies).

## Layout

- `internal/discover/` — ARP/NDP, mDNS, SSDP, ONVIF WS-Discovery, passive Tuya UDP `6666`/`6667`, NetBIOS `137`, UPnP IGD
- `internal/oui/` — Offline IEEE MAC OUI table and randomized MAC detection
- `internal/probe/` — Private-IP-only banner, HTTP, TLS, and RTSP `OPTIONS`/`DESCRIBE` probes
- `internal/classify/` — Device kind, risk score, confidence, and mDNS TXT enrichment
- `internal/baseline/` — Snapshot persistence, diffing, and gateway ARP-spoof alerts
- `internal/report/` & `internal/ui/` — Standalone HTML report and embedded radial topology map

## Local checks

```sh
gofmt -w .
go vet ./...
go test -race ./...
go test -fuzz=FuzzParseTuyaBeacon -fuzztime=5s ./internal/discover
go build -o airghost ./cmd/airghost && ./airghost test
```

See open `good first issue` / `help wanted` issues for focused tasks.
