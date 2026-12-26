# Security Policy

Report vulnerabilities privately through GitHub Security Advisories for this repository.

## Boundaries

- `airghost` only probes private RFC1918 or loopback LAN addresses. Public IPs and cloud metadata addresses (`169.254.169.254`) are blocked by both the SSDP XML fetcher and the TCP/HTTP/TLS banner probe.
- Run `airghost` only on networks you own or have explicit permission to inspect.
- `airghost ui` binds to `127.0.0.1:7878` by default and serves zero external assets.
