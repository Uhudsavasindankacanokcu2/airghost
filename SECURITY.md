# Security Policy

## Reporting a vulnerability

Report SSRF guard bypasses (SSDP/UPnP/IGD fetching non-private URLs), parser panics on malformed mDNS/ONVIF/Tuya/NetBIOS packets, or local UI issues privately through GitHub Security Advisories:

<https://github.com/Uhudsavasindankacanokcu2/airghost/security/advisories/new>

## Response & boundaries

I aim to acknowledge private reports within 72 hours. Active probes (`probe`, `NetBIOS`, `IGD`) validate that target addresses are private RFC1918 or loopback before opening sockets. Use `airghost` only on networks you own or have permission to inspect.
