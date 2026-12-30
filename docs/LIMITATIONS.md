# Known Limitations & Scope Boundaries

1. **Discovery Coverage**: No public source (including Certificate Transparency logs) enumerates 100% of registered domains worldwide. NexTLD attributes every domain to its discovery source.
2. **RDAP Availability**: Not all ccTLDs publish RDAP servers in IANA's bootstrap registry; unsupported TLDs are reported cleanly as `unsupported_tld`.
3. **DKIM Selectors**: DNS does not support enumerating all DKIM selectors; NexTLD tests common/user-supplied selectors and marks unfound selectors as `inconclusive_result`.
4. **Authorized Scope**: NexTLD blocks private, loopback, link-local, and cloud metadata IPs and enforces `ALLOWED_SCAN_DOMAINS` when configured.
5. **External Rate Limits**: `crt.sh` and registry RDAP servers enforce rate limits; configure `RDAP_RATE_LIMIT_DELAY` responsibly.
