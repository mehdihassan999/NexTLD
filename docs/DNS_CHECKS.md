# DNS Security Checks

Implemented in `scanner/dns/`:
- **Record Collection**: `A`, `AAAA`, `NS`, `SOA`, `MX`, `TXT`, `CNAME`, `PTR`, `SRV`, `CAA`, `DS`, `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`.
- **DNSSEC Assessment**: Verifies `DNSKEY`, `DS`, and `RRSIG` presence, checks signature inception/expiration timestamps, flags deprecated algorithms (RSA/MD5, DSA, RSA/SHA-1), and runs `dns.dnssec.validate`. Absence of DNSSEC is marked `informational_observation`, not a vulnerability.
- **AXFR Zone Transfer**: Resolves nameserver IPs through `resolve_public_ips` (SSRF-safe) and performs a non-destructive AXFR query, distinguishing `unauthorized_transfer`, `refused`, `timeout`, and `inconclusive`.
- **Hygiene Checks**: Insufficient NS redundancy (`<2`), missing `CAA`, potentially dangling `CNAME` (`NXDOMAIN` target), TTL anomalies (`<60s` or `>604800s`), and internal naming/private IP hints.
