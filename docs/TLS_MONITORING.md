# TLS & Certificate Monitoring Methodology

Implemented in `scanner/tls/monitor.py`:
- **SSRF-Safe Connection**: Resolves target hostname via `resolve_public_ips()` and connects directly to the validated public IP with SNI (`server_hostname`).
- **X.509 Inspection**: Parses DER certificates using `cryptography.x509` to extract Subject, Issuer, CN, SANs, serial number, key algorithm/size, signature algorithm, validity window, and SHA-256 fingerprint.
- **Checks**: Chain trust verification, wildcard/exact hostname matching, weak signature algorithms (`MD5`, `SHA1`), weak RSA key sizes (`<2048` bits), and certificate expiry buckets (kept strictly separate from domain registration expiry).
