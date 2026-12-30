# Email Authentication Methodology

Implemented in `scanner/email_auth/`:
- **SPF (RFC 7208)**: Full token parser and recursive `include`/`redirect` DNS lookup counter (enforcing the 10-lookup limit). Flags missing/multiple SPF records, syntax errors, `+all`, `?all`, missing `all`, and deprecated `ptr`.
- **DKIM**: Probes common/supplied selectors (`<selector>._domainkey.<domain>`), decodes DER public keys via `cryptography`, flags `<1024`-bit RSA as `confirmed_vulnerability`, `<2048`-bit as `verified_misconfiguration`, and revoked (`p=`) keys. Never claims DKIM is absent solely because guessed selectors were not found.
- **DMARC (RFC 7489)**: Evaluates `p=`, `sp=`, `pct=`, `aspf=`, `adkim=`, `rua=`, `ruf=`. Distinguishes monitoring (`p=none`) from enforcement (`quarantine`/`reject`).
- **Transport Security**: Checks `_mta-sts.<domain>` (`v=STSv1`) and `_smtp._tls.<domain>` (`v=TLSRPTv1`).
