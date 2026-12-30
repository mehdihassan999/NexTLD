# RDAP & Expiry Methodology

Implemented in `scanner/rdap/` and `scanner/expiry/`:
- **Bootstrap**: Fetches `https://data.iana.org/rdap/dns.json` with in-memory TTL caching and longest-suffix TLD matching (supporting multi-label TLDs and IDNA).
- **Resilience**: Handles HTTP `404`, `429`, `5xx`, timeouts, and malformed JSON without crashing batch scans.
- **Expiry Categories (UTC)**:
  - `expired`: past expiration date
  - `critical`: 0–7 days
  - `high`: 8–15 days
  - `upcoming`: 16–30 days
  - `healthy`: > 30 days
  - `unknown`: missing or unverified expiration date (never treated as confirmed)

Note: An expired domain may still be in registry grace or redemption periods and is not assumed available for registration.
