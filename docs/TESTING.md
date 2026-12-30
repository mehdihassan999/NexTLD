# Testing Guide

NexTLD uses `pytest` with mocked network/DNS/DB fixtures so automated tests run deterministically offline.

## Run All Tests
```powershell
.\venv\Scripts\pytest.exe -v
```

## Test Coverage
- `tests/test_security_guards.py`: Domain validation, private/metadata IP blocking, anti-DNS-rebinding, scope checks.
- `tests/test_rdap_client.py` & `tests/test_rdap_parser.py`: Bootstrap URLs, HTTP errors, JSON parsing.
- `tests/test_discovery.py`: IANA TLD discovery, `crt.sh` parsing, deduplication.
- `tests/test_expiry.py`: UTC expiry calculations and classification buckets.
- `tests/test_dns.py`: DNS collector, DNSSEC, AXFR, dangling CNAME/CAA checks.
- `tests/test_email_auth.py`: SPF token/lookup limits, DKIM RSA key parsing, DMARC validation.
- `tests/test_tls.py`: In-memory X.509 certificate parsing, SAN wildcard matching, expiry buckets.
- `tests/test_findings_alerts.py`: Change detection, risk scoring, alert deduplication.
- `tests/test_api_and_pdf.py`: FastAPI auth/SSRF guards and `fpdf2` PDF generation.
- `tests/test_database_queries.py` & `tests/test_scheduler.py`: SQL query logic and scheduler orchestration.
