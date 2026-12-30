# NexTLD System Architecture

NexTLD is organized into decoupled Python scanning/API engines, a MySQL 8+ persistence layer, and a PHP 8+ administrative dashboard.

```mermaid
flowchart LR
    CLI["CLI (main.py)"] --> Orch["Orchestrator (scanner/orchestrator.py)"]
    API["FastAPI (api/app.py)"] --> Orch
    Sched["Scheduler (scanner/scheduler.py)"] --> Orch
    Orch --> Guards["Security Guards (SSRF/Scope)"]
    Orch --> RDAP["RDAP Engine"]
    Orch --> DNS["DNS & DNSSEC"]
    Orch --> Email["SPF / DKIM / DMARC"]
    Orch --> TLS["TLS Monitor"]
    Orch --> Findings["Findings & Risk Engine"]
    Orch --> Alerts["Alert Engine"]
    Sched --> DB[("MySQL 8+")]
    PHP["PHP 8+ Dashboard"] --> DB
    Orch --> PDF["PDF Reporter (fpdf2)"]
```

## Module Responsibilities
- `scanner/security/`: Domain input validation, private/metadata IP blocking, anti-DNS-rebinding IP pinning, and scope enforcement.
- `scanner/rdap/`: IANA bootstrap discovery, HTTP RDAP client, JSON parser.
- `scanner/discovery/`: Dynamic IANA TLD discovery, `crt.sh` Certificate Transparency discovery, deduplication.
- `scanner/expiry/`: UTC-aware expiry classification (`expired`, `critical`, `high`, `upcoming`, `healthy`, `unknown`).
- `scanner/dns/`: Multi-type DNS collector, DNSSEC validation, non-destructive AXFR check, dangling CNAME & CAA checks.
- `scanner/email_auth/`: RFC 7208 SPF evaluator, DKIM key-strength analyzer, DMARC, MTA-STS, TLS-RPT.
- `scanner/tls/`: X.509 certificate inspection via `cryptography` and TLS chain verification.
- `scanner/findings/` & `scanner/alerts/`: Change detection, deterministic risk scoring, and deduplicated alerts.
- `scanner/reporting/`: `fpdf2` PDF assessment report generator.
