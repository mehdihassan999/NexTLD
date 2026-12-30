# NexTLD Database Design

Schema defined in [database/schema.sql](file:///c:/Users/Dell/Documents/NexTLD/database/schema.sql) (InnoDB, `utf8mb4_unicode_ci`, UTC timestamps).

## Core Tables
- **Registration & Discovery**: `tlds`, `discovery_sources`, `domains`, `domain_sources`, `domain_nameservers`, `domain_statuses`, `rdap_records`.
- **Security Telemetry**: `dns_records`, `dnssec_results`, `email_security`, `dkim_selectors`, `tls_certificates`.
- **Findings, Changes & Alerts**: `security_findings`, `finding_evidence`, `domain_changes`, `domain_history`, `alerts`.
- **Operations & RBAC**: `users`, `roles`, `audit_logs`, `scan_history`, `scan_jobs`, `error_logs`, `system_settings`, `schema_migrations`.

All Python queries in `database/queries.py` and PHP queries in `dashboard/` use parameterized prepared statements.
