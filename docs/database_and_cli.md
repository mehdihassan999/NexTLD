# MongoDB Collections & CLI Reference

## CLI Reference (`scripts/run_scanner.py` / `main.py`)

| Flag | Description | Requires MongoDB |
|---|---|---|
| `--init-db` | Pings MongoDB and creates all collection indexes | Yes |
| `--check-domain DOMAIN` | Performs a live RDAP lookup, parses metadata, and classifies expiration | No |
| `--once` | Executes one full cycle: TLD sync -> discovery -> RDAP batch check | Yes |
| `--daemon` | Runs `--once` continuously on `SCAN_INTERVAL_SECONDS` | Yes |
| `--dataset PATH` | Optional text file of seed domains (one per line, `#` comments) | With `--once` |

---

## MongoDB Collections

- **`tlds`**: `{ tld_name, rdap_server, rdap_supported, created_at, updated_at }`
- **`discovery_sources`**: `{ name, source_type, description, is_active, created_at }`
- **`domains`**: `{ domain_name, tld_name, sources[], registrar, registration_date, expiration_date, last_updated_date, days_remaining, expiry_status, rdap_status, nameservers[], statuses[], last_checked_at, next_check_at, created_at, updated_at }`
- **`rdap_records`**: `{ domain_id, rdap_server, http_status, raw_json, lookup_success, error_type, error_message, checked_at }`
- **`domain_history`**: `{ domain_id, field_name, old_value, new_value, changed_at }`
- **`scan_history`**: `{ scan_type, source_name, domains_discovered, domains_checked, domains_succeeded, domains_failed, status, started_at, completed_at, notes }`
- **`error_logs`**: `{ module, domain_name, error_type, message, created_at }`
- **`system_settings`**: `{ setting_key, setting_value, updated_at }`
