# NexTLD Architecture (MERN + Python)

**NexTLD** (*Discover. Analyze. Monitor.*) is organized into three decoupled layers:

1. **Python Intelligence Engine (`scanner/`, `config/`, `scripts/`)**
2. **MongoDB Persistence Layer (`database/`)**
3. **Express + React Dashboard (`backend/`, `frontend/`)**

---

## 1. Python Intelligence Engine

- **RDAP Engine (`scanner/rdap/`)**: Dynamically fetches IANA RDAP DNS bootstrap data (`bootstrap.py`), queries authoritative RDAP endpoints with rate-limiting and error handling (`client.py`), and extracts registrar, dates, nameservers, and EPP statuses (`parser.py`).
- **Domain Discovery (`scanner/discovery/`)**: Dynamically discovers RDAP-supported TLDs (`tld_discovery.py`), queries Certificate Transparency logs via `crt.sh` (`ct_logs.py`), and deduplicates domains across sources while preserving source attribution (`domain_discovery.py`).
- **Expiration Intelligence (`scanner/expiry/`)**: Computes UTC `days_remaining` and classifies domains into `expired`, `expiring_24h`, `expiring_7d`, `expiring_30d`, `active`, or `unknown` (`expiry_checker.py`, `expiry_filter.py`).
- **Automated Scheduler (`scanner/scheduler.py`)**: Reads runtime overrides from MongoDB `system_settings`, syncs TLDs, runs discovery, checks due domains, and records `scan_history`, `rdap_records`, `domain_history`, and `error_logs`.

---

## 2. MongoDB Persistence Layer (`database/`)

- `connection.py`: Manages `pymongo.MongoClient` and database sessions (`MONGO_URI`, `MONGO_DB_NAME`).
- `queries.py`: Creates unique/query indexes via `init_database(db)` and handles atomic upserts, historical change tracking, scan history, error logs, and `system_settings`.

---

## 3. Express REST API (`backend/`) & React Frontend (`frontend/`)

- `backend/server.js`: Exposes `/api/health`, `/api/overview`, `/api/domains`, `/api/domains/:id`, `/api/expiring`, `/api/tlds`, `/api/sources`, `/api/scans`, and `/api/settings` with `helmet`, `cors`, and input validation.
- `frontend/`: Vite + React SPA (`react-router-dom`) with dark cyber-intelligence UI, live search, TLD/status filters, expiration window tabs (`30d`, `7d`, `24h`, `expired`), domain detail drill-down (nameservers, statuses, history, raw RDAP JSON), TLD stats, discovery sources, scan logs, and settings management.
