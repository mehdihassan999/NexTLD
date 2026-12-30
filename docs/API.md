# NexTLD REST API Documentation

Implemented in Express.js (`server/src/routes/api.js`) and backed by MongoDB + the Python scanning engine.

## Public & Lookup Endpoints
- `GET /api/health` — Service health check.
- `GET /api/statistics` — Real-time MongoDB homepage, domain, DNS, email, and security statistics.
- `GET /api/domain/:domain` — Stored domain intelligence, findings, and alerts.
- `GET /api/domain/:domain/rdap` — Live RDAP lookup.
- `GET /api/domain/:domain/dns` — Live DNS & DNSSEC lookup.
- `GET /api/domain/:domain/email-security` — Live SPF, DKIM, DMARC, MTA-STS, TLS-RPT check.
- `GET /api/domain/:domain/tls` — Live TLS & X.509 certificate inspection.
- `GET /api/domain/:domain/findings` — Security findings for a domain.

## Asynchronous Scan Jobs
- `POST /api/scan` (`{ domain, mode }`) — Queues an asynchronous background scan and returns `202 Accepted` with `scan_id`.
- `GET /api/scan/:scanId` — Polls scan job status (`queued`, `running`, `completed`, `failed`) and result.

## Expiry, Findings & Alerts
- `GET /api/expiring?window=30d|15d|7d|24h|60d|90d|expired|unknown&tld=&registrar=&format=csv`
- `GET /api/domains?q=&tld=&registrar=&status=&page=1&limit=25`
- `GET /api/findings` & `PATCH /api/findings/:id` (requires `super_admin`, `admin`, or `analyst` JWT)
- `GET /api/alerts` & `PATCH /api/alerts/:id` (requires `super_admin`, `admin`, or `analyst` JWT)

## Authentication & User Accounts
- `POST /api/auth/register` — Register account (first account becomes `super_admin`).
- `POST /api/auth/login` — Returns JWT bearer token.
- `POST /api/auth/forgot-password` & `POST /api/auth/reset-password`
- `GET /api/auth/me` & `PUT /api/auth/profile`
