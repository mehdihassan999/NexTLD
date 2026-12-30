# NexTLD — Global Domain Intelligence, Expiry Monitoring & Cybersecurity Assessment Platform (MERN + Python)

**Tagline:** Discover. Analyze. Monitor.

NexTLD combines a **Python 3** security scanning engine (RDAP, Certificate Transparency, DNS/DNSSEC, SPF/DKIM/DMARC/MTA-STS, TLS/X.509, risk scoring, PDF reporting) with a complete **MERN Stack** (**MongoDB**, **Express.js**, **React + Chart.js**, **Node.js**).

## Quick Start (Windows PowerShell)

```powershell
# 1. Python setup & offline test suite
.\venv\Scripts\pip.exe install -r requirements.txt
.\venv\Scripts\pytest.exe -v

# 2. Configure .env
Copy-Item .env.example .env

# 3. Install Node.js dependencies & build React client
npm --prefix server install
npm --prefix client install
npm --prefix client run build

# 4. Run Express.js API (port 5000) & React Dev Server (port 5173)
npm --prefix server start
npm --prefix client run dev

# 5. Run CLI assessments (with optional MongoDB persistence)
.\venv\Scripts\python.exe main.py scan example.com --save-mongo
.\venv\Scripts\python.exe main.py report example.com
```

## Documentation
- [Installation Guide](docs/INSTALLATION.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Database Schema](docs/DATABASE.md)
- [REST API](docs/API.md)
- [Security Methodology & Scoring](docs/SECURITY_METHODOLOGY.md)
- [DNS Checks](docs/DNS_CHECKS.md)
- [Email Authentication](docs/EMAIL_AUTHENTICATION.md)
- [RDAP & Expiry Methodology](docs/RDAP_METHODOLOGY.md)
- [TLS Monitoring](docs/TLS_MONITORING.md)
- [Testing Guide](docs/TESTING.md)
- [Limitations](docs/LIMITATIONS.md)
- [Contributing](CONTRIBUTING.md) | [License](LICENSE)
