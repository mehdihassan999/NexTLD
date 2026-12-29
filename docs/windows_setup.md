# Windows Setup & Deployment Guide (MERN + Python)

## Prerequisites

- **Python 3.10+**
- **Node.js 20+** and **npm**
- **MongoDB 7.0+** (local `mongod` or MongoDB Atlas URI)

## 1. Python Environment

```powershell
cd C:\Users\Dell\Documents\NexTLD
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## 2. Environment Configuration

Verify `.env` (copied from `.env.example`):
- `MONGO_URI=mongodb://127.0.0.1:27017`
- `MONGO_DB_NAME=nextld`
- `API_PORT=5000`

## 3. Initialize MongoDB Indexes

Ensure MongoDB is running, then run:

```powershell
.\venv\Scripts\python.exe scripts\run_scanner.py --init-db
```

## 4. Run Discovery & RDAP Scans

```powershell
# Standalone live check (no DB required)
.\venv\Scripts\python.exe scripts\run_scanner.py --check-domain example.com

# Full cycle (sync TLDs, discover domains, check RDAP)
.\venv\Scripts\python.exe scripts\run_scanner.py --once

# Continuous scheduled scanning
.\venv\Scripts\python.exe scripts\run_scanner.py --daemon
```

## 5. Start the Express API & React Frontend

In one terminal:
```powershell
cd backend
npm install
npm start
```

In a second terminal:
```powershell
cd frontend
npm install
npm run dev
```

Open `http://localhost:5173` in your browser (Vite proxies `/api/*` to `http://127.0.0.1:5000`).
