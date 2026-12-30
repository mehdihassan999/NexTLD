# NexTLD Installation Guide (Windows 10/11 — MERN + Python)

## Prerequisites
- **Python 3.12+**
- **Node.js 20+ & npm**
- **MongoDB Community Server** (running on `mongodb://127.0.0.1:27017` or Atlas URI)

## 1. Python Environment
```powershell
cd C:\Users\Dell\Documents\NexTLD
python -m venv venv
.\venv\Scripts\pip.exe install -r requirements.txt
```

## 2. Node.js (Express + React) Setup
```powershell
npm --prefix server install
npm --prefix client install
npm --prefix client run build
```

## 3. Environment Configuration
```powershell
Copy-Item .env.example .env
```

## 4. Run Services
- **Express.js Backend**: `npm --prefix server start` (serves API on `http://127.0.0.1:5000` and built React SPA)
- **React Dev Server**: `npm --prefix client run dev` (`http://localhost:5173`)
- **Python CLI**: `.\venv\Scripts\python.exe main.py scan example.com --save-mongo`
- **Windows Task Scheduler**: `powershell -ExecutionPolicy Bypass -File scripts\register_windows_task.ps1 -Schedule Daily -Time 02:00`
