# Development Setup Guide

## Prerequisites
- Python 3.11+ (tested on Python 3.14)
- Node.js 20+ & npm
- Optional: PostgreSQL 15+ (defaults to SQLite `./.flaw/flaw.db` for standalone local dev)

## Setup
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head
uvicorn flaw.main:app --host 127.0.0.1 --port 8000 --reload
```

In a second terminal:
```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`.
