# Docker Deployment Guide

## Services in `docker-compose.yml`
- `postgres`: PostgreSQL 18 relational database with health check
- `redis`: Redis 7 cache/queue with persistence
- `backend`: FLAW Core FastAPI + Alembic migrations on port `8000`
- `worker`: Isolated read-only worker container (`no-new-privileges`, `cap_drop: ALL`)
- `web`: Nginx + Vite production bundle on port `3000`
- `n8n` (optional `--profile n8n`): Companion n8n automation instance on port `5678`

## Launch
```bash
cp .env.example .env
# Edit FLAW_SECRET_KEY, FLAW_MASTER_KEY, POSTGRES_PASSWORD in .env
docker compose up -d --build
```
