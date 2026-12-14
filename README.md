# FLAW — Find What Others Miss

**Open-Source Autonomous Security Research, Bug Bounty Automation, Workflow Orchestration & Vulnerability Intelligence Platform.**

FLAW unifies authorized bug bounty management, policy-enforced reconnaissance, visual DAG workflow automation, multi-agent security research intelligence, evidence preservation, duplicate fingerprinting, and disclosure drafting inside one workspace-isolated platform.

---

## Core Architecture

1. **FLAW Core (`backend/flaw/`)** — FastAPI + SQLAlchemy 2.0 + Alembic migrations (PostgreSQL 18 / SQLite local fallback), WebSocket execution streaming, bcrypt + JWT/API-token auth, RBAC, AES-256-GCM credential vault, and immutable audit logging.
2. **FLAW Scope Guardian (`backend/flaw/core/scope_guardian.py`)** — Centralized **DENY-by-default** authorization engine consulted prior to every target operation. Enforces project authorization windows, exclusion precedence, exact/wildcard/CIDR/IP/path/port/HTTP-method rules, DNS-resolved IP checks, redirect rules, rate/concurrency caps, and mandatory human approval for active operations.
3. **FLAW Tool Integration Bridge (`backend/flaw/adapters/`)** — Real host binary discovery and safe `shell=False` execution adapters for `subfinder`, `amass`, `assetfinder`, `httpx`, `dnsx`, `naabu`, `nmap`, `whatweb`, `katana`, `gau`, `waybackurls`, `nuclei`, `semgrep`, `trivy`, `gitleaks`, `owasp_zap`, `burp_suite`, `hackerone`, `github`, `n8n`, `ollama`, `docker`, `postgresql`, `redis`, plus built-in Python `flaw_dns_intel`, `flaw_http_headers`, and `flaw_ct_intel`.
4. **FLAW Workflow Studio (`frontend/src/pages/WorkflowStudioPage.jsx` + `backend/flaw/workflow_engine/`)** — Original React Flow visual automation studio with 42 node types across 6 categories, AST-sandboxed expressions/code transforms, conditional branching, human approval gates, version history, and n8n JSON import/export.
5. **FLAW Intelligence & Evidence Vault** — 8 specialized advisory AI analysts (Ollama, OpenAI-compatible, or built-in deterministic analyzer), Finding Fingerprints & duplicate candidates, Cross-Tool Correlation, Research Graph, Research Planner, Research Memory, SHA-256 Evidence Vault with automatic secret redaction, and Markdown/PDF report exports with mandatory human confirmation before submission.
6. **FLAW Web & Desktop (`frontend/`, `desktop/`)** — Shared dark engineering design system (`#111418` / `#171B20` / `#A9C4D9`) + Tauri 2 native desktop client with narrow audited IPC commands.
7. **FLAW Developer SDK (`sdk/`)** — Extensible Python SDK for community Tool Bridge adapters and Workflow Studio nodes.

---

## Quick Start (Local Development)

### Backend
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
alembic upgrade head
uvicorn flaw.main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

### Optional Local-Lab Seed (Explicit Evaluation Only)
Never enabled automatically in production:
```bash
cd backend
python -m scripts.seed_local_lab --confirm-local-lab
```

### Running Tests
```bash
pytest -v backend/tests
pytest -v sdk/tests
cd frontend && npm run build
```

---

## Documentation

- [Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Plugin & Adapter SDK Guide](docs/plugin-development.md)
- [Workflow Studio Guide](docs/workflow-development.md)
- [Docker Deployment](docs/docker-deployment.md)
- [Desktop Build Guide](docs/desktop-build.md)
- [Development Setup](docs/development-setup.md)

## License

Licensed under the [Apache License 2.0](LICENSE).
