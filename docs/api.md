# FLAW REST & WebSocket API Reference

Base URL: `/api/v1` (Interactive OpenAPI schema available at `/docs` when running the FastAPI server).

## Authentication
- `POST /auth/register` — Register user and provision isolated personal workspace
- `POST /auth/login` — Authenticate with email/username + password
- `POST /auth/refresh` — Rotate access/refresh tokens
- `GET /auth/me` — Inspect current user and workspace memberships
- `GET/POST/DELETE /auth/tokens` — Manage `flaw_*` personal API tokens (`X-FLAW-Token` or `Authorization: Bearer`)
- `GET /auth/oauth/providers` — Inspect GitHub & Google OAuth configuration state

## Workspace-Scoped Endpoints (`/workspaces/{workspace_id}/...`)
- **Workspace & Projects**: `GET/PATCH /`, `GET /overview`, `GET/POST /members`, `GET /roles`, `GET/POST/PATCH /projects`, `GET /activity`, `GET/POST /notifications`, `GET /search`
- **Programs & Scope Guardian**: `GET/POST /programs`, `POST /programs/{id}/policy`, `POST/DELETE /programs/{id}/scope`, `POST /programs/sync/hackerone`, `GET/POST/PATCH /notes`, `POST /scope-guardian/evaluate`, `GET/POST /approvals`, `POST /approvals/{id}/decide`
- **Recon & Tools**: `GET/POST/DELETE /assets`, `POST /assets/relationships`, `POST /recon/run`, `GET /tools`, `POST /tools/refresh-health`, `POST /tools/{integration_id}/execute`
- **Workflows**: `GET /workflow-nodes`, `GET/POST /workflows`, `PUT /workflows/{id}/graph`, `POST /workflows/{id}/publish`, `POST /workflows/{id}/execute`, `GET /executions`, `POST /executions/{id}/pause|cancel|resume`, `GET/POST/PATCH /schedules`, `POST /workflows/{id}/export-n8n`, `POST /workflows/import-n8n`, `POST /workflows/{id}/webhook-trigger`
- **Intelligence**: `GET/POST/PATCH /findings`, `GET /findings/{id}/duplicates`, `GET /fingerprints`, `GET /correlation`, `POST /planner`, `GET /graph`, `GET/POST/DELETE /memory`, `GET/PATCH /agents`, `POST /agents/{key}/execute`, `GET /agents/history`, `GET/POST/DELETE /model-providers`
- **Management & System**: `GET/POST/DELETE /evidence`, `POST /evidence/upload`, `GET /evidence/{id}/preview|export`, `GET /reports`, `POST /reports/generate`, `GET /reports/{id}/export/markdown|pdf`, `GET/POST/PATCH /submissions`, `GET/POST/DELETE /credentials`, `GET /workers`, `GET /audit-logs`, `GET /health`
- **WebSocket**: `WS /ws/workspaces/{workspace_id}?token=<jwt_or_api_token>`
