# FLAW Architecture

## High-Level Components

- **Web Client (`frontend/`)**: React 18 + Vite + JavaScript + `@xyflow/react` + Lucide icons. Communicates with FLAW Core over REST (`/api/v1`) and WebSockets (`/ws/workspaces/{workspace_id}`).
- **Desktop Client (`desktop/`)**: Tauri 2 native client embedding the shared frontend and exposing strictly narrow IPC commands for local backend supervision, desktop notifications, and local secret storage.
- **FLAW Core API (`backend/flaw/`)**: FastAPI service with SQLAlchemy 2.0 ORM, Alembic schema migrations (`0001_initial_schema.py`), RBAC workspace isolation, AES-256-GCM encrypted credentials, and audit logging.
- **Scope Guardian (`backend/flaw/core/scope_guardian.py`)**: Centralized DENY-by-default authorization policy engine consulted before every reconnaissance or workflow target step.
- **Tool Integration Bridge (`backend/flaw/adapters/`)**: Plugin registry inspecting host binaries/services and normalizing tool outputs.
- **Workflow Engine (`backend/flaw/workflow_engine/`)**: DAG topological runner supporting conditional branching, retries, approval gates, AST-sandboxed expressions/scripts, and n8n JSON interop.
- **Intelligence & Reporting (`backend/flaw/agents/`, `backend/flaw/core/`)**: 8 specialized research agents, Finding Fingerprints, Cross-Tool Correlation, Research Planner, Research Graph, Evidence Vault, and pure-Python Markdown/PDF Report Engine.
