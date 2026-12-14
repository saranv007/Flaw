# Changelog

## 0.3.0 — Workflow Engine (2026-12-15)
- **Visual Workflow Studio**: Canvas updated to `#10151B` with drag-and-drop from an 8-category searchable right-hand Node Library, connection validation, undo/redo (`Ctrl+Z`/`Ctrl+Y`), copy/paste/duplicate (`Ctrl+C`/`Ctrl+V`/`Ctrl+D`), auto-layout, collapsible group containers, auto-save, and Editor/Executions/History tabs.
- **8-Category Node Registry**: Added full schemas, validation rules, and execution handlers across Triggers, Scope & Authorization, Reconnaissance, Analysis, Logic (`sort`, `limit`, `retry`, `error_handler`, `stop_workflow`), AI Intelligence, Integrations (`postgresql`), and Outputs (`save_finding`, `export_json`, `export_csv`, `update_research_graph`).
- **Execution Engine & Data Model**: Added Alembic migration `0002_workflow_v03.py` (`node_executions`, `execution_variables`, `workflow_versions.change_summary`), single-node testing (`/test-node`), DAG validation (`/validate`), retry tracking, and non-destructive version restore (`/restore`).
- **10 Workflow Templates**: Added 10 importable and editable security research templates with risk classification, required permissions, and expected outputs.
- **Live Execution Console**: Added Execution Logs (searchable/expandable/downloadable), Variables, Input, Output, and Errors tabs beneath the canvas.

## 0.1.0 (2026-12-14)
- Initial open-source release of FLAW Core, Scope Guardian, Tool Integration Bridge, Workflow Studio, Multi-Agent Research Intelligence, Evidence Vault, Markdown/PDF Report Engine, Research Graph, React Web UI, Tauri 2 Desktop Client, and FLAW Developer SDK.
