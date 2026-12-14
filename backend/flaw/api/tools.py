from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.adapters.registry import tool_registry
from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.core.asset_ingestor import ingest_normalized_assets
from flaw.database import get_db
from flaw.models.bounty import Program
from flaw.models.tools import ToolIntegration

router = APIRouter(prefix="/workspaces/{workspace_id}/tools", tags=["tools"])


class ExecuteToolRequest(BaseModel):
    operation: str = Field(default="run", min_length=1, max_length=80)
    params: dict[str, Any] = Field(default_factory=dict)
    program_id: str | None = None
    approval_id: str | None = None
    credential_id: str | None = None
    ingest_assets: bool = True


def _serialize_tool(rec: ToolIntegration) -> dict[str, Any]:
    current_ver = next((v for v in rec.versions if v.is_current), None)
    return {
        "id": rec.id,
        "integration_id": rec.integration_id,
        "name": rec.name,
        "description": rec.description,
        "version": rec.version,
        "category": rec.category,
        "permission_classification": rec.permission_classification,
        "status": rec.status,
        "health_status": rec.health_status,
        "binary_name": rec.binary_name,
        "binary_path": current_ver.binary_path if current_ver else None,
        "install_requirements": rec.install_requirements,
        "scope_required": rec.scope_required,
        "execution_limits": rec.execution_limits_json,
        "input_schema": rec.input_schema_json,
        "output_schema": rec.output_schema_json,
        "documentation": rec.documentation,
        "last_successful_execution_at": (
            rec.last_successful_execution_at.isoformat() if rec.last_successful_execution_at else None
        ),
    }


@router.get("")
def list_tools(
    category: str | None = Query(default=None),
    status_filter: str | None = Query(default=None),
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    if db.scalar(select(ToolIntegration.id).limit(1)) is None:
        tool_registry.sync_catalog_to_db(db, workspace_id=ctx.workspace.id)
        db.commit()

    stmt = select(ToolIntegration).order_by(ToolIntegration.category.asc(), ToolIntegration.name.asc())
    if category:
        stmt = stmt.where(ToolIntegration.category == category)
    if status_filter:
        stmt = stmt.where(ToolIntegration.status == status_filter)
    tools = db.scalars(stmt).all()
    return {"items": [_serialize_tool(t) for t in tools]}


@router.post("/refresh-health")
def refresh_tools_health(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    tools = tool_registry.sync_catalog_to_db(db, workspace_id=ctx.workspace.id)
    db.commit()
    return {"items": [_serialize_tool(t) for t in tools]}


@router.get("/{integration_id}")
def get_tool_detail(
    integration_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    rec = db.scalar(select(ToolIntegration).where(ToolIntegration.integration_id == integration_id))
    if rec is None:
        tool_registry.sync_catalog_to_db(db, workspace_id=ctx.workspace.id)
        db.commit()
        rec = db.scalar(select(ToolIntegration).where(ToolIntegration.integration_id == integration_id))
    if rec is None:
        raise HTTPException(status_code=404, detail="Tool integration not found")
    return _serialize_tool(rec)


@router.post("/{integration_id}/execute")
def execute_tool(
    integration_id: str,
    payload: ExecuteToolRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("tool:run_passive")),
    db: Session = Depends(get_db),
):
    adapter = tool_registry.get(integration_id)
    if adapter is None:
        raise HTTPException(status_code=404, detail=f"Unknown tool adapter: {integration_id}")

    if adapter.metadata.permission_classification == "active" and "tool:run_active" not in ctx.permissions and not ctx.user.is_superuser:
        raise HTTPException(status_code=403, detail="Missing permission 'tool:run_active' for active tool")

    res, scope_eval = tool_registry.execute_adapter(
        db,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        integration_id=integration_id,
        operation=payload.operation,
        params=payload.params,
        program_id=payload.program_id,
        approval_id=payload.approval_id,
        credential_id=payload.credential_id,
    )

    ingested = None
    if res.success and payload.ingest_assets and res.normalized_assets:
        project_id = None
        if payload.program_id:
            prog = db.get(Program, payload.program_id)
            project_id = prog.project_id if prog else None
        ingested = ingest_normalized_assets(
            db,
            workspace_id=ctx.workspace.id,
            program_id=payload.program_id,
            project_id=project_id,
            assets_data=res.normalized_assets,
            in_scope=True,
        )

    db.commit()
    return {
        "success": res.success,
        "status": res.status,
        "summary": res.summary,
        "error": res.error,
        "duration_ms": res.duration_ms,
        "scope_evaluation": scope_eval,
        "normalized_assets": res.normalized_assets,
        "normalized_observations": res.normalized_observations,
        "raw_output": res.raw_output,
        "ingested": ingested,
    }
