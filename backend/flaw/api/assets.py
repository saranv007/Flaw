from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.adapters.registry import tool_registry
from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.core.asset_ingestor import ingest_normalized_assets
from flaw.core.audit import record_audit_event
from flaw.core.security import utcnow
from flaw.database import get_db
from flaw.models.bounty import Asset, AssetRelationship, Program

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["assets-recon"])


class CreateAssetRequest(BaseModel):
    asset_type: Literal["domain", "subdomain", "ip", "service", "url", "technology"]
    value: str = Field(min_length=1, max_length=1024)
    program_id: str | None = None
    project_id: str | None = None
    in_scope: bool = False
    technologies: list[str] = Field(default_factory=list)
    dns_records: dict[str, Any] = Field(default_factory=dict)
    http_metadata: dict[str, Any] = Field(default_factory=dict)


class CreateAssetRelationRequest(BaseModel):
    source_asset_id: str
    target_asset_id: str
    relation_type: Literal["resolves_to", "subdomain_of", "hosts_service", "serves_url", "uses_tech"]


class RunReconRequest(BaseModel):
    program_id: str
    target: str = Field(min_length=1, max_length=512)
    mode: Literal["passive", "active"] = "passive"
    adapter_ids: list[str] = Field(default_factory=lambda: ["flaw_dns_intel"])
    approval_id: str | None = None
    rate_rpm: int = Field(default=10, ge=1, le=200)
    concurrency: int = Field(default=1, ge=1, le=10)


@router.get("/assets")
def list_assets(
    asset_type: str | None = Query(default=None),
    program_id: str | None = Query(default=None),
    in_scope: bool | None = Query(default=None),
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    stmt = select(Asset).where(Asset.workspace_id == ctx.workspace.id, Asset.deleted_at.is_(None))
    if asset_type:
        stmt = stmt.where(Asset.asset_type == asset_type)
    if program_id:
        stmt = stmt.where(Asset.program_id == program_id)
    if in_scope is not None:
        stmt = stmt.where(Asset.in_scope.is_(in_scope))

    assets = db.scalars(stmt.order_by(Asset.updated_at.desc()).limit(500)).all()
    rels = db.scalars(
        select(AssetRelationship).where(AssetRelationship.workspace_id == ctx.workspace.id)
    ).all()

    tech_counts: dict[str, int] = {}
    for a in assets:
        for t in a.technologies_json or []:
            tech_counts[t] = tech_counts.get(t, 0) + 1

    return {
        "items": [
            {
                "id": a.id,
                "asset_type": a.asset_type,
                "value": a.value,
                "normalized_value": a.normalized_value,
                "program_id": a.program_id,
                "project_id": a.project_id,
                "source_tool": a.source_tool,
                "in_scope": a.in_scope,
                "status": a.status,
                "technologies": a.technologies_json,
                "dns_records": a.dns_records_json,
                "http_metadata": a.http_metadata_json,
                "first_seen_at": a.first_seen_at.isoformat() if a.first_seen_at else None,
                "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
            }
            for a in assets
        ],
        "relationships": [
            {
                "id": r.id,
                "source_asset_id": r.source_asset_id,
                "target_asset_id": r.target_asset_id,
                "relation_type": r.relation_type,
            }
            for r in rels
        ],
        "technology_inventory": [
            {"name": k, "count": v}
            for k, v in sorted(tech_counts.items(), key=lambda x: (-x[1], x[0]))
        ],
    }


@router.post("/assets", status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: CreateAssetRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    summary = ingest_normalized_assets(
        db,
        workspace_id=ctx.workspace.id,
        program_id=payload.program_id,
        project_id=payload.project_id,
        assets_data=[
            {
                "asset_type": payload.asset_type,
                "value": payload.value,
                "source_tool": "manual",
                "technologies": payload.technologies,
                "dns_records": payload.dns_records,
                "http_metadata": payload.http_metadata,
            }
        ],
        in_scope=payload.in_scope,
    )
    record_audit_event(
        db,
        action="asset.upsert",
        resource_type="asset",
        resource_id=summary["asset_ids"][0] if summary["asset_ids"] else "",
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"value": payload.value, "type": payload.asset_type},
    )
    db.commit()
    return summary


@router.post("/assets/relationships", status_code=status.HTTP_201_CREATED)
def link_assets(
    payload: CreateAssetRelationRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    src = db.scalar(select(Asset).where(Asset.id == payload.source_asset_id, Asset.workspace_id == ctx.workspace.id))
    dst = db.scalar(select(Asset).where(Asset.id == payload.target_asset_id, Asset.workspace_id == ctx.workspace.id))
    if src is None or dst is None:
        raise HTTPException(status_code=404, detail="Source or target asset not found")

    rel = AssetRelationship(
        workspace_id=ctx.workspace.id,
        source_asset_id=src.id,
        target_asset_id=dst.id,
        relation_type=payload.relation_type,
    )
    db.add(rel)
    db.commit()
    return {"id": rel.id, "relation_type": rel.relation_type}


@router.delete("/assets/{asset_id}")
def delete_asset(
    asset_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    asset = db.scalar(
        select(Asset).where(
            Asset.id == asset_id, Asset.workspace_id == ctx.workspace.id, Asset.deleted_at.is_(None)
        )
    )
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    asset.deleted_at = utcnow()
    db.commit()
    return {"deleted": True, "id": asset.id}


@router.post("/recon/run")
def run_reconnaissance(
    payload: RunReconRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("tool:run_passive")),
    db: Session = Depends(get_db),
):
    if payload.mode == "active" and "tool:run_active" not in ctx.permissions and not ctx.user.is_superuser:
        raise HTTPException(status_code=403, detail="Active reconnaissance requires 'tool:run_active' permission")

    prog = db.scalar(
        select(Program).where(
            Program.id == payload.program_id,
            Program.workspace_id == ctx.workspace.id,
            Program.deleted_at.is_(None),
        )
    )
    if prog is None:
        raise HTTPException(status_code=404, detail="Program not found")

    results = []
    total_ingested = {"created": 0, "updated": 0}
    for adapter_id in payload.adapter_ids:
        adapter = tool_registry.get(adapter_id)
        if adapter is None:
            results.append({"adapter_id": adapter_id, "status": "unavailable", "error": "Unknown adapter"})
            continue

        # Enforce strict separation of passive vs active collection
        if payload.mode == "passive" and adapter.metadata.permission_classification == "active":
            results.append(
                {
                    "adapter_id": adapter_id,
                    "status": "blocked_mode_mismatch",
                    "error": f"Active adapter '{adapter_id}' cannot execute in passive collection mode.",
                }
            )
            continue

        res, scope_eval = tool_registry.execute_adapter(
            db,
            workspace_id=ctx.workspace.id,
            actor_user_id=ctx.user.id,
            integration_id=adapter_id,
            operation=adapter.metadata.supported_operations[0] if adapter.metadata.supported_operations else "run",
            params={
                "target": payload.target,
                "rate_rpm": payload.rate_rpm,
                "concurrency": payload.concurrency,
            },
            program_id=payload.program_id,
            approval_id=payload.approval_id,
        )
        ingested = None
        if res.success and res.normalized_assets:
            ingested = ingest_normalized_assets(
                db,
                workspace_id=ctx.workspace.id,
                program_id=payload.program_id,
                project_id=prog.project_id,
                assets_data=res.normalized_assets,
                in_scope=True,
            )
            total_ingested["created"] += ingested["created"]
            total_ingested["updated"] += ingested["updated"]

        results.append(
            {
                "adapter_id": adapter_id,
                "success": res.success,
                "status": res.status,
                "summary": res.summary,
                "error": res.error,
                "duration_ms": res.duration_ms,
                "scope_evaluation": scope_eval,
                "observations": res.normalized_observations,
                "ingested": ingested,
            }
        )

    db.commit()
    return {
        "program_id": payload.program_id,
        "target": payload.target,
        "mode": payload.mode,
        "total_ingested": total_ingested,
        "results": results,
    }
