from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from flaw import __version__
from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.config import get_settings
from flaw.core.audit import record_audit_event
from flaw.core.security import encrypt_secret, mask_secret_preview, utcnow
from flaw.core.worker_queue import worker_manager
from flaw.core.ws_manager import ws_manager
from flaw.database import get_db
from flaw.models.management import AuditEvent
from flaw.models.tools import Credential

router = APIRouter(tags=["system"])


class CreateCredentialRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    provider: Literal[
        "hackerone",
        "github",
        "openai",
        "ollama",
        "slack",
        "discord",
        "webhook",
        "zap",
        "burp",
        "email",
        "custom",
    ]
    payload: dict[str, Any] = Field(min_length=1)
    scopes: list[str] = Field(default_factory=list)
    rotation_interval_days: int | None = Field(default=None, ge=1, le=3650)


class RotateCredentialRequest(BaseModel):
    payload: dict[str, Any] = Field(min_length=1)


@router.get("/health")
def system_health_public(db: Session = Depends(get_db)):
    db_ok = False
    db_dialect = db.bind.dialect.name if db.bind is not None else "unknown"
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    workers = worker_manager.backend_status()
    return {
        "status": "healthy" if db_ok else "degraded",
        "version": __version__,
        "environment": get_settings().flaw_env,
        "database": {"connected": db_ok, "dialect": db_dialect},
        "worker_pool": workers,
        "websocket_connections": ws_manager.active_counts(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/workspaces/{workspace_id}/system/health")
def workspace_system_health(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    return system_health_public(db)


@router.get("/workspaces/{workspace_id}/credentials")
def list_credentials(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    creds = db.scalars(
        select(Credential)
        .where(Credential.workspace_id == ctx.workspace.id, Credential.deleted_at.is_(None))
        .order_by(Credential.created_at.desc())
    ).all()
    return {
        "items": [
            {
                "id": c.id,
                "name": c.name,
                "provider": c.provider,
                "redacted_preview": c.redacted_preview,
                "scopes": c.scopes_json,
                "last_rotated_at": c.last_rotated_at.isoformat() if c.last_rotated_at else None,
                "rotation_interval_days": c.rotation_interval_days,
                "created_at": c.created_at.isoformat(),
            }
            for c in creds
        ]
    }


@router.post("/workspaces/{workspace_id}/credentials", status_code=status.HTTP_201_CREATED)
def create_credential(
    payload: CreateCredentialRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("credential:manage")),
    db: Session = Depends(get_db),
):
    existing = db.scalar(
        select(Credential).where(
            Credential.workspace_id == ctx.workspace.id,
            Credential.name == payload.name,
            Credential.deleted_at.is_(None),
        )
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail="Credential with that name already exists")

    encrypted = encrypt_secret(payload.payload)
    preview = mask_secret_preview(payload.payload)
    cred = Credential(
        workspace_id=ctx.workspace.id,
        name=payload.name,
        provider=payload.provider,
        encrypted_payload=encrypted,
        redacted_preview=preview,
        scopes_json=payload.scopes,
        created_by=ctx.user.id,
        last_rotated_at=utcnow(),
        rotation_interval_days=payload.rotation_interval_days,
    )
    db.add(cred)
    record_audit_event(
        db,
        action="credential.create",
        resource_type="credential",
        resource_id=cred.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        ip_address=ctx.ip_address,
        details={"name": cred.name, "provider": cred.provider},
    )
    db.commit()
    return {
        "id": cred.id,
        "name": cred.name,
        "provider": cred.provider,
        "redacted_preview": cred.redacted_preview,
        "scopes": cred.scopes_json,
        "created_at": cred.created_at.isoformat(),
    }


@router.post("/workspaces/{workspace_id}/credentials/{credential_id}/rotate")
def rotate_credential(
    credential_id: str,
    payload: RotateCredentialRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("credential:manage")),
    db: Session = Depends(get_db),
):
    cred = db.scalar(
        select(Credential).where(
            Credential.id == credential_id,
            Credential.workspace_id == ctx.workspace.id,
            Credential.deleted_at.is_(None),
        )
    )
    if cred is None:
        raise HTTPException(status_code=404, detail="Credential not found")

    cred.encrypted_payload = encrypt_secret(payload.payload)
    cred.redacted_preview = mask_secret_preview(payload.payload)
    cred.last_rotated_at = utcnow()
    record_audit_event(
        db,
        action="credential.rotate",
        resource_type="credential",
        resource_id=cred.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        ip_address=ctx.ip_address,
        details={"name": cred.name, "provider": cred.provider},
    )
    db.commit()
    return {
        "id": cred.id,
        "name": cred.name,
        "redacted_preview": cred.redacted_preview,
        "last_rotated_at": cred.last_rotated_at.isoformat(),
    }


@router.delete("/workspaces/{workspace_id}/credentials/{credential_id}")
def delete_credential(
    credential_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("credential:manage")),
    db: Session = Depends(get_db),
):
    cred = db.scalar(
        select(Credential).where(
            Credential.id == credential_id,
            Credential.workspace_id == ctx.workspace.id,
            Credential.deleted_at.is_(None),
        )
    )
    if cred is None:
        raise HTTPException(status_code=404, detail="Credential not found")
    cred.deleted_at = utcnow()
    record_audit_event(
        db,
        action="credential.delete",
        resource_type="credential",
        resource_id=cred.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        ip_address=ctx.ip_address,
        details={"name": cred.name},
    )
    db.commit()
    return {"status": "deleted", "id": cred.id}


@router.get("/workspaces/{workspace_id}/workers")
def get_workers_status(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
):
    return {
        "status": worker_manager.backend_status(),
        "jobs": worker_manager.list_jobs(ctx.workspace.id),
    }


@router.post("/workspaces/{workspace_id}/workers/{job_id}/cancel")
def cancel_worker_job(
    job_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:execute")),
    db: Session = Depends(get_db),
):
    ok = worker_manager.cancel(job_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Worker job not found")
    record_audit_event(
        db,
        action="worker.job.cancel",
        resource_type="worker_job",
        resource_id=job_id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
    )
    db.commit()
    return {"job_id": job_id, "status": "cancelled"}


@router.get("/workspaces/{workspace_id}/audit-logs")
def list_audit_logs(
    action: str | None = None,
    decision: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    ctx: WorkspaceContext = Depends(require_workspace_permission("audit:read")),
    db: Session = Depends(get_db),
):
    stmt = select(AuditEvent).where(AuditEvent.workspace_id == ctx.workspace.id)
    if action:
        stmt = stmt.where(AuditEvent.action.ilike(f"%{action}%"))
    if decision:
        stmt = stmt.where(AuditEvent.decision == decision.upper())
    events = db.scalars(stmt.order_by(AuditEvent.created_at.desc()).limit(limit)).all()
    return {
        "items": [
            {
                "id": e.id,
                "action": e.action,
                "resource_type": e.resource_type,
                "resource_id": e.resource_id,
                "decision": e.decision,
                "actor_user_id": e.actor_user_id,
                "ip_address": e.ip_address,
                "details": e.details_json,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ]
    }
