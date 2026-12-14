from __future__ import annotations

import json
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.config import get_settings
from flaw.core.audit import record_audit_event
from flaw.core.security import (
    ensure_safe_storage_path,
    redact_secrets,
    sanitize_filename,
    sha256_bytes,
    utcnow,
)
from flaw.database import get_db
from flaw.models.intelligence import Evidence, EvidenceRelationship

router = APIRouter(prefix="/workspaces/{workspace_id}/evidence", tags=["evidence"])

ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".txt", ".log", ".json", ".har", ".md", ".http", ".csv"}


class CreateInlineEvidenceRequest(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    evidence_type: Literal["http_exchange", "log", "text", "json", "har", "tool_output", "note"] = "http_exchange"
    content: str = Field(min_length=1)
    file_name: str = "evidence.txt"
    project_id: str | None = None
    finding_id: str | None = None
    tags: list[str] = Field(default_factory=list)
    retention_days: int = Field(default=365, ge=1, le=3650)


def _serialize_evidence(ev: Evidence) -> dict:
    return {
        "id": ev.id,
        "title": ev.title,
        "evidence_type": ev.evidence_type,
        "file_name": ev.file_name,
        "content_type": ev.content_type,
        "size_bytes": ev.size_bytes,
        "sha256_hash": ev.sha256_hash,
        "provenance": ev.provenance,
        "project_id": ev.project_id,
        "finding_id": ev.finding_id,
        "tags": ev.tags_json,
        "retention_days": ev.retention_days,
        "captured_at": ev.captured_at.isoformat() if ev.captured_at else None,
        "created_at": ev.created_at.isoformat(),
    }


@router.get("")
def list_evidence(
    q: str | None = None,
    finding_id: str | None = None,
    ctx: WorkspaceContext = Depends(require_workspace_permission("evidence:read")),
    db: Session = Depends(get_db),
):
    stmt = select(Evidence).where(Evidence.workspace_id == ctx.workspace.id, Evidence.deleted_at.is_(None))
    if finding_id:
        stmt = stmt.where(Evidence.finding_id == finding_id)
    if q:
        stmt = stmt.where(Evidence.title.ilike(f"%{q}%") | Evidence.file_name.ilike(f"%{q}%"))
    items = db.scalars(stmt.order_by(Evidence.created_at.desc())).all()
    return {"items": [_serialize_evidence(e) for e in items]}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_inline_evidence(
    payload: CreateInlineEvidenceRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("evidence:write")),
    db: Session = Depends(get_db),
):
    raw_bytes = payload.content.encode("utf-8")
    max_bytes = get_settings().max_upload_mb * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(status_code=413, detail="Evidence payload exceeds max upload limit")

    safe_name = sanitize_filename(payload.file_name)
    storage_key = f"{ctx.workspace.id}/{uuid.uuid4()}_{safe_name}"
    dest = ensure_safe_storage_path(get_settings().evidence_dir, storage_key)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw_bytes)

    ctype = "application/json" if payload.evidence_type in {"json", "har"} else "text/plain"
    ev = Evidence(
        workspace_id=ctx.workspace.id,
        project_id=payload.project_id,
        finding_id=payload.finding_id,
        title=payload.title,
        evidence_type=payload.evidence_type,
        file_name=safe_name,
        storage_key=storage_key,
        content_type=ctype,
        size_bytes=len(raw_bytes),
        sha256_hash=sha256_bytes(raw_bytes),
        provenance="inline_record",
        tags_json=payload.tags,
        retention_days=payload.retention_days,
        captured_at=utcnow(),
        uploaded_by=ctx.user.id,
    )
    db.add(ev)
    if payload.finding_id:
        db.flush()
        db.add(
            EvidenceRelationship(
                workspace_id=ctx.workspace.id,
                evidence_id=ev.id,
                entity_type="finding",
                entity_id=payload.finding_id,
            )
        )
    record_audit_event(
        db,
        action="evidence.create",
        resource_type="evidence",
        resource_id=ev.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"sha256": ev.sha256_hash, "size": ev.size_bytes},
    )
    db.commit()
    return _serialize_evidence(ev)


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_evidence_file(
    title: str = Form(...),
    evidence_type: str = Form(default="log"),
    finding_id: str | None = Form(default=None),
    project_id: str | None = Form(default=None),
    tags: str = Form(default=""),
    file: UploadFile = File(...),
    ctx: WorkspaceContext = Depends(require_workspace_permission("evidence:write")),
    db: Session = Depends(get_db),
):
    safe_name = sanitize_filename(file.filename or "artifact.txt")
    ext = "." + safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ".txt"
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported evidence file extension '{ext}'. Allowed: {sorted(ALLOWED_EXTENSIONS)}",
        )

    raw_bytes = await file.read()
    max_bytes = get_settings().max_upload_mb * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds max upload size")

    storage_key = f"{ctx.workspace.id}/{uuid.uuid4()}_{safe_name}"
    dest = ensure_safe_storage_path(get_settings().evidence_dir, storage_key)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw_bytes)

    tag_list = [t.strip() for t in tags.split(",") if t.strip()]
    ev = Evidence(
        workspace_id=ctx.workspace.id,
        project_id=project_id,
        finding_id=finding_id,
        title=title,
        evidence_type=evidence_type,
        file_name=safe_name,
        storage_key=storage_key,
        content_type=file.content_type or "application/octet-stream",
        size_bytes=len(raw_bytes),
        sha256_hash=sha256_bytes(raw_bytes),
        provenance="file_upload",
        tags_json=tag_list,
        captured_at=utcnow(),
        uploaded_by=ctx.user.id,
    )
    db.add(ev)
    db.commit()
    return _serialize_evidence(ev)


@router.get("/{evidence_id}/preview")
def preview_evidence(
    evidence_id: str,
    sanitize: bool = True,
    ctx: WorkspaceContext = Depends(require_workspace_permission("evidence:read")),
    db: Session = Depends(get_db),
):
    ev = db.scalar(
        select(Evidence).where(
            Evidence.id == evidence_id, Evidence.workspace_id == ctx.workspace.id, Evidence.deleted_at.is_(None)
        )
    )
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence not found")

    path = ensure_safe_storage_path(get_settings().evidence_dir, ev.storage_key)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Stored evidence file missing on disk")
    raw = path.read_bytes()

    if ev.content_type.startswith("image/"):
        return {
            **_serialize_evidence(ev),
            "is_binary": True,
            "preview_text": f"[Binary image {ev.file_name} ({ev.size_bytes} bytes, sha256={ev.sha256_hash})]",
        }

    text = raw.decode("utf-8", errors="replace")
    if sanitize:
        if ev.content_type == "application/json":
            try:
                text = json.dumps(redact_secrets(json.loads(text)), indent=2)
            except Exception:
                text = redact_secrets(text)
        else:
            text = redact_secrets(text)
    return {**_serialize_evidence(ev), "is_binary": False, "sanitized": sanitize, "preview_text": text[:20000]}


@router.get("/{evidence_id}/export")
def export_evidence(
    evidence_id: str,
    sanitize: bool = True,
    ctx: WorkspaceContext = Depends(require_workspace_permission("evidence:read")),
    db: Session = Depends(get_db),
):
    ev = db.scalar(
        select(Evidence).where(
            Evidence.id == evidence_id, Evidence.workspace_id == ctx.workspace.id, Evidence.deleted_at.is_(None)
        )
    )
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence not found")

    path = ensure_safe_storage_path(get_settings().evidence_dir, ev.storage_key)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Evidence file missing on disk")
    raw = path.read_bytes()

    if sanitize and not ev.content_type.startswith("image/"):
        text = raw.decode("utf-8", errors="replace")
        raw = redact_secrets(text).encode("utf-8")

    record_audit_event(
        db,
        action="evidence.export",
        resource_type="evidence",
        resource_id=ev.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"sanitized": sanitize},
    )
    db.commit()
    return Response(
        content=raw,
        media_type=ev.content_type,
        headers={"Content-Disposition": f'attachment; filename="{ev.file_name}"'},
    )


@router.delete("/{evidence_id}")
def delete_evidence(
    evidence_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("evidence:write")),
    db: Session = Depends(get_db),
):
    ev = db.scalar(
        select(Evidence).where(
            Evidence.id == evidence_id, Evidence.workspace_id == ctx.workspace.id, Evidence.deleted_at.is_(None)
        )
    )
    if ev is None:
        raise HTTPException(status_code=404, detail="Evidence not found")
    ev.deleted_at = utcnow()
    db.commit()
    return {"deleted": True, "id": ev.id}
