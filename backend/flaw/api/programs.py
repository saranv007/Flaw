from __future__ import annotations

import difflib
import hashlib
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.adapters.registry import tool_registry
from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.core.asset_ingestor import upsert_graph_node
from flaw.core.audit import emit_notification, record_audit_event
from flaw.core.security import decrypt_secret, utcnow
from flaw.database import get_db
from flaw.models.bounty import PolicyVersion, Program, ProgramPolicy, Project, ScopeEntry
from flaw.models.intelligence import ResearchNote
from flaw.models.tools import Credential

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["programs"])


class ScopeEntryInput(BaseModel):
    asset_type: Literal["domain", "wildcard", "cidr", "ip", "url", "repo", "api"]
    identifier: str = Field(min_length=1, max_length=512)
    is_in_scope: bool = True
    eligible_for_bounty: bool = True
    max_severity: Literal["info", "low", "medium", "high", "critical"] = "critical"
    allowed_methods: list[str] = Field(default_factory=lambda: ["GET", "HEAD", "OPTIONS"])
    allowed_ports: list[int] = Field(default_factory=lambda: [80, 443])
    allowed_paths: list[str] = Field(default_factory=list)
    excluded_paths: list[str] = Field(default_factory=list)
    instructions: str = ""


class CreateProgramRequest(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    handle: str = Field(min_length=2, max_length=160)
    project_id: str | None = None
    platform: Literal["manual", "hackerone", "private"] = "manual"
    url: str = ""
    state: Literal["active", "paused", "archived"] = "active"
    offers_bounties: bool = True
    reward_min: float | None = Field(default=None, ge=0)
    reward_max: float | None = Field(default=None, ge=0)
    currency: str = "USD"
    severity_guidelines: dict = Field(default_factory=dict)
    restrictions: dict = Field(default_factory=dict)
    policy_markdown: str = ""
    require_approval_for_active: bool = True
    max_rate_rpm: int = Field(default=30, ge=1, le=600)
    max_concurrency: int = Field(default=2, ge=1, le=20)
    allow_redirects: bool = False
    expires_at: datetime | None = None
    allowed_tools: list[str] = Field(default_factory=list)
    blocked_tools: list[str] = Field(default_factory=list)
    scope_entries: list[ScopeEntryInput] = Field(default_factory=list)


class UpdatePolicyRequest(BaseModel):
    policy_markdown: str = ""
    require_approval_for_active: bool | None = None
    max_rate_rpm: int | None = Field(default=None, ge=1, le=600)
    max_concurrency: int | None = Field(default=None, ge=1, le=20)
    allow_redirects: bool | None = None
    dns_resolution_required: bool | None = None
    expires_at: datetime | None = None
    allowed_time_window: dict | None = None
    allowed_tools: list[str] | None = None
    blocked_tools: list[str] | None = None


class HackerOneSyncRequest(BaseModel):
    credential_id: str
    handle: str | None = None


class CreateNoteRequest(BaseModel):
    title: str = Field(min_length=1, max_length=220)
    content_markdown: str = ""
    program_id: str | None = None
    project_id: str | None = None
    finding_id: str | None = None
    tags: list[str] = Field(default_factory=list)


class UpdateNoteRequest(BaseModel):
    title: str | None = None
    content_markdown: str | None = None
    tags: list[str] | None = None


def _hash_policy(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _serialize_program(db: Session, prog: Program) -> dict:
    policy = db.scalar(select(ProgramPolicy).where(ProgramPolicy.program_id == prog.id))
    versions = (
        db.scalars(
            select(PolicyVersion)
            .where(PolicyVersion.policy_id == policy.id)
            .order_by(PolicyVersion.version_number.desc())
        ).all()
        if policy
        else []
    )
    scope = db.scalars(
        select(ScopeEntry).where(ScopeEntry.program_id == prog.id).order_by(ScopeEntry.is_in_scope.desc())
    ).all()
    return {
        "id": prog.id,
        "project_id": prog.project_id,
        "name": prog.name,
        "handle": prog.handle,
        "platform": prog.platform,
        "url": prog.url,
        "state": prog.state,
        "offers_bounties": prog.offers_bounties,
        "reward_min": prog.reward_min,
        "reward_max": prog.reward_max,
        "currency": prog.currency,
        "severity_guidelines": prog.severity_guidelines_json,
        "restrictions": prog.restrictions_json,
        "policy_hash": prog.policy_hash,
        "last_synced_at": prog.last_synced_at.isoformat() if prog.last_synced_at else None,
        "created_at": prog.created_at.isoformat(),
        "policy": (
            {
                "id": policy.id,
                "active_version_id": policy.active_version_id,
                "default_decision": policy.default_decision,
                "require_approval_for_active": policy.require_approval_for_active,
                "max_rate_rpm": policy.max_rate_rpm,
                "max_concurrency": policy.max_concurrency,
                "allow_redirects": policy.allow_redirects,
                "dns_resolution_required": policy.dns_resolution_required,
                "allowed_time_window": policy.allowed_time_window_json,
                "allowed_tools": policy.allowed_tools_json,
                "blocked_tools": policy.blocked_tools_json,
                "expires_at": policy.expires_at.isoformat() if policy.expires_at else None,
                "versions": [
                    {
                        "id": v.id,
                        "version_number": v.version_number,
                        "policy_markdown": v.policy_markdown,
                        "diff_summary": v.diff_summary,
                        "checksum": v.checksum,
                        "created_at": v.created_at.isoformat(),
                    }
                    for v in versions
                ],
            }
            if policy
            else None
        ),
        "scope_entries": [
            {
                "id": s.id,
                "asset_type": s.asset_type,
                "identifier": s.identifier,
                "is_in_scope": s.is_in_scope,
                "eligible_for_bounty": s.eligible_for_bounty,
                "max_severity": s.max_severity,
                "allowed_methods": s.allowed_methods_json,
                "allowed_ports": s.allowed_ports_json,
                "allowed_paths": s.allowed_paths_json,
                "excluded_paths": s.excluded_paths_json,
                "instructions": s.instructions,
            }
            for s in scope
        ],
    }


@router.get("/programs")
def list_programs(
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:read")),
    db: Session = Depends(get_db),
):
    progs = db.scalars(
        select(Program)
        .where(Program.workspace_id == ctx.workspace.id, Program.deleted_at.is_(None))
        .order_by(Program.created_at.desc())
    ).all()
    return {"items": [_serialize_program(db, p) for p in progs]}


@router.post("/programs", status_code=status.HTTP_201_CREATED)
def create_program(
    payload: CreateProgramRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    if payload.project_id:
        proj = db.scalar(
            select(Project).where(
                Project.id == payload.project_id,
                Project.workspace_id == ctx.workspace.id,
                Project.deleted_at.is_(None),
            )
        )
        if proj is None:
            raise HTTPException(status_code=404, detail="Linked project not found")

    dup = db.scalar(
        select(Program).where(
            Program.workspace_id == ctx.workspace.id,
            Program.handle == payload.handle.strip().lower(),
            Program.deleted_at.is_(None),
        )
    )
    if dup is not None:
        raise HTTPException(status_code=409, detail="Program handle already exists in workspace")

    p_hash = _hash_policy(payload.policy_markdown)
    prog = Program(
        workspace_id=ctx.workspace.id,
        project_id=payload.project_id,
        platform=payload.platform,
        handle=payload.handle.strip().lower(),
        name=payload.name,
        url=payload.url,
        state=payload.state,
        offers_bounties=payload.offers_bounties,
        reward_min=payload.reward_min,
        reward_max=payload.reward_max,
        currency=payload.currency,
        severity_guidelines_json=payload.severity_guidelines,
        restrictions_json=payload.restrictions,
        policy_hash=p_hash,
        last_synced_at=utcnow(),
        created_by=ctx.user.id,
    )
    db.add(prog)
    db.flush()

    policy = ProgramPolicy(
        workspace_id=ctx.workspace.id,
        program_id=prog.id,
        default_decision="DENY",
        require_approval_for_active=payload.require_approval_for_active,
        max_rate_rpm=payload.max_rate_rpm,
        max_concurrency=payload.max_concurrency,
        allow_redirects=payload.allow_redirects,
        allowed_tools_json=payload.allowed_tools,
        blocked_tools_json=payload.blocked_tools,
        expires_at=payload.expires_at,
    )
    db.add(policy)
    db.flush()

    ver = PolicyVersion(
        workspace_id=ctx.workspace.id,
        policy_id=policy.id,
        version_number=1,
        policy_markdown=payload.policy_markdown,
        policy_snapshot_json={
            "max_rate_rpm": payload.max_rate_rpm,
            "max_concurrency": payload.max_concurrency,
            "require_approval_for_active": payload.require_approval_for_active,
        },
        diff_summary="Initial program policy version",
        checksum=p_hash,
        created_by=ctx.user.id,
    )
    db.add(ver)
    db.flush()
    policy.active_version_id = ver.id

    for s in payload.scope_entries:
        db.add(
            ScopeEntry(
                workspace_id=ctx.workspace.id,
                program_id=prog.id,
                asset_type=s.asset_type,
                identifier=s.identifier.strip(),
                is_in_scope=s.is_in_scope,
                eligible_for_bounty=s.eligible_for_bounty,
                max_severity=s.max_severity,
                allowed_methods_json=s.allowed_methods,
                allowed_ports_json=s.allowed_ports,
                allowed_paths_json=s.allowed_paths,
                excluded_paths_json=s.excluded_paths,
                instructions=s.instructions,
            )
        )

    upsert_graph_node(
        db,
        workspace_id=ctx.workspace.id,
        node_type="program",
        entity_id=prog.id,
        label=prog.name,
        properties={"handle": prog.handle, "platform": prog.platform},
    )

    record_audit_event(
        db,
        action="program.create",
        resource_type="program",
        resource_id=prog.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"handle": prog.handle, "scope_count": len(payload.scope_entries)},
    )
    db.commit()
    return _serialize_program(db, prog)


@router.get("/programs/{program_id}")
def get_program(
    program_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:read")),
    db: Session = Depends(get_db),
):
    prog = db.scalar(
        select(Program).where(
            Program.id == program_id,
            Program.workspace_id == ctx.workspace.id,
            Program.deleted_at.is_(None),
        )
    )
    if prog is None:
        raise HTTPException(status_code=404, detail="Program not found")
    return _serialize_program(db, prog)


@router.post("/programs/{program_id}/policy")
def update_program_policy(
    program_id: str,
    payload: UpdatePolicyRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    prog = db.scalar(
        select(Program).where(
            Program.id == program_id,
            Program.workspace_id == ctx.workspace.id,
            Program.deleted_at.is_(None),
        )
    )
    if prog is None:
        raise HTTPException(status_code=404, detail="Program not found")

    policy = db.scalar(select(ProgramPolicy).where(ProgramPolicy.program_id == prog.id))
    if policy is None:
        policy = ProgramPolicy(workspace_id=ctx.workspace.id, program_id=prog.id, default_decision="DENY")
        db.add(policy)
        db.flush()

    if payload.require_approval_for_active is not None:
        policy.require_approval_for_active = payload.require_approval_for_active
    if payload.max_rate_rpm is not None:
        policy.max_rate_rpm = payload.max_rate_rpm
    if payload.max_concurrency is not None:
        policy.max_concurrency = payload.max_concurrency
    if payload.allow_redirects is not None:
        policy.allow_redirects = payload.allow_redirects
    if payload.dns_resolution_required is not None:
        policy.dns_resolution_required = payload.dns_resolution_required
    if payload.expires_at is not None:
        policy.expires_at = payload.expires_at
    if payload.allowed_time_window is not None:
        policy.allowed_time_window_json = payload.allowed_time_window
    if payload.allowed_tools is not None:
        policy.allowed_tools_json = payload.allowed_tools
    if payload.blocked_tools is not None:
        policy.blocked_tools_json = payload.blocked_tools

    prev_ver = db.scalar(
        select(PolicyVersion)
        .where(PolicyVersion.policy_id == policy.id)
        .order_by(PolicyVersion.version_number.desc())
    )
    prev_text = prev_ver.policy_markdown if prev_ver else ""
    next_num = (prev_ver.version_number + 1) if prev_ver else 1
    diff_lines = list(
        difflib.unified_diff(
            prev_text.splitlines(),
            payload.policy_markdown.splitlines(),
            fromfile=f"v{next_num - 1}",
            tofile=f"v{next_num}",
            lineterm="",
        )
    )
    diff_summary = "\n".join(diff_lines[:80]) if diff_lines else "Policy parameters updated"
    checksum = _hash_policy(payload.policy_markdown)

    ver = PolicyVersion(
        workspace_id=ctx.workspace.id,
        policy_id=policy.id,
        version_number=next_num,
        policy_markdown=payload.policy_markdown,
        policy_snapshot_json={
            "max_rate_rpm": policy.max_rate_rpm,
            "max_concurrency": policy.max_concurrency,
            "require_approval_for_active": policy.require_approval_for_active,
        },
        diff_summary=diff_summary,
        checksum=checksum,
        created_by=ctx.user.id,
    )
    db.add(ver)
    db.flush()
    policy.active_version_id = ver.id

    changed = prog.policy_hash != checksum
    prog.policy_hash = checksum
    prog.last_synced_at = utcnow()
    if changed:
        emit_notification(
            db,
            workspace_id=ctx.workspace.id,
            user_id=ctx.user.id,
            title=f"Policy updated for {prog.name}",
            message=f"Policy version v{next_num} saved with detected policy diff.",
            category="program_monitoring",
            severity="warning",
            link_path="/programs",
        )
    record_audit_event(
        db,
        action="program.policy.update",
        resource_type="program_policy",
        resource_id=policy.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"version": next_num, "changed": changed},
    )
    db.commit()
    return _serialize_program(db, prog)


@router.post("/programs/{program_id}/scope", status_code=status.HTTP_201_CREATED)
def add_scope_entry(
    program_id: str,
    payload: ScopeEntryInput,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    prog = db.scalar(
        select(Program).where(
            Program.id == program_id,
            Program.workspace_id == ctx.workspace.id,
            Program.deleted_at.is_(None),
        )
    )
    if prog is None:
        raise HTTPException(status_code=404, detail="Program not found")

    entry = ScopeEntry(
        workspace_id=ctx.workspace.id,
        program_id=prog.id,
        asset_type=payload.asset_type,
        identifier=payload.identifier.strip(),
        is_in_scope=payload.is_in_scope,
        eligible_for_bounty=payload.eligible_for_bounty,
        max_severity=payload.max_severity,
        allowed_methods_json=payload.allowed_methods,
        allowed_ports_json=payload.allowed_ports,
        allowed_paths_json=payload.allowed_paths,
        excluded_paths_json=payload.excluded_paths,
        instructions=payload.instructions,
    )
    db.add(entry)
    record_audit_event(
        db,
        action="program.scope.add",
        resource_type="scope_entry",
        resource_id=entry.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"program_id": prog.id, "identifier": entry.identifier, "in_scope": entry.is_in_scope},
    )
    db.commit()
    return _serialize_program(db, prog)


@router.delete("/programs/{program_id}/scope/{entry_id}")
def delete_scope_entry(
    program_id: str,
    entry_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    entry = db.scalar(
        select(ScopeEntry).where(
            ScopeEntry.id == entry_id,
            ScopeEntry.program_id == program_id,
            ScopeEntry.workspace_id == ctx.workspace.id,
        )
    )
    if entry is None:
        raise HTTPException(status_code=404, detail="Scope entry not found")
    db.delete(entry)
    record_audit_event(
        db,
        action="program.scope.delete",
        resource_type="scope_entry",
        resource_id=entry_id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
    )
    db.commit()
    return {"deleted": True, "id": entry_id}


@router.post("/programs/sync/hackerone")
def sync_hackerone_programs(
    payload: HackerOneSyncRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    cred = db.scalar(
        select(Credential).where(
            Credential.id == payload.credential_id,
            Credential.workspace_id == ctx.workspace.id,
            Credential.provider == "hackerone",
            Credential.deleted_at.is_(None),
        )
    )
    if cred is None:
        raise HTTPException(status_code=404, detail="HackerOne credential not found in workspace")

    adapter = tool_registry.get("hackerone")
    creds = decrypt_secret(cred.encrypted_payload)
    op = "get_program" if payload.handle else "list_programs"
    res = adapter.execute(op, {"handle": payload.handle or ""}, credentials=creds)
    if not res.success:
        raise HTTPException(status_code=502, detail=res.error or res.summary)

    synced = []
    obs = res.normalized_observations[0] if res.normalized_observations else {}
    rows = [obs["data"]] if op == "get_program" and obs.get("data") else obs.get("data", [])
    for item in rows[:25]:
        attrs = item.get("attributes", {})
        handle = (attrs.get("handle") or item.get("id") or "").strip().lower()
        if not handle:
            continue
        existing = db.scalar(
            select(Program).where(
                Program.workspace_id == ctx.workspace.id,
                Program.handle == handle,
                Program.deleted_at.is_(None),
            )
        )
        policy_md = attrs.get("policy") or ""
        p_hash = _hash_policy(policy_md)
        if existing is None:
            prog = Program(
                workspace_id=ctx.workspace.id,
                platform="hackerone",
                handle=handle,
                name=attrs.get("name") or handle,
                url=f"https://hackerone.com/{handle}",
                state="active" if attrs.get("submission_state") == "open" else "paused",
                offers_bounties=bool(attrs.get("offers_bounties", True)),
                policy_hash=p_hash,
                last_synced_at=utcnow(),
                created_by=ctx.user.id,
            )
            db.add(prog)
            db.flush()
            pol = ProgramPolicy(workspace_id=ctx.workspace.id, program_id=prog.id, default_decision="DENY")
            db.add(pol)
            db.flush()
            ver = PolicyVersion(
                workspace_id=ctx.workspace.id,
                policy_id=pol.id,
                version_number=1,
                policy_markdown=policy_md,
                diff_summary="Synced from HackerOne API v1",
                checksum=p_hash,
                created_by=ctx.user.id,
            )
            db.add(ver)
            db.flush()
            pol.active_version_id = ver.id
            synced.append({"handle": handle, "action": "created"})
        else:
            existing.last_synced_at = utcnow()
            if existing.policy_hash != p_hash:
                existing.policy_hash = p_hash
                synced.append({"handle": handle, "action": "policy_updated"})
            else:
                synced.append({"handle": handle, "action": "unchanged"})

    record_audit_event(
        db,
        action="program.sync.hackerone",
        resource_type="program",
        resource_id=payload.handle or "all",
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"synced_count": len(synced)},
    )
    db.commit()
    return {"synced": synced}


@router.get("/notes")
def list_research_notes(
    program_id: str | None = None,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:read")),
    db: Session = Depends(get_db),
):
    stmt = select(ResearchNote).where(
        ResearchNote.workspace_id == ctx.workspace.id, ResearchNote.deleted_at.is_(None)
    )
    if program_id:
        stmt = stmt.where(ResearchNote.program_id == program_id)
    notes = db.scalars(stmt.order_by(ResearchNote.updated_at.desc())).all()
    return {
        "items": [
            {
                "id": n.id,
                "title": n.title,
                "content_markdown": n.content_markdown,
                "program_id": n.program_id,
                "project_id": n.project_id,
                "finding_id": n.finding_id,
                "tags": n.tags_json,
                "created_at": n.created_at.isoformat(),
                "updated_at": n.updated_at.isoformat(),
            }
            for n in notes
        ]
    }


@router.post("/notes", status_code=status.HTTP_201_CREATED)
def create_research_note(
    payload: CreateNoteRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    note = ResearchNote(
        workspace_id=ctx.workspace.id,
        program_id=payload.program_id,
        project_id=payload.project_id,
        finding_id=payload.finding_id,
        title=payload.title,
        content_markdown=payload.content_markdown,
        tags_json=payload.tags,
        created_by=ctx.user.id,
    )
    db.add(note)
    db.commit()
    return {
        "id": note.id,
        "title": note.title,
        "content_markdown": note.content_markdown,
        "program_id": note.program_id,
        "tags": note.tags_json,
        "created_at": note.created_at.isoformat(),
    }


@router.patch("/notes/{note_id}")
def update_research_note(
    note_id: str,
    payload: UpdateNoteRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    note = db.scalar(
        select(ResearchNote).where(
            ResearchNote.id == note_id,
            ResearchNote.workspace_id == ctx.workspace.id,
            ResearchNote.deleted_at.is_(None),
        )
    )
    if note is None:
        raise HTTPException(status_code=404, detail="Note not found")
    if payload.title is not None:
        note.title = payload.title
    if payload.content_markdown is not None:
        note.content_markdown = payload.content_markdown
    if payload.tags is not None:
        note.tags_json = payload.tags
    db.commit()
    return {"id": note.id, "title": note.title, "content_markdown": note.content_markdown, "tags": note.tags_json}
