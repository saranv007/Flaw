from __future__ import annotations

import re
import secrets
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from flaw.api.auth import seed_workspace_defaults
from flaw.api.deps import WorkspaceContext, get_current_user, require_workspace_permission
from flaw.core.audit import emit_notification, record_audit_event
from flaw.core.rbac import ensure_default_rbac
from flaw.database import get_db
from flaw.models.auth import Role, User, Workspace, WorkspaceMember
from flaw.models.bounty import Asset, Program, Project
from flaw.models.intelligence import ApprovalRequest, Evidence, Finding, ResearchMemory, ResearchNote
from flaw.models.management import AuditEvent, Notification, Report
from flaw.models.tools import ToolIntegration
from flaw.models.workflows import Workflow, WorkflowExecution

router = APIRouter(prefix="/workspaces", tags=["workspaces"])

SLUG_RE = re.compile(r"[^a-z0-9-]+")


def _slugify(value: str) -> str:
    cleaned = SLUG_RE.sub("-", value.lower()).strip("-")
    return cleaned or f"ws-{secrets.token_hex(3)}"


class CreateWorkspaceRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    workspace_type: Literal["personal", "team"] = "team"
    description: str = Field(default="", max_length=1000)


class UpdateWorkspaceRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=160)
    description: str | None = Field(default=None, max_length=1000)
    settings_json: dict | None = None


class AddMemberRequest(BaseModel):
    email: str
    role_name: Literal["admin", "researcher", "reviewer", "viewer"] = "researcher"


class UpdateMemberRoleRequest(BaseModel):
    role_name: Literal["owner", "admin", "researcher", "reviewer", "viewer"]


class CreateProjectRequest(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = Field(default="", max_length=4000)
    authorization_status: Literal["pending", "active", "suspended", "expired"] = "pending"
    authorized_from: datetime | None = None
    authorized_until: datetime | None = None


class UpdateProjectRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=180)
    description: str | None = None
    status: Literal["active", "paused", "archived"] | None = None
    authorization_status: Literal["pending", "active", "suspended", "expired"] | None = None
    authorized_from: datetime | None = None
    authorized_until: datetime | None = None


@router.get("")
def list_workspaces(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    memberships = db.scalars(
        select(WorkspaceMember).where(
            WorkspaceMember.user_id == current_user.id,
            WorkspaceMember.status == "active",
        )
    ).all()
    items = []
    for m in memberships:
        ws = db.get(Workspace, m.workspace_id)
        if ws and ws.deleted_at is None:
            items.append(
                {
                    "id": ws.id,
                    "name": ws.name,
                    "slug": ws.slug,
                    "workspace_type": ws.workspace_type,
                    "description": ws.description,
                    "role": m.role.name,
                    "settings": ws.settings_json,
                    "created_at": ws.created_at.isoformat(),
                }
            )
    return {"items": items}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_workspace(
    payload: CreateWorkspaceRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    roles = ensure_default_rbac(db)
    ws = Workspace(
        name=payload.name,
        slug=f"{_slugify(payload.name)}-{secrets.token_hex(2)}",
        workspace_type=payload.workspace_type,
        description=payload.description,
        created_by=current_user.id,
    )
    db.add(ws)
    db.flush()
    db.add(
        WorkspaceMember(
            workspace_id=ws.id,
            user_id=current_user.id,
            role_id=roles["owner"].id,
            status="active",
        )
    )
    seed_workspace_defaults(db, ws.id)
    record_audit_event(
        db,
        action="workspace.create",
        resource_type="workspace",
        resource_id=ws.id,
        workspace_id=ws.id,
        actor_user_id=current_user.id,
        details={"name": ws.name, "type": ws.workspace_type},
    )
    db.commit()
    return {
        "id": ws.id,
        "name": ws.name,
        "slug": ws.slug,
        "workspace_type": ws.workspace_type,
        "description": ws.description,
        "role": "owner",
    }


@router.get("/{workspace_id}")
def get_workspace(ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read"))):
    ws = ctx.workspace
    return {
        "id": ws.id,
        "name": ws.name,
        "slug": ws.slug,
        "workspace_type": ws.workspace_type,
        "description": ws.description,
        "settings": ws.settings_json,
        "role": ctx.role_name,
        "permissions": sorted(ctx.permissions),
        "created_at": ws.created_at.isoformat(),
    }


@router.patch("/{workspace_id}")
def update_workspace(
    payload: UpdateWorkspaceRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:manage")),
    db: Session = Depends(get_db),
):
    ws = ctx.workspace
    if payload.name is not None:
        ws.name = payload.name
    if payload.description is not None:
        ws.description = payload.description
    if payload.settings_json is not None:
        ws.settings_json = payload.settings_json
    record_audit_event(
        db,
        action="workspace.update",
        resource_type="workspace",
        resource_id=ws.id,
        workspace_id=ws.id,
        actor_user_id=ctx.user.id,
        ip_address=ctx.ip_address,
        details={"updated_fields": payload.model_dump(exclude_none=True)},
    )
    db.commit()
    return {
        "id": ws.id,
        "name": ws.name,
        "description": ws.description,
        "settings": ws.settings_json,
    }


@router.get("/{workspace_id}/overview")
def get_workspace_overview(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    ws_id = ctx.workspace.id
    projects_count = db.scalar(
        select(func.count(Project.id)).where(Project.workspace_id == ws_id, Project.deleted_at.is_(None))
    ) or 0
    programs_count = db.scalar(
        select(func.count(Program.id)).where(Program.workspace_id == ws_id, Program.deleted_at.is_(None))
    ) or 0
    assets_total = db.scalar(
        select(func.count(Asset.id)).where(Asset.workspace_id == ws_id, Asset.deleted_at.is_(None))
    ) or 0
    assets_in_scope = db.scalar(
        select(func.count(Asset.id)).where(
            Asset.workspace_id == ws_id, Asset.deleted_at.is_(None), Asset.in_scope.is_(True)
        )
    ) or 0
    workflows_count = db.scalar(
        select(func.count(Workflow.id)).where(Workflow.workspace_id == ws_id, Workflow.deleted_at.is_(None))
    ) or 0
    executions_total = db.scalar(
        select(func.count(WorkflowExecution.id)).where(WorkflowExecution.workspace_id == ws_id)
    ) or 0
    pending_approvals = db.scalar(
        select(func.count(ApprovalRequest.id)).where(
            ApprovalRequest.workspace_id == ws_id, ApprovalRequest.status == "pending"
        )
    ) or 0
    evidence_count = db.scalar(
        select(func.count(Evidence.id)).where(Evidence.workspace_id == ws_id, Evidence.deleted_at.is_(None))
    ) or 0
    reports_count = db.scalar(
        select(func.count(Report.id)).where(Report.workspace_id == ws_id, Report.deleted_at.is_(None))
    ) or 0

    findings = db.scalars(
        select(Finding).where(Finding.workspace_id == ws_id, Finding.deleted_at.is_(None))
    ).all()
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    status_counts: dict[str, int] = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        status_counts[f.status] = status_counts.get(f.status, 0) + 1

    tools = db.scalars(select(ToolIntegration)).all()
    tool_status = {"installed": 0, "available": 0, "requires_configuration": 0, "unavailable": 0}
    for t in tools:
        tool_status[t.status] = tool_status.get(t.status, 0) + 1

    recent_events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.workspace_id == ws_id)
        .order_by(AuditEvent.created_at.desc())
        .limit(12)
    ).all()
    recent_executions = db.scalars(
        select(WorkflowExecution)
        .where(WorkflowExecution.workspace_id == ws_id)
        .order_by(WorkflowExecution.created_at.desc())
        .limit(8)
    ).all()

    return {
        "workspace_id": ws_id,
        "workspace_name": ctx.workspace.name,
        "metrics": {
            "projects": projects_count,
            "programs": programs_count,
            "assets_total": assets_total,
            "assets_in_scope": assets_in_scope,
            "findings_total": len(findings),
            "findings_by_severity": severity_counts,
            "findings_by_status": status_counts,
            "workflows": workflows_count,
            "executions": executions_total,
            "pending_approvals": pending_approvals,
            "evidence_items": evidence_count,
            "reports": reports_count,
            "tool_catalogue": tool_status,
        },
        "recent_activity": [
            {
                "id": ev.id,
                "action": ev.action,
                "resource_type": ev.resource_type,
                "resource_id": ev.resource_id,
                "decision": ev.decision,
                "created_at": ev.created_at.isoformat(),
                "details": ev.details_json,
            }
            for ev in recent_events
        ],
        "recent_executions": [
            {
                "id": ex.id,
                "workflow_id": ex.workflow_id,
                "status": ex.status,
                "trigger_source": ex.trigger_source,
                "duration_ms": ex.duration_ms,
                "created_at": ex.created_at.isoformat(),
            }
            for ex in recent_executions
        ],
    }


@router.get("/{workspace_id}/members")
def list_members(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    members = db.scalars(
        select(WorkspaceMember).where(WorkspaceMember.workspace_id == ctx.workspace.id)
    ).all()
    return {
        "items": [
            {
                "id": m.id,
                "user_id": m.user_id,
                "email": m.user.email,
                "username": m.user.username,
                "full_name": m.user.full_name,
                "role": m.role.name,
                "status": m.status,
                "created_at": m.created_at.isoformat(),
            }
            for m in members
        ]
    }


@router.post("/{workspace_id}/members", status_code=status.HTTP_201_CREATED)
def add_member(
    payload: AddMemberRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:manage")),
    db: Session = Depends(get_db),
):
    ensure_default_rbac(db)
    target_user = db.scalar(
        select(User).where(User.email == payload.email.strip().lower(), User.deleted_at.is_(None))
    )
    if target_user is None:
        raise HTTPException(status_code=404, detail="User with that email does not exist")

    existing = db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == ctx.workspace.id,
            WorkspaceMember.user_id == target_user.id,
        )
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail="User is already a workspace member")

    role = db.scalar(select(Role).where(Role.name == payload.role_name))
    if role is None:
        raise HTTPException(status_code=400, detail="Unknown role")

    member = WorkspaceMember(
        workspace_id=ctx.workspace.id,
        user_id=target_user.id,
        role_id=role.id,
        status="active",
    )
    db.add(member)
    emit_notification(
        db,
        workspace_id=ctx.workspace.id,
        user_id=target_user.id,
        title="Added to FLAW workspace",
        message=f"You were added to {ctx.workspace.name} with role {role.name}.",
        category="workspace",
        link_path="/overview",
    )
    record_audit_event(
        db,
        action="workspace.member.add",
        resource_type="workspace_member",
        resource_id=target_user.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"email": target_user.email, "role": role.name},
    )
    db.commit()
    return {
        "id": member.id,
        "user_id": target_user.id,
        "email": target_user.email,
        "role": role.name,
        "status": member.status,
    }


@router.patch("/{workspace_id}/members/{member_id}")
def update_member_role(
    member_id: str,
    payload: UpdateMemberRoleRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:manage")),
    db: Session = Depends(get_db),
):
    member = db.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.id == member_id,
            WorkspaceMember.workspace_id == ctx.workspace.id,
        )
    )
    if member is None:
        raise HTTPException(status_code=404, detail="Workspace member not found")
    role = db.scalar(select(Role).where(Role.name == payload.role_name))
    if role is None:
        raise HTTPException(status_code=400, detail="Unknown role")
    member.role_id = role.id
    record_audit_event(
        db,
        action="workspace.member.role_update",
        resource_type="workspace_member",
        resource_id=member.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"new_role": role.name},
    )
    db.commit()
    return {"id": member.id, "role": role.name}


@router.get("/{workspace_id}/roles")
def list_roles(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    roles = db.scalars(select(Role).order_by(Role.name.asc())).all()
    return {
        "items": [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "permissions": sorted(rp.permission.code for rp in r.role_permissions),
            }
            for r in roles
        ]
    }


@router.get("/{workspace_id}/projects")
def list_projects(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    projects = db.scalars(
        select(Project)
        .where(Project.workspace_id == ctx.workspace.id, Project.deleted_at.is_(None))
        .order_by(Project.created_at.desc())
    ).all()
    return {
        "items": [
            {
                "id": p.id,
                "name": p.name,
                "slug": p.slug,
                "description": p.description,
                "status": p.status,
                "authorization_status": p.authorization_status,
                "authorized_from": p.authorized_from.isoformat() if p.authorized_from else None,
                "authorized_until": p.authorized_until.isoformat() if p.authorized_until else None,
                "created_at": p.created_at.isoformat(),
            }
            for p in projects
        ]
    }


@router.post("/{workspace_id}/projects", status_code=status.HTTP_201_CREATED)
def create_project(
    payload: CreateProjectRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    project = Project(
        workspace_id=ctx.workspace.id,
        name=payload.name,
        slug=f"{_slugify(payload.name)}-{secrets.token_hex(2)}",
        description=payload.description,
        authorization_status=payload.authorization_status,
        authorized_from=payload.authorized_from,
        authorized_until=payload.authorized_until,
        created_by=ctx.user.id,
    )
    db.add(project)
    record_audit_event(
        db,
        action="project.create",
        resource_type="project",
        resource_id=project.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"name": project.name, "authorization_status": project.authorization_status},
    )
    db.commit()
    return {
        "id": project.id,
        "name": project.name,
        "slug": project.slug,
        "description": project.description,
        "status": project.status,
        "authorization_status": project.authorization_status,
        "authorized_from": project.authorized_from.isoformat() if project.authorized_from else None,
        "authorized_until": project.authorized_until.isoformat() if project.authorized_until else None,
    }


@router.patch("/{workspace_id}/projects/{project_id}")
def update_project(
    project_id: str,
    payload: UpdateProjectRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:write")),
    db: Session = Depends(get_db),
):
    project = db.scalar(
        select(Project).where(
            Project.id == project_id,
            Project.workspace_id == ctx.workspace.id,
            Project.deleted_at.is_(None),
        )
    )
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    for field, val in payload.model_dump(exclude_none=True).items():
        setattr(project, field, val)
    record_audit_event(
        db,
        action="project.update",
        resource_type="project",
        resource_id=project.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details=payload.model_dump(exclude_none=True, mode="json"),
    )
    db.commit()
    return {
        "id": project.id,
        "name": project.name,
        "status": project.status,
        "authorization_status": project.authorization_status,
        "authorized_from": project.authorized_from.isoformat() if project.authorized_from else None,
        "authorized_until": project.authorized_until.isoformat() if project.authorized_until else None,
    }


@router.get("/{workspace_id}/activity")
def get_activity_feed(
    limit: int = Query(default=50, ge=1, le=200),
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    events = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.workspace_id == ctx.workspace.id)
        .order_by(AuditEvent.created_at.desc())
        .limit(limit)
    ).all()
    return {
        "items": [
            {
                "id": e.id,
                "action": e.action,
                "resource_type": e.resource_type,
                "resource_id": e.resource_id,
                "decision": e.decision,
                "actor_user_id": e.actor_user_id,
                "details": e.details_json,
                "created_at": e.created_at.isoformat(),
            }
            for e in events
        ]
    }


@router.get("/{workspace_id}/notifications")
def list_notifications(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    items = db.scalars(
        select(Notification)
        .where(
            Notification.workspace_id == ctx.workspace.id,
            Notification.user_id == ctx.user.id,
        )
        .order_by(Notification.created_at.desc())
        .limit(100)
    ).all()
    unread_count = sum(1 for n in items if not n.is_read)
    return {
        "unread_count": unread_count,
        "items": [
            {
                "id": n.id,
                "category": n.category,
                "severity": n.severity,
                "title": n.title,
                "message": n.message,
                "link_path": n.link_path,
                "is_read": n.is_read,
                "created_at": n.created_at.isoformat(),
            }
            for n in items
        ],
    }


@router.post("/{workspace_id}/notifications/{notification_id}/read")
def mark_notification_read(
    notification_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    notif = db.scalar(
        select(Notification).where(
            Notification.id == notification_id,
            Notification.workspace_id == ctx.workspace.id,
            Notification.user_id == ctx.user.id,
        )
    )
    if notif is None:
        raise HTTPException(status_code=404, detail="Notification not found")
    notif.is_read = True
    db.commit()
    return {"id": notif.id, "is_read": True}


@router.post("/{workspace_id}/notifications/read-all")
def mark_all_notifications_read(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    items = db.scalars(
        select(Notification).where(
            Notification.workspace_id == ctx.workspace.id,
            Notification.user_id == ctx.user.id,
            Notification.is_read.is_(False),
        )
    ).all()
    for n in items:
        n.is_read = True
    db.commit()
    return {"updated": len(items)}


@router.get("/{workspace_id}/search")
def global_search(
    q: str = Query(min_length=1, max_length=200),
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    pattern = f"%{q.strip()}%"
    ws_id = ctx.workspace.id

    programs = db.scalars(
        select(Program).where(
            Program.workspace_id == ws_id,
            Program.deleted_at.is_(None),
            or_(Program.name.ilike(pattern), Program.handle.ilike(pattern)),
        ).limit(8)
    ).all()
    assets = db.scalars(
        select(Asset).where(
            Asset.workspace_id == ws_id,
            Asset.deleted_at.is_(None),
            Asset.value.ilike(pattern),
        ).limit(10)
    ).all()
    findings = db.scalars(
        select(Finding).where(
            Finding.workspace_id == ws_id,
            Finding.deleted_at.is_(None),
            or_(Finding.title.ilike(pattern), Finding.vulnerability_type.ilike(pattern), Finding.affected_endpoint.ilike(pattern)),
        ).limit(10)
    ).all()
    notes = db.scalars(
        select(ResearchNote).where(
            ResearchNote.workspace_id == ws_id,
            ResearchNote.deleted_at.is_(None),
            or_(ResearchNote.title.ilike(pattern), ResearchNote.content_markdown.ilike(pattern)),
        ).limit(8)
    ).all()
    memories = db.scalars(
        select(ResearchMemory).where(
            ResearchMemory.workspace_id == ws_id,
            ResearchMemory.deleted_at.is_(None),
            or_(ResearchMemory.title.ilike(pattern), ResearchMemory.summary.ilike(pattern)),
        ).limit(8)
    ).all()
    workflows = db.scalars(
        select(Workflow).where(
            Workflow.workspace_id == ws_id,
            Workflow.deleted_at.is_(None),
            Workflow.name.ilike(pattern),
        ).limit(8)
    ).all()

    return {
        "query": q,
        "results": {
            "programs": [{"id": p.id, "label": p.name, "subtitle": p.handle, "route": "/programs"} for p in programs],
            "assets": [{"id": a.id, "label": a.value, "subtitle": a.asset_type, "route": "/assets"} for a in assets],
            "findings": [{"id": f.id, "label": f.title, "subtitle": f"{f.severity} · {f.status}", "route": "/findings"} for f in findings],
            "notes": [{"id": n.id, "label": n.title, "subtitle": "Research Note", "route": "/programs"} for n in notes],
            "memory": [{"id": m.id, "label": m.title, "subtitle": m.category, "route": "/memory"} for m in memories],
            "workflows": [{"id": w.id, "label": w.name, "subtitle": w.status, "route": "/studio"} for w in workflows],
        },
    }
