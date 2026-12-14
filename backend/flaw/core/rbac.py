from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.models.auth import Permission, Role, RolePermission, WorkspaceMember

DEFAULT_PERMISSIONS: dict[str, str] = {
    "workspace:read": "View workspace details, projects, and activity",
    "workspace:manage": "Manage workspace settings, members, and roles",
    "program:read": "View bug bounty programs, policies, and scope",
    "program:write": "Register programs, sync policies, and edit scope entries",
    "scope:evaluate": "Consult Scope Guardian for authorization decisions",
    "scope:approve": "Approve or reject sensitive operations and active scans",
    "tool:run_passive": "Run passive reconnaissance adapters inside authorized scope",
    "tool:run_active": "Run active/intrusive tools with Scope Guardian approval",
    "workflow:read": "View workflows, templates, and execution history",
    "workflow:write": "Create, edit, publish, and schedule workflows",
    "workflow:execute": "Trigger, pause, and cancel workflow executions",
    "finding:read": "View findings, fingerprints, and correlation records",
    "finding:write": "Create, triage, classify, and verify findings",
    "evidence:read": "View and export sanitized evidence artifacts",
    "evidence:write": "Upload and link evidence artifacts",
    "report:write": "Generate and edit vulnerability reports",
    "report:submit_confirm": "Confirm final human submission of reports",
    "ai:use": "Execute advisory AI research analysts",
    "ai:configure": "Configure model providers and agent prompts",
    "credential:manage": "Store, rotate, and delete encrypted credentials",
    "audit:read": "Inspect workspace audit logs and policy decisions",
}

DEFAULT_ROLES: dict[str, tuple[str, list[str]]] = {
    "owner": (
        "Workspace owner with full administrative, security approval, and billing control",
        list(DEFAULT_PERMISSIONS.keys()),
    ),
    "admin": (
        "Workspace administrator with full operational and approval privileges",
        list(DEFAULT_PERMISSIONS.keys()),
    ),
    "researcher": (
        "Security researcher able to manage programs, run authorized tools/workflows, and write findings",
        [
            "workspace:read",
            "program:read",
            "program:write",
            "scope:evaluate",
            "tool:run_passive",
            "tool:run_active",
            "workflow:read",
            "workflow:write",
            "workflow:execute",
            "finding:read",
            "finding:write",
            "evidence:read",
            "evidence:write",
            "report:write",
            "ai:use",
            "audit:read",
        ],
    ),
    "reviewer": (
        "Lead triage & AppSec reviewer able to approve sensitive ops and confirm submissions",
        [
            "workspace:read",
            "program:read",
            "scope:evaluate",
            "scope:approve",
            "workflow:read",
            "finding:read",
            "finding:write",
            "evidence:read",
            "report:write",
            "report:submit_confirm",
            "ai:use",
            "audit:read",
        ],
    ),
    "viewer": (
        "Read-only observer across workspace resources",
        [
            "workspace:read",
            "program:read",
            "scope:evaluate",
            "workflow:read",
            "finding:read",
            "evidence:read",
            "audit:read",
        ],
    ),
}


def ensure_default_rbac(db: Session) -> dict[str, Role]:
    """Idempotently seed system roles and permissions."""
    existing_perms = {
        p.code: p for p in db.scalars(select(Permission)).all()
    }
    for code, desc in DEFAULT_PERMISSIONS.items():
        if code not in existing_perms:
            perm = Permission(code=code, description=desc)
            db.add(perm)
            db.flush()
            existing_perms[code] = perm

    existing_roles = {r.name: r for r in db.scalars(select(Role)).all()}
    for role_name, (desc, perm_codes) in DEFAULT_ROLES.items():
        role = existing_roles.get(role_name)
        if role is None:
            role = Role(name=role_name, description=desc, is_system=True)
            db.add(role)
            db.flush()
            existing_roles[role_name] = role

        current_perm_ids = {
            rp.permission_id
            for rp in db.scalars(
                select(RolePermission).where(RolePermission.role_id == role.id)
            ).all()
        }
        for code in perm_codes:
            perm = existing_perms[code]
            if perm.id not in current_perm_ids:
                db.add(RolePermission(role_id=role.id, permission_id=perm.id))

    db.flush()
    return existing_roles


def get_membership_and_permissions(
    db: Session, user_id: str, workspace_id: str
) -> tuple[WorkspaceMember | None, set[str]]:
    stmt = select(WorkspaceMember).where(
        WorkspaceMember.workspace_id == workspace_id,
        WorkspaceMember.user_id == user_id,
        WorkspaceMember.status == "active",
    )
    membership = db.scalar(stmt)
    if membership is None:
        return None, set()

    role_perms = db.scalars(
        select(Permission.code)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .where(RolePermission.role_id == membership.role_id)
    ).all()
    return membership, set(role_perms)
