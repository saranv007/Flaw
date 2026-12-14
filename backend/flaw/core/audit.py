from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from flaw.core.security import redact_secrets
from flaw.models.management import AuditEvent, Notification


def record_audit_event(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: str = "",
    workspace_id: str | None = None,
    actor_user_id: str | None = None,
    decision: str = "ALLOW",
    ip_address: str = "",
    user_agent: str = "",
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    event = AuditEvent(
        workspace_id=workspace_id,
        actor_user_id=actor_user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        decision=decision,
        ip_address=ip_address[:64],
        user_agent=user_agent[:300],
        details_json=redact_secrets(details or {}),
    )
    db.add(event)
    db.flush()
    return event


def emit_notification(
    db: Session,
    *,
    workspace_id: str,
    user_id: str,
    title: str,
    message: str,
    category: str = "system",
    severity: str = "info",
    link_path: str = "",
) -> Notification:
    notif = Notification(
        workspace_id=workspace_id,
        user_id=user_id,
        category=category,
        severity=severity,
        title=title[:200],
        message=message,
        link_path=link_path[:300],
        is_read=False,
    )
    db.add(notif)
    db.flush()
    return notif
