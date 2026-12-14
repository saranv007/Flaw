from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable

import jwt
from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.requests import HTTPConnection

from flaw.config import get_settings
from flaw.core.rbac import get_membership_and_permissions
from flaw.core.security import decode_token, ensure_utc, hash_token, utcnow
from flaw.database import get_db
from flaw.models.auth import ApiToken, User, Workspace


class InMemoryRateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit_rpm: int) -> None:
        now = time.monotonic()
        window_start = now - 60.0
        bucket = self._hits[key]
        while bucket and bucket[0] < window_start:
            bucket.popleft()
        if len(bucket) >= limit_rpm:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Slow down requests.",
            )
        bucket.append(now)


rate_limiter = InMemoryRateLimiter()


@dataclass
class WorkspaceContext:
    user: User
    workspace: Workspace
    role_name: str
    permissions: set[str]
    ip_address: str
    user_agent: str


def enforce_rate_limit(conn: HTTPConnection) -> None:
    settings = get_settings()
    client_ip = conn.client.host if conn.client else "unknown"
    rate_limiter.check(f"ip:{client_ip}", settings.default_rate_limit_rpm)


def get_current_user(
    authorization: str | None = Header(default=None),
    x_api_token: str | None = Header(default=None, alias="X-FLAW-Token"),
    db: Session = Depends(get_db),
) -> User:
    raw_token = x_api_token
    if not raw_token and authorization:
        parts = authorization.split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            raw_token = parts[1].strip()

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
        )

    if raw_token.startswith("flaw_"):
        token_hash = hash_token(raw_token)
        api_token = db.scalar(
            select(ApiToken).where(
                ApiToken.token_hash == token_hash,
                ApiToken.revoked_at.is_(None),
            )
        )
        if api_token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked API token",
            )
        exp_dt = ensure_utc(api_token.expires_at)
        if exp_dt and exp_dt < utcnow():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="API token has expired",
            )
        user = db.get(User, api_token.user_id)
        if user is None or not user.is_active or user.deleted_at is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Account disabled or deleted",
            )
        api_token.last_used_at = utcnow()
        db.commit()
        return user

    try:
        payload = decode_token(raw_token, expected_type="access")
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid authentication token: {exc}",
        ) from exc

    user = db.get(User, payload.get("sub"))
    if user is None or not user.is_active or user.deleted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )
    return user


def require_workspace_permission(required_permission: str) -> Callable[..., WorkspaceContext]:
    def _dependency(
        workspace_id: str,
        request: Request,
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ) -> WorkspaceContext:
        workspace = db.scalar(
            select(Workspace).where(
                Workspace.id == workspace_id,
                Workspace.deleted_at.is_(None),
            )
        )
        if workspace is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Workspace not found")

        membership, perms = get_membership_and_permissions(db, current_user.id, workspace.id)
        if membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You are not an active member of this workspace",
            )
        if required_permission not in perms and not current_user.is_superuser:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing required permission: {required_permission}",
            )

        client_ip = request.client.host if request.client else ""
        user_agent = request.headers.get("user-agent", "")
        return WorkspaceContext(
            user=current_user,
            workspace=workspace,
            role_name=membership.role.name,
            permissions=perms,
            ip_address=client_ip,
            user_agent=user_agent,
        )

    return _dependency
