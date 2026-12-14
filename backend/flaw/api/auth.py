from __future__ import annotations

import re
import secrets
from datetime import timedelta

import httpx
import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from flaw.api.deps import get_current_user
from flaw.config import get_settings
from flaw.core.audit import record_audit_event
from flaw.core.rbac import ensure_default_rbac
from flaw.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_api_token,
    hash_password,
    utcnow,
    verify_password,
)
from flaw.database import get_db
from flaw.models.ai import AiAgent, ModelProvider
from flaw.models.auth import ApiToken, Organization, User, Workspace, WorkspaceMember

router = APIRouter(prefix="/auth", tags=["auth"])

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SLUG_RE = re.compile(r"[^a-z0-9-]+")

DEFAULT_AGENTS_SPEC = [
    (
        "program_analyst",
        "Program Analyst",
        "Policy parsing & scope rule extraction",
        "Understands bug bounty program rules, extracts scope restrictions, and summarizes policy diffs.",
        "You are FLAW Program Analyst. Extract in-scope assets, out-of-scope exclusions, testing restrictions, rate limits, and severity rules strictly from the provided policy text. Never invent scope permissions.",
        True,
    ),
    (
        "recon_analyst",
        "Recon Analyst",
        "Authorized asset intelligence & gap detection",
        "Organizes authorized asset intelligence, correlates discoveries, and identifies missing inventory.",
        "You are FLAW Recon Analyst. Correlate passive and authorized asset records, highlight unverified subdomains or exposed services, and propose safe passive follow-ups.",
        True,
    ),
    (
        "vulnerability_research_analyst",
        "Vulnerability Research Analyst",
        "Root-cause & hypothesis analysis",
        "Assists with root-cause analysis, explains vulnerability classes, and suggests safe verification approaches.",
        "You are FLAW Vulnerability Research Analyst. Analyze observations for XSS, SQLi, SSRF, IDOR/BOLA, auth/authz flaws, CSRF, race conditions, and business logic weaknesses. Provide safe, non-destructive verification hypotheses only.",
        True,
    ),
    (
        "evidence_analyst",
        "Evidence Analyst",
        "Reproduction & artifact completeness",
        "Checks evidence completeness, detects missing reproduction details, and organizes logs/requests.",
        "You are FLAW Evidence Analyst. Audit finding reproduction steps, HTTP request/response logs, screenshots, and SHA-256 artifacts for completeness and sensitive data leaks.",
        False,
    ),
    (
        "duplicate_analyst",
        "Duplicate Analyst",
        "Fingerprint & collision analysis",
        "Compares findings, identifies likely duplicate reports, and explains matching evidence.",
        "You are FLAW Duplicate Analyst. Compare finding fingerprints, endpoints, parameters, and root causes to advise researchers on potential duplicates without discarding findings automatically.",
        False,
    ),
    (
        "report_analyst",
        "Report Analyst",
        "Structured disclosure drafting",
        "Creates structured vulnerability reports, checks clarity and reproducibility, and identifies missing sections.",
        "You are FLAW Report Analyst. Draft clear, reproducible, severity-accurate vulnerability disclosure reports with preconditions, steps, impact, and remediation. Never submit autonomously.",
        True,
    ),
    (
        "workflow_analyst",
        "Workflow Analyst",
        "Research plan to DAG workflow translation",
        "Converts user-approved research plans into FLAW workflows, recommends integrations, and checks dependencies.",
        "You are FLAW Workflow Analyst. Map approved security research plans into deterministic FLAW Workflow Studio nodes, checking tool installation status and Scope Guardian gates.",
        True,
    ),
    (
        "security_policy_analyst",
        "Security Policy Analyst",
        "Advisory policy & risk pre-check",
        "Evaluates planned operations against stored authorization policies and blocks incomplete specs.",
        "You are FLAW Security Policy Analyst. Flag missing authorization dates, ambiguous wildcard rules, prohibited methods, or unsafe active checks. Note: final enforcement belongs exclusively to deterministic Scope Guardian.",
        True,
    ),
]


def seed_workspace_defaults(db: Session, workspace_id: str) -> None:
    provider = db.scalar(
        select(ModelProvider).where(
            ModelProvider.workspace_id == workspace_id,
            ModelProvider.provider_type == "local_policy_analyzer",
        )
    )
    if provider is None:
        provider = ModelProvider(
            workspace_id=workspace_id,
            name="FLAW Deterministic Advisory Engine",
            provider_type="local_policy_analyzer",
            base_url="internal://flaw-advisory",
            default_model="flaw-rule-reasoner-v1",
            is_enabled=True,
            is_default=True,
            config_json={"requires_api_key": False, "offline_capable": True},
        )
        db.add(provider)
        db.flush()

    existing_keys = {
        a.agent_key
        for a in db.scalars(select(AiAgent).where(AiAgent.workspace_id == workspace_id)).all()
    }
    for key, name, specialty, desc, prompt, requires_approval in DEFAULT_AGENTS_SPEC:
        if key not in existing_keys:
            db.add(
                AiAgent(
                    workspace_id=workspace_id,
                    agent_key=key,
                    name=name,
                    specialty=specialty,
                    description=desc,
                    system_prompt=prompt,
                    model_provider_id=provider.id,
                    model_name=provider.default_model,
                    temperature=0.1,
                    requires_human_approval=requires_approval,
                    is_enabled=True,
                )
            )
    db.flush()


class RegisterRequest(BaseModel):
    email: str
    username: str = Field(min_length=3, max_length=60)
    full_name: str = Field(default="", max_length=160)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        val = v.strip().lower()
        if not EMAIL_RE.match(val):
            raise ValueError("Invalid email address")
        return val

    @field_validator("username")
    @classmethod
    def check_username(cls, v: str) -> str:
        val = v.strip().lower()
        if not re.match(r"^[a-z0-9][a-z0-9_-]{2,59}$", val):
            raise ValueError("Username must be alphanumeric with optional '-' or '_' (3-60 chars)")
        return val


class LoginRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=320)
    password: str = Field(min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: str


class CreateApiTokenRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    workspace_id: str | None = None
    scopes: list[str] = Field(default_factory=lambda: ["workspace:read"])
    expires_days: int = Field(default=90, ge=1, le=365)


class OAuthCallbackRequest(BaseModel):
    code: str = Field(min_length=1)
    state: str = Field(min_length=1)


def _slugify(value: str) -> str:
    cleaned = SLUG_RE.sub("-", value.lower()).strip("-")
    return cleaned or f"ws-{secrets.token_hex(4)}"


def _serialize_auth_response(db: Session, user: User) -> dict:
    access = create_access_token(user.id, user.email)
    refresh = create_refresh_token(user.id)
    memberships = db.scalars(
        select(WorkspaceMember).where(
            WorkspaceMember.user_id == user.id,
            WorkspaceMember.status == "active",
        )
    ).all()
    workspaces = []
    for m in memberships:
        ws = db.get(Workspace, m.workspace_id)
        if ws and ws.deleted_at is None:
            workspaces.append(
                {
                    "id": ws.id,
                    "name": ws.name,
                    "slug": ws.slug,
                    "workspace_type": ws.workspace_type,
                    "role": m.role.name,
                }
            )
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "bearer",
        "user": {
            "id": user.id,
            "email": user.email,
            "username": user.username,
            "full_name": user.full_name,
            "auth_provider": user.auth_provider,
            "is_superuser": user.is_superuser,
        },
        "workspaces": workspaces,
    }


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    existing = db.scalar(
        select(User).where(or_(User.email == payload.email, User.username == payload.username))
    )
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email or username already registered",
        )

    roles = ensure_default_rbac(db)
    user = User(
        email=payload.email,
        username=payload.username,
        full_name=payload.full_name or payload.username,
        password_hash=hash_password(payload.password),
        auth_provider="local",
        is_active=True,
        last_login_at=utcnow(),
    )
    db.add(user)
    db.flush()

    org = Organization(
        name=f"{user.username} Research",
        slug=f"{_slugify(user.username)}-org-{secrets.token_hex(2)}",
        description="Default researcher organization",
        owner_id=user.id,
    )
    db.add(org)
    db.flush()

    ws = Workspace(
        organization_id=org.id,
        name=f"{user.username} Personal Workspace",
        slug=f"{_slugify(user.username)}-ws-{secrets.token_hex(2)}",
        workspace_type="personal",
        description="Primary isolated security research workspace",
        created_by=user.id,
    )
    db.add(ws)
    db.flush()

    db.add(
        WorkspaceMember(
            workspace_id=ws.id,
            user_id=user.id,
            role_id=roles["owner"].id,
            status="active",
        )
    )
    seed_workspace_defaults(db, ws.id)

    record_audit_event(
        db,
        action="auth.register",
        resource_type="user",
        resource_id=user.id,
        workspace_id=ws.id,
        actor_user_id=user.id,
        ip_address=request.client.host if request.client else "",
        user_agent=request.headers.get("user-agent", ""),
        details={"email": user.email, "username": user.username},
    )
    db.commit()
    return _serialize_auth_response(db, user)


@router.post("/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    ident = payload.identifier.strip().lower()
    user = db.scalar(
        select(User).where(
            or_(User.email == ident, User.username == ident),
            User.deleted_at.is_(None),
        )
    )
    if user is None or not verify_password(payload.password, user.password_hash or ""):
        record_audit_event(
            db,
            action="auth.login_failed",
            resource_type="user",
            resource_id=ident,
            decision="DENY",
            ip_address=request.client.host if request.client else "",
            user_agent=request.headers.get("user-agent", ""),
            details={"identifier": ident},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account disabled")

    user.last_login_at = utcnow()
    record_audit_event(
        db,
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        ip_address=request.client.host if request.client else "",
        user_agent=request.headers.get("user-agent", ""),
    )
    db.commit()
    return _serialize_auth_response(db, user)


@router.post("/refresh")
def refresh_tokens(payload: RefreshRequest, db: Session = Depends(get_db)):
    try:
        claims = decode_token(payload.refresh_token, expected_type="refresh")
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid refresh token: {exc}",
        ) from exc

    user = db.get(User, claims.get("sub"))
    if user is None or not user.is_active or user.deleted_at is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid user")

    return _serialize_auth_response(db, user)


@router.get("/me")
def me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return {
        "user": {
            "id": current_user.id,
            "email": current_user.email,
            "username": current_user.username,
            "full_name": current_user.full_name,
            "auth_provider": current_user.auth_provider,
            "is_superuser": current_user.is_superuser,
        },
        "workspaces": _serialize_auth_response(db, current_user)["workspaces"],
    }


@router.get("/oauth/providers")
def oauth_providers():
    settings = get_settings()
    return {
        "providers": [
            {
                "id": "github",
                "name": "GitHub",
                "configured": bool(settings.github_client_id and settings.github_client_secret),
                "required_env": ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET"],
            },
            {
                "id": "google",
                "name": "Google",
                "configured": bool(settings.google_client_id and settings.google_client_secret),
                "required_env": ["GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET"],
            },
        ]
    }


@router.get("/oauth/{provider}/authorize")
def oauth_authorize(provider: str):
    settings = get_settings()
    state = secrets.token_urlsafe(24)
    if provider == "github":
        if not settings.github_client_id or not settings.github_client_secret:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="GitHub OAuth is not configured on this server (set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET).",
            )
        redirect_uri = f"{settings.oauth_redirect_base}/api/v1/auth/oauth/github/callback"
        url = (
            "https://github.com/login/oauth/authorize"
            f"?client_id={settings.github_client_id}&redirect_uri={redirect_uri}&scope=read:user%20user:email&state={state}"
        )
        return {"authorization_url": url, "state": state}
    if provider == "google":
        if not settings.google_client_id or not settings.google_client_secret:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail="Google OAuth is not configured on this server (set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET).",
            )
        redirect_uri = f"{settings.oauth_redirect_base}/api/v1/auth/oauth/google/callback"
        url = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            f"?client_id={settings.google_client_id}&redirect_uri={redirect_uri}&response_type=code&scope=openid%20email%20profile&state={state}"
        )
        return {"authorization_url": url, "state": state}
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Unsupported OAuth provider")


@router.post("/oauth/{provider}/callback")
def oauth_callback(provider: str, payload: OAuthCallbackRequest, db: Session = Depends(get_db)):
    settings = get_settings()
    if provider == "github":
        if not settings.github_client_id or not settings.github_client_secret:
            raise HTTPException(status_code=501, detail="GitHub OAuth is not configured")
        resp = httpx.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": payload.code,
            },
            timeout=10.0,
        )
        resp.raise_for_status()
        access_tok = resp.json().get("access_token")
        if not access_tok:
            raise HTTPException(status_code=400, detail="GitHub OAuth token exchange failed")
        profile = httpx.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {access_tok}", "Accept": "application/json"},
            timeout=10.0,
        ).json()
        email = (profile.get("email") or f"{profile.get('login', 'ghuser')}@users.noreply.github.com").lower()
        subject = str(profile.get("id"))
        username = _slugify(profile.get("login", "ghuser"))
    elif provider == "google":
        if not settings.google_client_id or not settings.google_client_secret:
            raise HTTPException(status_code=501, detail="Google OAuth is not configured")
        resp = httpx.post(
            "https://oauth2.googleapis.com/token",
            data={
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret,
                "code": payload.code,
                "grant_type": "authorization_code",
                "redirect_uri": f"{settings.oauth_redirect_base}/api/v1/auth/oauth/google/callback",
            },
            timeout=10.0,
        )
        resp.raise_for_status()
        access_tok = resp.json().get("access_token")
        if not access_tok:
            raise HTTPException(status_code=400, detail="Google OAuth token exchange failed")
        profile = httpx.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": f"Bearer {access_tok}"},
            timeout=10.0,
        ).json()
        email = str(profile.get("email", "")).lower()
        subject = str(profile.get("sub", ""))
        username = _slugify(email.split("@")[0] or "googleuser")
    else:
        raise HTTPException(status_code=404, detail="Unsupported OAuth provider")

    user = db.scalar(select(User).where(User.email == email, User.deleted_at.is_(None)))
    if user is None:
        roles = ensure_default_rbac(db)
        user = User(
            email=email,
            username=f"{username}-{secrets.token_hex(2)}",
            full_name=profile.get("name") or username,
            auth_provider=provider,
            provider_subject=subject,
            is_active=True,
            last_login_at=utcnow(),
        )
        db.add(user)
        db.flush()
        ws = Workspace(
            name=f"{user.username} Personal Workspace",
            slug=f"{_slugify(user.username)}-ws-{secrets.token_hex(2)}",
            workspace_type="personal",
            created_by=user.id,
        )
        db.add(ws)
        db.flush()
        db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role_id=roles["owner"].id))
        seed_workspace_defaults(db, ws.id)
    else:
        user.last_login_at = utcnow()
    db.commit()
    return _serialize_auth_response(db, user)


@router.get("/tokens")
def list_api_tokens(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    tokens = db.scalars(
        select(ApiToken)
        .where(ApiToken.user_id == current_user.id)
        .order_by(ApiToken.created_at.desc())
    ).all()
    return {
        "items": [
            {
                "id": t.id,
                "name": t.name,
                "token_prefix": t.token_prefix,
                "workspace_id": t.workspace_id,
                "scopes": t.scopes_json,
                "expires_at": t.expires_at.isoformat() if t.expires_at else None,
                "last_used_at": t.last_used_at.isoformat() if t.last_used_at else None,
                "revoked_at": t.revoked_at.isoformat() if t.revoked_at else None,
                "created_at": t.created_at.isoformat(),
            }
            for t in tokens
        ]
    }


@router.post("/tokens", status_code=status.HTTP_201_CREATED)
def create_api_token(
    payload: CreateApiTokenRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    raw, prefix, digest = generate_api_token()
    tok = ApiToken(
        user_id=current_user.id,
        workspace_id=payload.workspace_id,
        name=payload.name,
        token_prefix=prefix,
        token_hash=digest,
        scopes_json=payload.scopes,
        expires_at=utcnow() + timedelta(days=payload.expires_days),
    )
    db.add(tok)
    record_audit_event(
        db,
        action="auth.api_token.create",
        resource_type="api_token",
        resource_id=tok.id,
        workspace_id=payload.workspace_id,
        actor_user_id=current_user.id,
        ip_address=request.client.host if request.client else "",
        details={"name": payload.name, "prefix": prefix},
    )
    db.commit()
    return {
        "id": tok.id,
        "name": tok.name,
        "token_prefix": prefix,
        "raw_token": raw,
        "expires_at": tok.expires_at.isoformat() if tok.expires_at else None,
        "notice": "Copy raw_token now; it will never be displayed again.",
    }


@router.delete("/tokens/{token_id}")
def revoke_api_token(
    token_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    tok = db.scalar(
        select(ApiToken).where(ApiToken.id == token_id, ApiToken.user_id == current_user.id)
    )
    if tok is None:
        raise HTTPException(status_code=404, detail="API token not found")
    tok.revoked_at = utcnow()
    db.commit()
    return {"status": "revoked", "id": tok.id}
