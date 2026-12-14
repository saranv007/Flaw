from __future__ import annotations

import jwt
from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from flaw.core.rbac import get_membership_and_permissions
from flaw.core.security import decode_token, ensure_utc, hash_token, utcnow
from flaw.core.ws_manager import ws_manager
from flaw.database import get_sessionmaker
from flaw.models.auth import ApiToken, User

router = APIRouter(tags=["websocket"])


@router.websocket("/ws/workspaces/{workspace_id}")
async def workspace_stream(websocket: WebSocket, workspace_id: str, token: str | None = None):
    if not token:
        await websocket.close(code=4401)
        return

    SessionLocal = get_sessionmaker()
    with SessionLocal() as db:
        user_id: str | None = None
        if token.startswith("flaw_"):
            tok = db.scalar(
                select(ApiToken).where(
                    ApiToken.token_hash == hash_token(token),
                    ApiToken.revoked_at.is_(None),
                )
            )
            exp_dt = ensure_utc(tok.expires_at) if tok else None
            if tok and (not exp_dt or exp_dt >= utcnow()):
                user_id = tok.user_id
        else:
            try:
                claims = decode_token(token, expected_type="access")
                user_id = claims.get("sub")
            except jwt.PyJWTError:
                user_id = None

        if not user_id:
            await websocket.close(code=4401)
            return

        user = db.get(User, user_id)
        if not user or not user.is_active or user.deleted_at is not None:
            await websocket.close(code=4401)
            return

        membership, _ = get_membership_and_permissions(db, user.id, workspace_id)
        if membership is None:
            await websocket.close(code=4403)
            return

    await ws_manager.connect(workspace_id, websocket)
    await websocket.send_json({"event": "connected", "workspace_id": workspace_id})
    try:
        while True:
            msg = await websocket.receive_text()
            if msg.strip().lower() == "ping":
                await websocket.send_json({"event": "pong", "workspace_id": workspace_id})
    except WebSocketDisconnect:
        await ws_manager.disconnect(workspace_id, websocket)
