from __future__ import annotations

import asyncio
from collections import defaultdict
from typing import Any

from fastapi import WebSocket


class WorkspaceWebSocketManager:
    """Broadcast real-time workflow, tool, and notification updates per workspace."""

    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = defaultdict(set)
        self._lock = asyncio.Lock()

    async def connect(self, workspace_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections[workspace_id].add(websocket)

    async def disconnect(self, workspace_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections[workspace_id].discard(websocket)
            if not self._connections[workspace_id]:
                self._connections.pop(workspace_id, None)

    async def broadcast(self, workspace_id: str, event_type: str, payload: dict[str, Any]) -> None:
        async with self._lock:
            sockets = list(self._connections.get(workspace_id, set()))
        if not sockets:
            return
        message = {"event": event_type, "workspace_id": workspace_id, "payload": payload}
        stale: list[WebSocket] = []
        for ws in sockets:
            try:
                await ws.send_json(message)
            except Exception:
                stale.append(ws)
        if stale:
            async with self._lock:
                for ws in stale:
                    self._connections[workspace_id].discard(ws)

    def active_counts(self) -> dict[str, int]:
        return {ws_id: len(conns) for ws_id, conns in self._connections.items()}


ws_manager = WorkspaceWebSocketManager()
