from __future__ import annotations

import pytest

from scripts.seed_local_lab import seed_local_lab
from tests.test_phase1_foundation import register_user


def test_websocket_auth_and_isolation(client):
    alice = register_user(client, "ws_alice@example.org", "ws_alice")
    bob = register_user(client, "ws_bob@example.org", "ws_bob")
    ws_alice = alice["workspaces"][0]["id"]

    # Valid workspace member connects and receives connected/pong events
    with client.websocket_connect(
        f"/ws/workspaces/{ws_alice}?token={alice['access_token']}"
    ) as ws:
        hello = ws.receive_json()
        assert hello["event"] == "connected"
        assert hello["workspace_id"] == ws_alice
        ws.send_text("ping")
        pong = ws.receive_json()
        assert pong["event"] == "pong"

    # Non-member rejected on WebSocket handshake
    with pytest.raises(Exception):
        with client.websocket_connect(
            f"/ws/workspaces/{ws_alice}?token={bob['access_token']}"
        ) as ws:
            ws.receive_json()


def test_local_lab_seed_and_end_to_end_flow(client):
    seed_local_lab()
    # Idempotent second run
    seed_local_lab()

    login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "lab@flaw.local", "password": "FlawLocalLab!2026"},
    )
    assert login.status_code == 200
    data = login.json()
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    ws_id = data["workspaces"][0]["id"]

    overview = client.get(f"/api/v1/workspaces/{ws_id}/overview", headers=headers).json()
    assert overview["metrics"]["projects"] == 1
    assert overview["metrics"]["programs"] == 1
    assert overview["metrics"]["assets_total"] == 2
    assert overview["metrics"]["findings_total"] == 1
    assert overview["metrics"]["workflows"] == 1

    # Search, schedules, workers, audit logs
    search = client.get(f"/api/v1/workspaces/{ws_id}/search?q=orders", headers=headers)
    assert search.status_code == 200
    assert len(search.json()["results"]["findings"]) == 1

    workers = client.get(f"/api/v1/workspaces/{ws_id}/workers", headers=headers)
    assert workers.status_code == 200
    assert workers.json()["status"]["max_concurrency"] >= 1

    audit = client.get(f"/api/v1/workspaces/{ws_id}/audit-logs", headers=headers)
    assert audit.status_code == 200
    assert len(audit.json()["items"]) >= 1
