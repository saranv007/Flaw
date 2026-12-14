from __future__ import annotations

from flaw.core.security import (
    decrypt_secret,
    encrypt_secret,
    redact_secrets,
    sign_webhook_payload,
    validate_outbound_url,
    verify_webhook_signature,
)


def register_user(client, email: str, username: str, password: str = "StrongPass!123"):
    resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "username": username, "full_name": username, "password": password},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_health_and_security_headers(client):
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["database"]["connected"] is True
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_auth_lifecycle_and_api_token(client):
    reg = register_user(client, "alice@example.org", "alice")
    token = reg["access_token"]
    ws_id = reg["workspaces"][0]["id"]
    headers = {"Authorization": f"Bearer {token}"}

    # Duplicate register blocked
    dup = client.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.org", "username": "alice2", "password": "StrongPass!123"},
    )
    assert dup.status_code == 409

    # Bad login fails and logs audit
    bad = client.post("/api/v1/auth/login", json={"identifier": "alice", "password": "wrong"})
    assert bad.status_code == 401

    # Valid login + refresh
    login = client.post("/api/v1/auth/login", json={"identifier": "alice", "password": "StrongPass!123"})
    assert login.status_code == 200
    ref = client.post("/api/v1/auth/refresh", json={"refresh_token": login.json()["refresh_token"]})
    assert ref.status_code == 200

    # Create API token, authenticate with X-FLAW-Token, then revoke
    tok_resp = client.post(
        "/api/v1/auth/tokens",
        headers=headers,
        json={"name": "CI runner", "workspace_id": ws_id, "scopes": ["workspace:read"]},
    )
    assert tok_resp.status_code == 201
    raw_api_token = tok_resp.json()["raw_token"]
    assert raw_api_token.startswith("flaw_")

    me_resp = client.get("/api/v1/auth/me", headers={"X-FLAW-Token": raw_api_token})
    assert me_resp.status_code == 200
    assert me_resp.json()["user"]["username"] == "alice"

    del_resp = client.delete(f"/api/v1/auth/tokens/{tok_resp.json()['id']}", headers=headers)
    assert del_resp.status_code == 200
    revoked_me = client.get("/api/v1/auth/me", headers={"X-FLAW-Token": raw_api_token})
    assert revoked_me.status_code == 401


def test_workspace_isolation_and_rbac(client):
    alice = register_user(client, "alice@example.org", "alice")
    bob = register_user(client, "bob@example.org", "bob")
    ws_alice = alice["workspaces"][0]["id"]
    alice_headers = {"Authorization": f"Bearer {alice['access_token']}"}
    bob_headers = {"Authorization": f"Bearer {bob['access_token']}"}

    # Bob cannot read Alice's workspace
    assert client.get(f"/api/v1/workspaces/{ws_alice}", headers=bob_headers).status_code == 403

    # Alice invites Bob as viewer
    invite = client.post(
        f"/api/v1/workspaces/{ws_alice}/members",
        headers=alice_headers,
        json={"email": "bob@example.org", "role_name": "viewer"},
    )
    assert invite.status_code == 201

    # Bob can now read overview (all zero real counts)
    ov = client.get(f"/api/v1/workspaces/{ws_alice}/overview", headers=bob_headers)
    assert ov.status_code == 200
    assert ov.json()["metrics"]["projects"] == 0
    assert ov.json()["metrics"]["findings_total"] == 0

    # Bob as viewer cannot create a project or credential
    proj_denied = client.post(
        f"/api/v1/workspaces/{ws_alice}/projects",
        headers=bob_headers,
        json={"name": "Unauthorized Proj"},
    )
    assert proj_denied.status_code == 403

    cred_denied = client.post(
        f"/api/v1/workspaces/{ws_alice}/credentials",
        headers=bob_headers,
        json={"name": "h1", "provider": "hackerone", "payload": {"token": "secret123"}},
    )
    assert cred_denied.status_code == 403


def test_credentials_encryption_and_security_helpers(client):
    alice = register_user(client, "alice@example.org", "alice")
    ws_id = alice["workspaces"][0]["id"]
    headers = {"Authorization": f"Bearer {alice['access_token']}"}

    secret_payload = {"api_key": "h1_super_secret_token_999", "username": "alice_sec"}
    resp = client.post(
        f"/api/v1/workspaces/{ws_id}/credentials",
        headers=headers,
        json={"name": "HackerOne Token", "provider": "hackerone", "payload": secret_payload},
    )
    assert resp.status_code == 201
    assert "h1_super_secret_token_999" not in resp.text

    listed = client.get(f"/api/v1/workspaces/{ws_id}/credentials", headers=headers)
    assert listed.status_code == 200
    assert "h1_super_secret_token_999" not in listed.text
    assert listed.json()["items"][0]["redacted_preview"]

    # Direct crypto roundtrip
    enc = encrypt_secret(secret_payload)
    assert "h1_super_secret_token_999" not in enc
    assert decrypt_secret(enc) == secret_payload

    # Redaction check
    redacted = redact_secrets("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def\nCookie: session=xyz")
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "session=xyz" not in redacted

    # SSRF check
    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/admin",
        "file:///etc/passwd",
    ]:
        try:
            validate_outbound_url(bad_url)
            assert False, f"Expected SSRF rejection for {bad_url}"
        except ValueError:
            pass
    assert validate_outbound_url("https://api.hackerone.com/v1/hackers/programs")

    # Webhook signature
    sig = sign_webhook_payload("whsec_test", b'{"event":"test"}')
    assert verify_webhook_signature("whsec_test", b'{"event":"test"}', sig)
    assert not verify_webhook_signature("whsec_test", b'{"event":"tampered"}', sig)
