from __future__ import annotations

from datetime import datetime, timedelta, timezone


def setup_workspace_and_program(client):
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "lead@example.org",
            "username": "leadsec",
            "full_name": "Lead Researcher",
            "password": "StrongPassword!99",
        },
    ).json()
    headers = {"Authorization": f"Bearer {reg['access_token']}"}
    ws_id = reg["workspaces"][0]["id"]

    proj = client.post(
        f"/api/v1/workspaces/{ws_id}/projects",
        headers=headers,
        json={
            "name": "Acme Authorized Engagements",
            "authorization_status": "active",
            "authorized_from": (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(),
            "authorized_until": (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(),
        },
    ).json()

    prog = client.post(
        f"/api/v1/workspaces/{ws_id}/programs",
        headers=headers,
        json={
            "name": "Acme Corp Bug Bounty",
            "handle": "acme-corp",
            "project_id": proj["id"],
            "platform": "manual",
            "policy_markdown": "# Acme Policy\nNo automated DoS or destructive scanning.",
            "require_approval_for_active": True,
            "max_rate_rpm": 30,
            "max_concurrency": 2,
            "allow_redirects": False,
            "blocked_tools": ["sqlmap"],
            "scope_entries": [
                {
                    "asset_type": "wildcard",
                    "identifier": "*.example.com",
                    "is_in_scope": True,
                    "allowed_methods": ["GET", "HEAD"],
                    "allowed_ports": [80, 443],
                },
                {
                    "asset_type": "domain",
                    "identifier": "admin.example.com",
                    "is_in_scope": False,
                },
                {
                    "asset_type": "cidr",
                    "identifier": "198.51.100.0/24",
                    "is_in_scope": True,
                },
                {
                    "asset_type": "ip",
                    "identifier": "198.51.100.10",
                    "is_in_scope": False,
                },
            ],
        },
    )
    assert prog.status_code == 201, prog.text
    return ws_id, headers, proj["id"], prog.json()["id"]


def test_scope_guardian_strict_policy_decisions(client):
    ws_id, headers, proj_id, prog_id = setup_workspace_and_program(client)

    def eval_target(**kwargs):
        resp = client.post(
            f"/api/v1/workspaces/{ws_id}/scope-guardian/evaluate",
            headers=headers,
            json=kwargs,
        )
        assert resp.status_code == 200, resp.text
        return resp.json()

    # 1. Default deny with no program
    res = eval_target(target="api.example.com", tool_id="flaw_dns_intel")
    assert res["allowed"] is False and res["decision"] == "DENY"

    # 2. Wildcard passive match -> ALLOW
    res = eval_target(program_id=prog_id, target="api.example.com", tool_id="flaw_dns_intel", operation_mode="passive")
    assert res["allowed"] is True and res["decision"] == "ALLOW"

    # 3. Exclusion override beats wildcard -> DENY
    res = eval_target(program_id=prog_id, target="admin.example.com", tool_id="flaw_dns_intel", operation_mode="passive")
    assert res["allowed"] is False and res["decision"] == "DENY"
    assert "admin.example.com" in (res["excluded_rule"] or "")

    # 4. CIDR in-scope vs excluded IP
    assert eval_target(program_id=prog_id, target="198.51.100.42", tool_id="flaw_dns_intel")["allowed"] is True
    assert eval_target(program_id=prog_id, target="198.51.100.10", tool_id="flaw_dns_intel")["allowed"] is False

    # 5. Method & port restrictions
    assert eval_target(program_id=prog_id, target="https://api.example.com/v1", http_method="DELETE")["allowed"] is False
    assert eval_target(program_id=prog_id, target="https://api.example.com:8443/v1", http_method="GET")["allowed"] is False

    # 6. Rate limit & blocked tool
    assert eval_target(program_id=prog_id, target="api.example.com", requested_rate_rpm=100)["allowed"] is False
    assert eval_target(program_id=prog_id, target="api.example.com", tool_id="sqlmap")["allowed"] is False

    # 7. Active mode requires human approval first
    req_app = eval_target(program_id=prog_id, target="api.example.com", tool_id="nuclei", operation_mode="active")
    assert req_app["allowed"] is False
    assert req_app["decision"] == "REQUIRE_APPROVAL"

    # Create & approve ApprovalRequest
    ap = client.post(
        f"/api/v1/workspaces/{ws_id}/approvals",
        headers=headers,
        json={
            "program_id": prog_id,
            "operation_type": "tool_execution",
            "target_identifier": "api.example.com",
            "tool_or_agent_id": "nuclei",
            "justification": "Authorized single endpoint verification",
        },
    ).json()
    dec = client.post(
        f"/api/v1/workspaces/{ws_id}/approvals/{ap['id']}/decide",
        headers=headers,
        json={"decision": "approved", "review_note": "Approved for 1 test"},
    )
    assert dec.status_code == 200

    approved_eval = eval_target(
        program_id=prog_id,
        target="api.example.com",
        tool_id="nuclei",
        operation_mode="active",
        approval_id=ap["id"],
    )
    assert approved_eval["allowed"] is True

    # 8. Suspended project immediately revokes scope
    client.patch(
        f"/api/v1/workspaces/{ws_id}/projects/{proj_id}",
        headers=headers,
        json={"authorization_status": "suspended"},
    )
    assert eval_target(program_id=prog_id, target="api.example.com")["allowed"] is False


def test_policy_versioning_tool_catalogue_and_recon(client):
    ws_id, headers, _proj_id, prog_id = setup_workspace_and_program(client)

    # Update policy creates version 2 with diff
    p2 = client.post(
        f"/api/v1/workspaces/{ws_id}/programs/{prog_id}/policy",
        headers=headers,
        json={"policy_markdown": "# Acme Policy v2\nNo automated DoS.\nRate limit 20 rpm.", "max_rate_rpm": 20},
    )
    assert p2.status_code == 200
    versions = p2.json()["policy"]["versions"]
    assert len(versions) == 2
    assert versions[0]["version_number"] == 2
    assert "Rate limit 20 rpm." in versions[0]["diff_summary"]

    # Tool catalogue accurately reflects real host status (no fake installed tools)
    tools_resp = client.get(f"/api/v1/workspaces/{ws_id}/tools", headers=headers)
    assert tools_resp.status_code == 200
    tools_by_id = {t["integration_id"]: t for t in tools_resp.json()["items"]}
    assert tools_by_id["flaw_dns_intel"]["status"] == "available"
    assert tools_by_id["hackerone"]["status"] == "requires_configuration"
    assert "nuclei" in tools_by_id

    # Recon blocks active adapter in passive mode
    recon = client.post(
        f"/api/v1/workspaces/{ws_id}/recon/run",
        headers=headers,
        json={
            "program_id": prog_id,
            "target": "api.example.com",
            "mode": "passive",
            "adapter_ids": ["httpx"],
        },
    )
    assert recon.status_code == 200
    assert recon.json()["results"][0]["status"] == "blocked_mode_mismatch"

    # Manual asset deduplication check
    a1 = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=headers,
        json={"asset_type": "subdomain", "value": "API.Example.com/", "program_id": prog_id, "in_scope": True, "technologies": ["nginx"]},
    )
    assert a1.status_code == 201 and a1.json()["created"] == 1
    a2 = client.post(
        f"/api/v1/workspaces/{ws_id}/assets",
        headers=headers,
        json={"asset_type": "subdomain", "value": "api.example.com", "program_id": prog_id, "in_scope": True, "technologies": ["fastapi"]},
    )
    assert a2.status_code == 201 and a2.json()["updated"] == 1
    assets_list = client.get(f"/api/v1/workspaces/{ws_id}/assets", headers=headers).json()
    assert len(assets_list["items"]) == 1
    assert sorted(assets_list["items"][0]["technologies"]) == ["fastapi", "nginx"]
