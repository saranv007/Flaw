from __future__ import annotations

import pytest

from flaw.workflow_engine.sandbox import evaluate_sandbox_expression, execute_sandbox_statements
from tests.test_phase2_scope_and_tools import setup_workspace_and_program


def test_workflow_sandbox_blocks_unsafe_code():
    # Safe expression & transform work
    assert evaluate_sandbox_expression("data['count'] > 2 and lower(data['env']) == 'prod'", {"data": {"count": 4, "env": "PROD"}}) is True
    res = execute_sandbox_statements("tag = upper(data['name'])\noutput = {'tag': tag}", {"data": {"name": "flaw"}})
    assert res["output"] == {"tag": "FLAW"}

    # Imports / dunders / arbitrary calls strictly rejected
    for bad in [
        "__import__('os').system('id')",
        "data.__class__.__mro__",
        "open('/etc/passwd').read()",
    ]:
        with pytest.raises(ValueError):
            evaluate_sandbox_expression(bad, {"data": {}})

    with pytest.raises(ValueError):
        execute_sandbox_statements("import os\noutput = os.environ", {"data": {}})


def test_workflow_dag_branching_approval_gate_and_n8n_interop(client):
    ws_id, headers, _proj_id, prog_id = setup_workspace_and_program(client)

    # Build workflow: manual_trigger -> scope_validator -> if_branch -> (true: human_review -> research_activity_output | false: notification_output)
    wf_resp = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows",
        headers=headers,
        json={
            "name": "Scope Gated Research Pipeline",
            "program_id": prog_id,
            "nodes": [
                {"node_key": "n1", "node_type": "manual_trigger", "category": "trigger", "label": "Start", "position_x": 40, "position_y": 100},
                {"node_key": "n2", "node_type": "scope_validator", "category": "intelligence", "label": "Scope Check", "position_x": 260, "position_y": 100, "config": {"operation_mode": "passive", "tool_id": "flaw_dns_intel"}},
                {"node_key": "n3", "node_type": "if_branch", "category": "logic", "label": "In Scope?", "position_x": 480, "position_y": 100, "config": {"expression": "data.get('allowed', False) == True"}},
                {"node_key": "n4", "node_type": "human_review", "category": "ai", "label": "Approve Step", "position_x": 700, "position_y": 40, "requires_approval": True},
                {"node_key": "n5", "node_type": "research_activity_output", "category": "output", "label": "Save Memory", "position_x": 920, "position_y": 40},
                {"node_key": "n6", "node_type": "notification_output", "category": "output", "label": "Blocked Alert", "position_x": 700, "position_y": 200},
            ],
            "edges": [
                {"edge_key": "e1", "source_node_key": "n1", "target_node_key": "n2"},
                {"edge_key": "e2", "source_node_key": "n2", "target_node_key": "n3"},
                {"edge_key": "e3", "source_node_key": "n3", "target_node_key": "n4", "source_handle": "true", "condition_label": "true"},
                {"edge_key": "e4", "source_node_key": "n3", "target_node_key": "n6", "source_handle": "false", "condition_label": "false"},
                {"edge_key": "e5", "source_node_key": "n4", "target_node_key": "n5"},
            ],
        },
    )
    assert wf_resp.status_code == 201, wf_resp.text
    wf_id = wf_resp.json()["id"]

    # 1. Execute with out-of-scope target -> takes false branch to n6 and completes
    out_scope_exec = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/execute",
        headers=headers,
        json={"inputs": {"target": "admin.example.com"}},
    )
    assert out_scope_exec.status_code == 201
    ex1 = out_scope_exec.json()
    assert ex1["status"] == "completed"
    assert "n6" in ex1["node_states"]
    assert "n4" not in ex1["node_states"]

    # 2. Execute with in-scope target -> takes true branch and pauses at n4 approval gate
    in_scope_exec = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/execute",
        headers=headers,
        json={"inputs": {"target": "api.example.com"}},
    )
    assert in_scope_exec.status_code == 201
    ex2 = in_scope_exec.json()
    assert ex2["status"] == "paused_for_approval"

    # Resume with approval -> completes n5 and writes ResearchMemory
    resumed = client.post(
        f"/api/v1/workspaces/{ws_id}/executions/{ex2['id']}/resume",
        headers=headers,
        json={"approve_pending": True, "review_note": "Approved in test"},
    )
    assert resumed.status_code == 200
    assert resumed.json()["status"] == "completed"
    assert "n5" in resumed.json()["node_states"]

    # 3. Export & Import n8n JSON
    n8n_exp = client.post(f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/export-n8n", headers=headers)
    assert n8n_exp.status_code == 200
    n8n_imp = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows/import-n8n",
        headers=headers,
        json={"n8n_json": n8n_exp.json(), "program_id": prog_id},
    )
    assert n8n_imp.status_code == 201
    assert len(n8n_imp.json()["nodes"]) == 6


def test_findings_fingerprints_agents_evidence_and_pdf_reports(client):
    ws_id, headers, proj_id, prog_id = setup_workspace_and_program(client)

    # Create two similar findings to test Fingerprinting & Duplicate detection
    f1 = client.post(
        f"/api/v1/workspaces/{ws_id}/findings",
        headers=headers,
        json={
            "title": "IDOR on /api/v1/invoices/123 allows cross-tenant invoice read",
            "vulnerability_type": "IDOR",
            "severity": "high",
            "cvss_score": 7.5,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            "cwe_id": "CWE-639",
            "owasp_category": "API1:2023 Broken Object Level Authorization",
            "program_id": prog_id,
            "project_id": proj_id,
            "affected_asset": "api.example.com",
            "affected_endpoint": "/api/v1/invoices/123",
            "affected_parameter": "invoice_id",
            "reproduction_steps": "1. Sign in as User A.\n2. Request /api/v1/invoices/999 belonging to User B.",
            "root_cause": "Missing tenant ownership check on invoice lookup",
            "impact": "Unauthorized read access to customer invoice metadata.",
            "remediation": "Enforce workspace_id / tenant_id ownership filter in query.",
        },
    ).json()

    f2 = client.post(
        f"/api/v1/workspaces/{ws_id}/findings",
        headers=headers,
        json={
            "title": "IDOR on /api/v1/invoices/456 exposes invoice JSON",
            "vulnerability_type": "IDOR",
            "severity": "high",
            "program_id": prog_id,
            "affected_asset": "api.example.com",
            "affected_endpoint": "/api/v1/invoices/456",
            "affected_parameter": "invoice_id",
            "root_cause": "Missing tenant ownership check on invoice lookup",
        },
    ).json()

    # Exact normalized fingerprint matches (/123 -> /{id} and /456 -> /{id})
    assert f1["fingerprint_hash"] == f2["fingerprint_hash"]
    dups = client.get(f"/api/v1/workspaces/{ws_id}/findings/{f1['id']}/duplicates", headers=headers).json()
    assert len(dups["candidates"]) >= 1
    assert dups["candidates"][0]["exact_fingerprint_match"] is True

    # Correlation & Research Planner & Graph
    corr = client.get(f"/api/v1/workspaces/{ws_id}/correlation", headers=headers).json()
    assert corr["summary"]["correlations_detected"] >= 1

    plan = client.post(
        f"/api/v1/workspaces/{ws_id}/planner",
        headers=headers,
        json={"program_id": prog_id, "objective": "Audit API authorization endpoints"},
    ).json()
    assert len(plan["stages"]) == 4
    assert plan["requires_review_before_execution"] is True

    graph = client.get(f"/api/v1/workspaces/{ws_id}/graph", headers=headers).json()
    assert len(graph["nodes"]) >= 3

    # Upload Evidence containing sensitive Authorization header -> preview & export sanitize it!
    ev = client.post(
        f"/api/v1/workspaces/{ws_id}/evidence",
        headers=headers,
        json={
            "title": "Repro HTTP Request",
            "evidence_type": "http_exchange",
            "finding_id": f1["id"],
            "file_name": "repro_http.txt",
            "content": "GET /api/v1/invoices/999 HTTP/1.1\nHost: api.example.com\nAuthorization: Bearer super_secret_jwt_token_123\nCookie: sid=topsecret\n",
        },
    )
    assert ev.status_code == 201
    ev_id = ev.json()["id"]
    assert len(ev.json()["sha256_hash"]) == 64

    prev = client.get(f"/api/v1/workspaces/{ws_id}/evidence/{ev_id}/preview?sanitize=true", headers=headers).json()
    assert "super_secret_jwt_token_123" not in prev["preview_text"]
    assert "sid=topsecret" not in prev["preview_text"]

    # Execute all 8 specialized AI agents
    agents_list = client.get(f"/api/v1/workspaces/{ws_id}/agents", headers=headers).json()["items"]
    assert len(agents_list) == 8
    for agent in agents_list:
        r = client.post(
            f"/api/v1/workspaces/{ws_id}/agents/{agent['agent_key']}/execute",
            headers=headers,
            json={"question": "Evaluate current target", "context": {"program_id": prog_id, "finding_id": f1["id"]}},
        )
        assert r.status_code == 200, f"Agent {agent['agent_key']} failed: {r.text}"
        assert r.json()["approval_status"] == "advisory_only"

    # Generate Report, export Markdown + PDF, and verify mandatory human confirmation on submission
    rep = client.post(
        f"/api/v1/workspaces/{ws_id}/reports/generate",
        headers=headers,
        json={"finding_id": f1["id"], "template_name": "standard_v1"},
    ).json()
    pdf_resp = client.get(f"/api/v1/workspaces/{ws_id}/reports/{rep['id']}/export/pdf", headers=headers)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF-1.4")

    # Submission rejected if human_confirmed is False
    sub_fail = client.post(
        f"/api/v1/workspaces/{ws_id}/submissions",
        headers=headers,
        json={"report_id": rep["id"], "platform": "manual_export", "human_confirmed": False},
    )
    assert sub_fail.status_code == 400

    sub_ok = client.post(
        f"/api/v1/workspaces/{ws_id}/submissions",
        headers=headers,
        json={"report_id": rep["id"], "platform": "manual_export", "human_confirmed": True},
    )
    assert sub_ok.status_code == 201
    assert sub_ok.json()["human_confirmed"] is True
