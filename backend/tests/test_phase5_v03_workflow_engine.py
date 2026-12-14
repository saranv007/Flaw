from __future__ import annotations

from tests.test_phase2_scope_and_tools import setup_workspace_and_program


def test_v03_node_registry_and_10_templates(client):
    ws_id, headers, _proj_id, prog_id = setup_workspace_and_program(client)

    nodes_resp = client.get(f"/api/v1/workspaces/{ws_id}/nodes", headers=headers)
    assert nodes_resp.status_code == 200
    items = nodes_resp.json()["items"]
    categories = {n["category"] for n in items}
    for required_cat in ("trigger", "scope", "recon", "analysis", "logic", "ai", "integration", "output"):
        assert required_cat in categories, f"Missing category {required_cat}"

    tpl_resp = client.get(f"/api/v1/workspaces/{ws_id}/templates", headers=headers)
    assert tpl_resp.status_code == 200
    templates = tpl_resp.json()["items"]
    assert len(templates) == 10
    for t in templates:
        assert t["description"]
        assert t["risk_classification"]
        assert len(t["nodes"]) >= 3

    # Import template #9 (Evidence Collection Pipeline) and verify it is editable
    imp = client.post(
        f"/api/v1/workspaces/{ws_id}/templates/evidence_collection_pipeline/import",
        headers=headers,
        json={"program_id": prog_id},
    )
    assert imp.status_code == 201, imp.text
    wf = imp.json()
    assert wf["status"] == "draft"
    assert len(wf["nodes"]) == 4


def test_v03_validator_test_node_retries_and_version_restore(client):
    ws_id, headers, _proj_id, prog_id = setup_workspace_and_program(client)

    wf = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows",
        headers=headers,
        json={
            "name": "v0.3 Validation & Retry Workflow",
            "program_id": prog_id,
            "nodes": [
                {"node_key": "n1", "node_type": "manual_trigger", "category": "trigger", "label": "Start", "position_x": 40, "position_y": 100},
                {"node_key": "n2", "node_type": "domain_allowlist", "category": "scope", "label": "Allowlist", "position_x": 260, "position_y": 100, "config": {"domains": "*.example.com"}},
                {"node_key": "n3", "node_type": "secret_detection", "category": "analysis", "label": "Redact Secrets", "position_x": 480, "position_y": 100},
            ],
            "edges": [
                {"edge_key": "e1", "source_node_key": "n1", "target_node_key": "n2"},
                {"edge_key": "e2", "source_node_key": "n2", "target_node_key": "n3"},
            ],
        },
    ).json()
    wf_id = wf["id"]

    # 1. Validate valid DAG
    val_ok = client.post(f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/validate", headers=headers, json={})
    assert val_ok.status_code == 200
    assert val_ok.json()["valid"] is True
    assert val_ok.json()["execution_order"] == ["n1", "n2", "n3"]

    # 2. Validate cyclic graph -> rejected
    val_cycle = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/validate",
        headers=headers,
        json={
            "nodes": wf["nodes"],
            "edges": [
                *wf["edges"],
                {"edge_key": "e_cycle", "source_node_key": "n3", "target_node_key": "n2"},
            ],
        },
    )
    assert val_cycle.status_code == 200
    assert val_cycle.json()["valid"] is False
    assert any(e["code"] == "CYCLE_DETECTED" for e in val_cycle.json()["errors"])

    # 3. Test single node (secret_detection redacts secrets)
    tn = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/test-node",
        headers=headers,
        json={
            "node": {"node_key": "n3", "node_type": "secret_detection", "category": "analysis", "label": "Redact"},
            "inputs": {"token": "ghp_1234567890abcdef1234567890"},
        },
    )
    assert tn.status_code == 200
    assert tn.json()["success"] is True
    assert "ghp_1234567890abcdef1234567890" not in tn.text

    # 4. Execute workflow -> verify node_executions & execution_variables
    ex = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/execute",
        headers=headers,
        json={"inputs": {"target": "api.example.com"}},
    )
    assert ex.status_code == 201
    ex_data = ex.json()
    assert ex_data["status"] == "completed"
    assert len(ex_data["node_executions"]) == 3
    assert any(v["key"] == "input.target" and v["value"] == "api.example.com" for v in ex_data["variables"])

    # 5. Publish v1, then save edit -> creates v2 draft without overwriting published v1
    pub = client.post(f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/publish", headers=headers)
    assert pub.status_code == 200
    assert pub.json()["status"] == "published"

    v2 = client.put(
        f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/graph",
        headers=headers,
        json={
            "nodes": wf["nodes"][:2],
            "edges": wf["edges"][:1],
            "change_summary": "Removed n3 in draft",
        },
    )
    assert v2.status_code == 200
    assert v2.json()["status"] == "draft"
    assert v2.json()["version_number"] == 2

    vers = client.get(f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/versions", headers=headers).json()["items"]
    assert len(vers) == 2
    assert vers[1]["is_published"] is True

    # 6. Restore v1 -> creates v3 draft with 3 nodes
    restored = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows/{wf_id}/restore",
        headers=headers,
        json={"version_number": 1},
    )
    assert restored.status_code == 200
    assert restored.json()["version_number"] == 3
    assert len(restored.json()["nodes"]) == 3

    # 7. Failing node with retry_count=2 records 3 attempts in retry_history
    retry_wf = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows",
        headers=headers,
        json={
            "name": "Retry Failure Test",
            "program_id": prog_id,
            "nodes": [
                {
                    "node_key": "bad",
                    "node_type": "code_sandbox",
                    "category": "logic",
                    "label": "Unsafe Code",
                    "retry_count": 2,
                    "config": {"code": "import os\noutput = {}"},
                }
            ],
            "edges": [],
        },
    ).json()
    fail_ex = client.post(
        f"/api/v1/workspaces/{ws_id}/workflows/{retry_wf['id']}/execute",
        headers=headers,
        json={"inputs": {}},
    ).json()
    assert fail_ex["status"] == "failed"
    assert fail_ex["node_executions"][0]["attempt_number"] == 3
    assert len(fail_ex["node_executions"][0]["retry_history"]) == 3

    # 8. Cancel execution & delete workflow
    cancel = client.post(f"/api/v1/workspaces/{ws_id}/executions/{fail_ex['id']}/cancel", headers=headers)
    assert cancel.status_code == 200
    assert cancel.json()["status"] == "cancelled"

    deleted = client.delete(f"/api/v1/workspaces/{ws_id}/workflows/{retry_wf['id']}", headers=headers)
    assert deleted.status_code == 200
