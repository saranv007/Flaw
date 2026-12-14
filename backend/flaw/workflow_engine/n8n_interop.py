from __future__ import annotations

from typing import Any


def export_to_n8n_json(workflow_name: str, nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> dict[str, Any]:
    """Convert a FLAW workflow graph into n8n-compatible workflow JSON."""
    key_to_name = {n["node_key"]: n.get("label") or n["node_key"] for n in nodes}
    n8n_nodes = []
    for n in nodes:
        n8n_type = "n8n-nodes-base.manualTrigger" if n.get("category") == "trigger" else f"flaw.{n['node_type']}"
        n8n_nodes.append(
            {
                "id": n["node_key"],
                "name": key_to_name[n["node_key"]],
                "type": n8n_type,
                "typeVersion": 1,
                "position": [n.get("position_x", 0), n.get("position_y", 0)],
                "parameters": n.get("config_json") or n.get("config") or {},
            }
        )

    connections: dict[str, dict[str, list[list[dict[str, Any]]]]] = {}
    for e in edges:
        src_name = key_to_name.get(e["source_node_key"], e["source_node_key"])
        dst_name = key_to_name.get(e["target_node_key"], e["target_node_key"])
        connections.setdefault(src_name, {"main": [[]]})
        connections[src_name]["main"][0].append(
            {
                "node": dst_name,
                "type": "main",
                "index": 0,
            }
        )

    return {
        "name": workflow_name,
        "nodes": n8n_nodes,
        "connections": connections,
        "active": False,
        "settings": {"executionOrder": "v1", "exportedFrom": "FLAW Workflow Studio"},
    }


def import_from_n8n_json(n8n_payload: dict[str, Any]) -> dict[str, Any]:
    """Convert an n8n workflow JSON payload into native FLAW nodes and edges."""
    raw_nodes = n8n_payload.get("nodes", [])
    name_to_key: dict[str, str] = {}
    flaw_nodes: list[dict[str, Any]] = []

    for idx, n in enumerate(raw_nodes):
        node_key = str(n.get("id") or f"n8n_{idx + 1}")
        label = str(n.get("name") or node_key)
        name_to_key[label] = node_key
        raw_type = str(n.get("type", "")).lower()

        if "webhook" in raw_type:
            node_type, category = "webhook_trigger", "trigger"
        elif "schedule" in raw_type or "cron" in raw_type:
            node_type, category = "schedule_trigger", "trigger"
        elif "trigger" in raw_type:
            node_type, category = "manual_trigger", "trigger"
        elif raw_type.startswith("flaw."):
            node_type = raw_type.split(".", 1)[1]
            category = "intelligence"
        elif ".if" in raw_type:
            node_type, category = "if_branch", "logic"
        elif "http" in raw_type:
            node_type, category = "rest_api_connector", "integration"
        else:
            node_type, category = "transform", "logic"

        pos = n.get("position") or [idx * 240, 120]
        flaw_nodes.append(
            {
                "node_key": node_key,
                "node_type": node_type,
                "category": category,
                "label": label,
                "position_x": int(pos[0]) if len(pos) > 0 else idx * 240,
                "position_y": int(pos[1]) if len(pos) > 1 else 120,
                "config": n.get("parameters") or {},
                "requires_approval": category in {"integration"},
            }
        )

    flaw_edges: list[dict[str, Any]] = []
    connections = n8n_payload.get("connections", {})
    edge_counter = 1
    for src_name, port_map in connections.items():
        src_key = name_to_key.get(src_name)
        if not src_key:
            continue
        for branch_list in port_map.get("main", []):
            for conn in branch_list or []:
                dst_key = name_to_key.get(conn.get("node", ""))
                if dst_key:
                    flaw_edges.append(
                        {
                            "edge_key": f"e_{edge_counter}",
                            "source_node_key": src_key,
                            "target_node_key": dst_key,
                            "source_handle": "out",
                            "target_handle": "in",
                        }
                    )
                    edge_counter += 1

    return {
        "name": str(n8n_payload.get("name") or "Imported n8n Workflow"),
        "nodes": flaw_nodes,
        "edges": flaw_edges,
    }
