from __future__ import annotations

from collections import defaultdict, deque
from typing import Any

from flaw.workflow_engine.nodes import NODE_CATALOG_BY_TYPE

TARGET_FACING_NODES = {
    "subdomain_discovery",
    "dns_lookup",
    "dns_intelligence",
    "http_metadata_collection",
    "port_scan",
    "service_detection",
    "vulnerability_template_scanner",
    "tls_configuration_check",
    "historical_url_discovery",
}

SCOPE_GATE_NODES = {
    "scope_validator",
    "domain_allowlist",
    "ip_cidr_validator",
    "url_path_validator",
    "exclusion_checker",
    "human_review",
}


def validate_workflow_graph(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    program_id: str | None = None,
) -> dict[str, Any]:
    """Validate workflow structure, acyclicity, node schemas, and Scope Guardian safety."""
    errors: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    if not nodes:
        errors.append({"code": "EMPTY_WORKFLOW", "message": "Workflow must contain at least one node."})
        return {"valid": False, "errors": errors, "warnings": warnings, "execution_order": []}

    node_map: dict[str, dict[str, Any]] = {}
    for n in nodes:
        key = n.get("node_key", "")
        ntype = n.get("node_type", "")
        if not key:
            errors.append({"code": "MISSING_NODE_KEY", "message": "Every node requires a non-empty node_key."})
            continue
        if key in node_map:
            errors.append({"code": "DUPLICATE_NODE_KEY", "node_key": key, "message": f"Duplicate node_key '{key}'."})
        node_map[key] = n

        spec = NODE_CATALOG_BY_TYPE.get(ntype)
        if spec is None and ntype != "group_box":
            warnings.append({"code": "UNKNOWN_NODE_TYPE", "node_key": key, "message": f"Node '{key}' uses unregistered type '{ntype}'."})
        elif spec is not None:
            cfg = n.get("config") or {}
            for req_field in spec.get("validation_rules", {}).get("required_fields", []):
                if cfg.get(req_field) in (None, ""):
                    errors.append(
                        {
                            "code": "MISSING_CONFIG_FIELD",
                            "node_key": key,
                            "message": f"Node '{n.get('label', key)}' is missing required parameter '{req_field}'.",
                        }
                    )

    triggers = [n for n in nodes if n.get("category") == "trigger"]
    if not triggers:
        warnings.append({"code": "NO_TRIGGER", "message": "Workflow has no Trigger node; execution will start from root node(s)."})

    adj: dict[str, list[str]] = defaultdict(list)
    in_degree: dict[str, int] = {k: 0 for k in node_map}

    for e in edges:
        src = e.get("source_node_key", "")
        dst = e.get("target_node_key", "")
        if src not in node_map or dst not in node_map:
            errors.append(
                {
                    "code": "DANGLING_EDGE",
                    "message": f"Edge '{e.get('edge_key', '')}' references missing node ({src} -> {dst}).",
                }
            )
            continue
        if src == dst:
            errors.append({"code": "SELF_LOOP", "node_key": src, "message": f"Self-loop detected on node '{src}'."})
            continue
        adj[src].append(dst)
        in_degree[dst] += 1

    # Topological sort (Kahn's algorithm) to detect cycles and compute execution order
    q = deque([k for k, deg in in_degree.items() if deg == 0])
    order: list[str] = []
    while q:
        curr = q.popleft()
        order.append(curr)
        for nxt in adj[curr]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                q.append(nxt)

    if len(order) != len(node_map):
        errors.append(
            {
                "code": "CYCLE_DETECTED",
                "message": "Workflow graph contains a cycle; DAG execution requires acyclic connections.",
            }
        )

    # Scope Guardian safety check
    has_target_node = any(n.get("node_type") in TARGET_FACING_NODES for n in nodes)
    has_scope_gate = any(n.get("node_type") in SCOPE_GATE_NODES for n in nodes)
    if has_target_node and not has_scope_gate:
        warnings.append(
            {
                "code": "MISSING_SCOPE_NODE",
                "message": "Target-facing node present without explicit Scope Guardian node (Scope Guardian still enforces at runtime).",
            }
        )
    if has_target_node and not program_id:
        warnings.append(
            {
                "code": "NO_PROGRAM_BOUND",
                "message": "No Bug Bounty Program bound to workflow; Scope Guardian will DENY target operations unless program_id is supplied in inputs.",
            }
        )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "execution_order": order,
    }
