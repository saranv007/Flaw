from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.adapters.registry import tool_registry
from flaw.models.bounty import Asset, Program, ProgramPolicy, ScopeEntry
from flaw.models.tools import ToolIntegration


def generate_research_plan(
    db: Session,
    *,
    workspace_id: str,
    program_id: str,
    objective: str,
) -> dict[str, Any]:
    """Build a human-reviewable multi-stage authorized research plan."""
    prog = db.scalar(
        select(Program).where(
            Program.id == program_id,
            Program.workspace_id == workspace_id,
            Program.deleted_at.is_(None),
        )
    )
    if prog is None:
        raise ValueError("Program not found")

    policy = db.scalar(select(ProgramPolicy).where(ProgramPolicy.program_id == prog.id))
    scope_entries = db.scalars(select(ScopeEntry).where(ScopeEntry.program_id == prog.id)).all()
    assets = db.scalars(
        select(Asset).where(
            Asset.workspace_id == workspace_id,
            Asset.program_id == prog.id,
            Asset.deleted_at.is_(None),
        )
    ).all()

    if db.scalar(select(ToolIntegration.id).limit(1)) is None:
        tool_registry.sync_catalog_to_db(db, workspace_id=workspace_id)
    tools = {t.integration_id: t for t in db.scalars(select(ToolIntegration)).all()}

    in_scope = [s for s in scope_entries if s.is_in_scope]
    out_scope = [s for s in scope_entries if not s.is_in_scope]
    blocked = set(policy.blocked_tools_json or []) if policy else set()

    def _tool_ref(tid: str) -> dict[str, Any]:
        rec = tools.get(tid)
        return {
            "integration_id": tid,
            "name": rec.name if rec else tid,
            "status": rec.status if rec else "unavailable",
            "classification": rec.permission_classification if rec else "unknown",
            "blocked_by_policy": tid in blocked,
        }

    stages = [
        {
            "stage": 1,
            "name": "Authorization & Scope Baseline Review",
            "mode": "analysis",
            "requires_human_approval": False,
            "description": f"Verify Scope Guardian policy, {len(in_scope)} in-scope entries, and {len(out_scope)} exclusions for '{prog.name}'.",
            "suggested_tools": [],
            "dependencies": ["Active project authorization window", "ProgramPolicy versioned"],
            "expected_evidence": ["Scope Guardian ALLOW/DENY matrix", "Policy snapshot checksum"],
        },
        {
            "stage": 2,
            "name": "Passive Subdomain & DNS Intelligence",
            "mode": "passive",
            "requires_human_approval": False,
            "description": "Collect passive subdomains, CT logs, and DNS resolutions without probing target infrastructure directly.",
            "suggested_tools": [_tool_ref("flaw_dns_intel"), _tool_ref("flaw_ct_intel"), _tool_ref("subfinder"), _tool_ref("gau")],
            "dependencies": ["In-scope domain/wildcard entries"],
            "expected_evidence": ["Normalized subdomain inventory", "DNS A/CNAME asset relationships"],
        },
        {
            "stage": 3,
            "name": "Authorized HTTP Metadata & Hypothesis Formulation",
            "mode": "active",
            "requires_human_approval": bool(policy.require_approval_for_active) if policy else True,
            "description": f"Inspect live HTTP services aligned with research objective: {objective}. Requires Scope Guardian approval.",
            "suggested_tools": [_tool_ref("flaw_http_headers"), _tool_ref("httpx"), _tool_ref("katana")],
            "dependencies": ["Stage 2 resolved assets", "Explicit ApprovalRequest approved"],
            "expected_evidence": ["HTTP response headers", "Technology stack inventory", "Endpoint map"],
        },
        {
            "stage": 4,
            "name": "Manual Verification, Evidence Collection & Report Drafting",
            "mode": "analysis",
            "requires_human_approval": True,
            "description": "Investigate prioritized vulnerability classes safely, hash evidence into Evidence Vault, and run Duplicate Analyst before human submission.",
            "suggested_tools": [_tool_ref("owasp_zap"), _tool_ref("nuclei")],
            "dependencies": ["Verified reproduction steps", "Sanitized HTTP exchanges"],
            "expected_evidence": ["SHA-256 hashed Evidence items", "Fingerprint duplicate check", "Submission-ready Markdown/PDF report"],
        },
    ]

    risks = []
    if not in_scope:
        risks.append("Program currently has 0 in-scope entries; Scope Guardian will DENY all target operations.")
    if out_scope:
        risks.append(f"{len(out_scope)} out-of-scope exclusion rule(s) must remain enforced across redirects and DNS.")
    if policy and policy.require_approval_for_active:
        risks.append("Active tools require explicit human ApprovalRequest before execution.")
    if not assets:
        risks.append("Asset inventory for this program is currently empty; run Stage 2 passive collection first.")

    return {
        "program_id": prog.id,
        "program_name": prog.name,
        "objective": objective,
        "requires_review_before_execution": True,
        "current_inventory_count": len(assets),
        "policy_limits": {
            "max_rate_rpm": policy.max_rate_rpm if policy else 0,
            "max_concurrency": policy.max_concurrency if policy else 0,
            "allow_redirects": policy.allow_redirects if policy else False,
            "require_approval_for_active": policy.require_approval_for_active if policy else True,
        },
        "stages": stages,
        "risks_and_restrictions": risks,
        "estimated_resources": {
            "max_concurrency": policy.max_concurrency if policy else 1,
            "estimated_duration_minutes": 15 + len(in_scope) * 5,
            "worker_pool": "local_async_worker_pool",
        },
    }
