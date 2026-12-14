from __future__ import annotations

import re
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.agents.providers import call_model_provider
from flaw.core.audit import record_audit_event
from flaw.core.fingerprint import find_duplicate_candidates
from flaw.core.planner import generate_research_plan
from flaw.core.report_engine import render_finding_markdown
from flaw.core.security import decrypt_secret, redact_secrets
from flaw.models.ai import AiAgent, AiExecutionLog, ModelProvider
from flaw.models.bounty import Asset, Program, ProgramPolicy, ScopeEntry
from flaw.models.intelligence import Evidence, Finding, ResearchMemory
from flaw.models.tools import Credential


def _deterministic_agent_analysis(
    db: Session,
    *,
    agent_key: str,
    workspace_id: str,
    context: dict[str, Any],
    question: str,
) -> tuple[dict[str, Any], str]:
    """Produce explainable, strictly DB-grounded advisory analysis when running offline/local."""
    program_id = context.get("program_id")
    finding_id = context.get("finding_id")

    if agent_key == "program_analyst":
        prog = db.get(Program, program_id) if program_id else None
        if not prog or prog.workspace_id != workspace_id:
            return (
                {
                    "mode": "deterministic_local_analysis",
                    "advisory": "Select a valid program_id to parse scope rules and policy restrictions.",
                },
                "No matching program found in workspace.",
            )
        policy = db.scalar(select(ProgramPolicy).where(ProgramPolicy.program_id == prog.id))
        entries = db.scalars(select(ScopeEntry).where(ScopeEntry.program_id == prog.id)).all()
        in_scope = [f"{e.asset_type}:{e.identifier}" for e in entries if e.is_in_scope]
        out_scope = [f"{e.asset_type}:{e.identifier}" for e in entries if not e.is_in_scope]
        text = "\n".join(v for v in [policy.versions[-1].policy_markdown if policy and policy.versions else ""])
        extracted_warnings = [
            line.strip()
            for line in text.splitlines()
            if any(k in line.lower() for k in ["do not", "prohibit", "rate", "limit", "out of scope", "no dos"])
        ]
        return (
            {
                "mode": "deterministic_local_analysis",
                "program": prog.name,
                "in_scope_assets": in_scope,
                "out_of_scope_exclusions": out_scope,
                "policy_rate_limit_rpm": policy.max_rate_rpm if policy else 0,
                "extracted_restrictions": extracted_warnings,
                "advisory_note": "Extracted directly from stored ProgramPolicy & ScopeEntry records.",
            },
            f"Summarized {len(in_scope)} in-scope assets and {len(out_scope)} exclusions for {prog.name}.",
        )

    if agent_key == "recon_analyst":
        stmt = select(Asset).where(Asset.workspace_id == workspace_id, Asset.deleted_at.is_(None))
        if program_id:
            stmt = stmt.where(Asset.program_id == program_id)
        assets = db.scalars(stmt).all()
        without_tech = [a.value for a in assets if not a.technologies_json][:15]
        without_http = [a.value for a in assets if a.asset_type in {"domain", "subdomain", "url"} and not a.http_metadata_json][:15]
        return (
            {
                "mode": "deterministic_local_analysis",
                "total_assets": len(assets),
                "assets_missing_technology_fingerprint": without_tech,
                "assets_missing_http_metadata": without_http,
                "recommended_next_steps": [
                    "Run passive flaw_dns_intel on unmapped subdomains",
                    "Request Scope Guardian approval before running flaw_http_headers on prioritized hosts",
                ],
            },
            f"Audited {len(assets)} asset(s); identified {len(without_http)} missing HTTP metadata.",
        )

    if agent_key == "vulnerability_research_analyst":
        finding = db.get(Finding, finding_id) if finding_id else None
        vtype = (finding.vulnerability_type if finding else context.get("vulnerability_type") or "general").lower()
        safe_checks = {
            "idor": ["Verify authorization matrix across two researcher-owned test accounts only.", "Confirm object UUID unpredictability and server-side ownership checks."],
            "bola": ["Verify resource tenant isolation using strictly owned test tokens.", "Check missing object-level authorization middleware."],
            "xss": ["Inspect output encoding context (HTML body, attribute, JS string) using benign canary markers.", "Check Content-Security-Policy enforcement."],
            "ssrf": ["Verify server-side URL parsing and egress IP allowlists without querying internal metadata services.", "Inspect redirect handling."],
            "sqli": ["Inspect parameterized query usage and error handling safely without destructive payloads.", "Review ORM query construction."],
        }
        matched_key = next((k for k in safe_checks if k in vtype), None)
        hypotheses = safe_checks.get(
            matched_key,
            [
                "Review trust boundaries, authentication middleware, and input validation rules.",
                "Verify state transitions and server-side authorization checks using non-destructive test inputs.",
            ],
        )
        return (
            {
                "mode": "deterministic_local_analysis",
                "target_vulnerability_class": finding.vulnerability_type if finding else vtype,
                "safe_verification_hypotheses": hypotheses,
                "safety_constraint": "Advisory only — FLAW AI never executes payloads autonomously.",
            },
            f"Generated {len(hypotheses)} safe non-destructive verification hypothesis(es).",
        )

    if agent_key == "evidence_analyst":
        finding = db.get(Finding, finding_id) if finding_id else None
        if not finding or finding.workspace_id != workspace_id:
            return (
                {"mode": "deterministic_local_analysis", "advisory": "Provide a finding_id to audit evidence completeness."},
                "Missing finding_id.",
            )
        ev_items = db.scalars(
            select(Evidence).where(Evidence.finding_id == finding.id, Evidence.deleted_at.is_(None))
        ).all()
        missing = []
        if not finding.reproduction_steps.strip():
            missing.append("reproduction_steps")
        if not finding.affected_endpoint.strip():
            missing.append("affected_endpoint")
        if not finding.impact.strip():
            missing.append("impact")
        if not ev_items:
            missing.append("evidence_artifacts")
        return (
            {
                "mode": "deterministic_local_analysis",
                "finding_id": finding.id,
                "evidence_count": len(ev_items),
                "missing_sections": missing,
                "ready_for_report": len(missing) == 0,
            },
            f"Evidence completeness audit found {len(missing)} missing item(s) across {len(ev_items)} evidence record(s).",
        )

    if agent_key == "duplicate_analyst":
        finding = db.get(Finding, finding_id) if finding_id else None
        if not finding or finding.workspace_id != workspace_id:
            return (
                {"mode": "deterministic_local_analysis", "advisory": "Provide a finding_id to compare fingerprints."},
                "Missing finding_id.",
            )
        cands = find_duplicate_candidates(db, workspace_id, finding)
        return (
            {
                "mode": "deterministic_local_analysis",
                "finding_id": finding.id,
                "candidate_count": len(cands),
                "candidates": cands,
                "advisory": "Recommendations only; researcher must confirm duplicate status.",
            },
            f"Compared finding against workspace fingerprints and detected {len(cands)} candidate(s).",
        )

    if agent_key == "report_analyst":
        finding = db.get(Finding, finding_id) if finding_id else None
        if not finding or finding.workspace_id != workspace_id:
            return (
                {"mode": "deterministic_local_analysis", "advisory": "Provide finding_id to review report readiness."},
                "Missing finding_id.",
            )
        prog = db.get(Program, finding.program_id) if finding.program_id else None
        ev_items = db.scalars(
            select(Evidence).where(Evidence.finding_id == finding.id, Evidence.deleted_at.is_(None))
        ).all()
        _, sanitized = render_finding_markdown(finding, prog, ev_items)
        checks = {
            "has_title": bool(finding.title.strip()),
            "has_reproduction_steps": len(finding.reproduction_steps.strip()) > 15,
            "has_impact": len(finding.impact.strip()) > 10,
            "has_remediation": len(finding.remediation.strip()) > 10,
            "has_evidence": len(ev_items) > 0,
        }
        return (
            {
                "mode": "deterministic_local_analysis",
                "quality_checks": checks,
                "draft_preview_markdown": sanitized[:2000],
                "human_confirmation_required": True,
            },
            "Audited report structure and generated sanitized draft preview.",
        )

    if agent_key == "workflow_analyst":
        if not program_id:
            return (
                {"mode": "deterministic_local_analysis", "advisory": "Provide program_id to propose a workflow plan."},
                "Missing program_id.",
            )
        plan = generate_research_plan(
            db,
            workspace_id=workspace_id,
            program_id=program_id,
            objective=question or "Authorized baseline reconnaissance and verification",
        )
        suggested_nodes = [
            {"type": "manual_trigger", "label": "Start Authorized Research"},
            {"type": "scope_validator", "label": "Scope Guardian Gate"},
            {"type": "dns_intelligence", "label": "Passive DNS Intel"},
            {"type": "human_review", "label": "Approve Active Inspection"},
            {"type": "http_metadata_collection", "label": "HTTP Metadata Probe"},
            {"type": "research_activity_output", "label": "Record Research Activity"},
        ]
        return (
            {
                "mode": "deterministic_local_analysis",
                "research_plan": plan,
                "suggested_workflow_nodes": suggested_nodes,
            },
            f"Converted research plan into {len(suggested_nodes)}-node Scope-Guardian-gated workflow blueprint.",
        )

    # security_policy_analyst
    issues = []
    if not program_id:
        issues.append("No program_id specified; Scope Guardian will DENY any target operation.")
    else:
        prog = db.get(Program, program_id)
        if not prog or prog.workspace_id != workspace_id:
            issues.append("Program does not exist in workspace.")
        else:
            policy = db.scalar(select(ProgramPolicy).where(ProgramPolicy.program_id == prog.id))
            entries = db.scalars(select(ScopeEntry).where(ScopeEntry.program_id == prog.id)).all()
            if not entries:
                issues.append("Program has zero scope entries.")
            if policy and policy.expires_at is None:
                issues.append("Policy expiration date is not set (recommended to set explicit authorization expiry).")
            if policy and not policy.require_approval_for_active:
                issues.append("Active scan approval gate is disabled on this policy.")
    return (
        {
            "mode": "deterministic_local_analysis",
            "policy_warnings": issues,
            "enforcement_disclaimer": "AI policy analysis is advisory only; deterministic Scope Guardian enforces all access decisions.",
        },
        f"Security Policy Analyst identified {len(issues)} advisory policy observation(s).",
    )


def execute_ai_agent(
    db: Session,
    *,
    workspace_id: str,
    user_id: str,
    agent_key: str,
    question: str,
    context: dict[str, Any],
    provider_id_override: str | None = None,
) -> AiExecutionLog:
    agent = db.scalar(
        select(AiAgent).where(
            AiAgent.workspace_id == workspace_id,
            AiAgent.agent_key == agent_key,
            AiAgent.is_enabled.is_(True),
        )
    )
    if agent is None:
        raise ValueError(f"Enabled AI agent '{agent_key}' not found in workspace")

    provider = None
    if provider_id_override:
        provider = db.scalar(
            select(ModelProvider).where(
                ModelProvider.id == provider_id_override,
                ModelProvider.workspace_id == workspace_id,
                ModelProvider.is_enabled.is_(True),
            )
        )
    if provider is None and agent.model_provider_id:
        provider = db.get(ModelProvider, agent.model_provider_id)
    if provider is None:
        provider = db.scalar(
            select(ModelProvider).where(
                ModelProvider.workspace_id == workspace_id,
                ModelProvider.is_default.is_(True),
            )
        )

    provider_type = provider.provider_type if provider else "local_policy_analyzer"
    base_url = provider.base_url if provider else ""
    model_name = agent.model_name or (provider.default_model if provider else "flaw-rule-reasoner-v1")

    api_key: str | None = None
    if provider and provider.credential_id:
        cred = db.get(Credential, provider.credential_id)
        if cred and cred.deleted_at is None:
            secret_dict = decrypt_secret(cred.encrypted_payload)
            api_key = secret_dict.get("api_key") or secret_dict.get("token")

    memories = db.scalars(
        select(ResearchMemory)
        .where(ResearchMemory.workspace_id == workspace_id, ResearchMemory.deleted_at.is_(None))
        .order_by(ResearchMemory.updated_at.desc())
        .limit(5)
    ).all()
    memory_ctx = [{"title": m.title, "category": m.category, "summary": m.summary[:280]} for m in memories]

    det_payload, det_explanation = _deterministic_agent_analysis(
        db,
        agent_key=agent_key,
        workspace_id=workspace_id,
        context=context,
        question=question,
    )
    sanitized_context = redact_secrets({**context, "recent_research_memory": memory_ctx})
    rendered_prompt = (
        f"Question: {question}\n"
        f"Context: {sanitized_context}\n"
        f"Deterministic Pre-Check: {det_explanation}"
    )

    started = time.monotonic()
    completion = call_model_provider(
        provider_type=provider_type,
        base_url=base_url,
        model_name=model_name,
        system_prompt=agent.system_prompt,
        user_prompt=rendered_prompt,
        temperature=agent.temperature,
        api_key=api_key,
        deterministic_payload=det_payload,
    )
    duration_ms = int((time.monotonic() - started) * 1000)

    log_entry = AiExecutionLog(
        workspace_id=workspace_id,
        agent_id=agent.id,
        user_id=user_id,
        provider_used=completion.provider_used,
        model_used=completion.model_used,
        input_context_json=sanitized_context,
        prompt_rendered=redact_secrets(rendered_prompt),
        output_json=completion.structured,
        explanation=det_explanation if completion.provider_used == "local_policy_analyzer" else f"Generated via {completion.provider_used} ({completion.model_used}).",
        prompt_tokens=completion.prompt_tokens,
        completion_tokens=completion.completion_tokens,
        estimated_cost_usd=completion.estimated_cost_usd,
        approval_status="advisory_only",
        duration_ms=duration_ms,
    )
    db.add(log_entry)
    record_audit_event(
        db,
        action=f"ai.agent.execute.{agent_key}",
        resource_type="ai_agent",
        resource_id=agent.id,
        workspace_id=workspace_id,
        actor_user_id=user_id,
        details={
            "provider": completion.provider_used,
            "model": completion.model_used,
            "tokens": completion.prompt_tokens + completion.completion_tokens,
        },
    )
    db.flush()
    return log_entry
