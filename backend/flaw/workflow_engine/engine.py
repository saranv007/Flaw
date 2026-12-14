from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
import re
import ssl
import socket
import time
from collections import defaultdict
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from flaw.adapters.registry import tool_registry
from flaw.agents.orchestrator import execute_ai_agent
from flaw.config import get_settings
from flaw.core.asset_ingestor import ingest_normalized_assets, upsert_graph_node
from flaw.core.audit import emit_notification, record_audit_event
from flaw.core.fingerprint import find_duplicate_candidates, upsert_fingerprint_for_finding
from flaw.core.report_engine import render_finding_markdown
from flaw.core.scope_guardian import ScopeGuardian
from flaw.core.security import (
    decrypt_secret,
    ensure_safe_storage_path,
    ensure_utc,
    redact_secrets,
    sanitize_filename,
    sha256_bytes,
    sign_webhook_payload,
    utcnow,
    validate_outbound_url,
)
from flaw.core.ws_manager import ws_manager
from flaw.models.bounty import Asset, Program, ProgramPolicy, ScopeEntry
from flaw.models.intelligence import ApprovalRequest, Evidence, Finding, ResearchMemory
from flaw.models.management import Report
from flaw.models.tools import Credential
from flaw.models.workflows import (
    ExecutionLog,
    ExecutionVariable,
    NodeExecution,
    WorkflowEdge,
    WorkflowExecution,
    WorkflowNode,
)
from flaw.workflow_engine.sandbox import evaluate_sandbox_expression, execute_sandbox_statements

SECRET_SCAN_PATTERNS = [
    ("github_pat", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
]


def _broadcast_nowait(workspace_id: str, event: str, payload: dict[str, Any]) -> None:
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(ws_manager.broadcast(workspace_id, event, payload))
    except RuntimeError:
        pass


def _record_variable(
    db: Session,
    workspace_id: str,
    execution_id: str,
    key: str,
    value: Any,
    source_node_key: str,
) -> None:
    if execution_id == "__test_node__":
        return
    sanitized = redact_secrets({"val": value})["val"]
    existing = db.scalar(
        select(ExecutionVariable).where(
            ExecutionVariable.execution_id == execution_id,
            ExecutionVariable.key == key[:120],
        )
    )
    if existing is None:
        db.add(
            ExecutionVariable(
                workspace_id=workspace_id,
                execution_id=execution_id,
                key=key[:120],
                value_json={"value": sanitized},
                source_node_key=source_node_key,
            )
        )
    else:
        existing.value_json = {"value": sanitized}
        existing.source_node_key = source_node_key


def _execute_single_node(
    db: Session,
    *,
    ws_id: str,
    execution_id: str,
    workflow_id: str,
    project_id: str | None,
    default_program_id: str | None,
    triggered_by: str,
    node_key: str,
    node_type: str,
    category: str,
    label: str,
    cfg: dict[str, Any],
    requires_approval: bool,
    credential_id: str | None,
    current_data: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    """Execute one workflow node and return (output_payload, chosen_branch_handle)."""
    program_id = cfg.get("program_id") or default_program_id or current_data.get("program_id")
    target = str(cfg.get("target") or current_data.get("target") or "").strip()

    # Visual group container (no-op passthrough)
    if node_type == "group_box":
        return current_data, "out"

    # A. Triggers
    if category == "trigger":
        return {"triggered": True, "trigger_type": node_type, **current_data}, "out"

    # B. Scope & Authorization
    if node_type == "human_review" or (requires_approval and execution_id != "__test_node__"):
        approval_id = current_data.get("approval_id") or cfg.get("approval_id")
        approved_req = None
        if approval_id:
            approved_req = db.scalar(
                select(ApprovalRequest).where(
                    ApprovalRequest.id == approval_id,
                    ApprovalRequest.workspace_id == ws_id,
                    ApprovalRequest.status == "approved",
                )
            )
        if approved_req is None and execution_id != "__test_node__":
            approved_req = db.scalar(
                select(ApprovalRequest).where(
                    ApprovalRequest.workspace_id == ws_id,
                    ApprovalRequest.operation_type == "workflow_node",
                    ApprovalRequest.tool_or_agent_id == f"{execution_id}:{node_key}",
                    ApprovalRequest.status == "approved",
                )
            )
        if approved_req is None:
            if execution_id == "__test_node__":
                return {**current_data, "test_notice": "Human Authorization Gate would pause execution for reviewer approval."}, "out"
            req = ApprovalRequest(
                workspace_id=ws_id,
                program_id=program_id,
                operation_type="workflow_node",
                target_identifier=target or workflow_id,
                tool_or_agent_id=f"{execution_id}:{node_key}",
                justification=str(cfg.get("justification") or f"Approval required for workflow node '{label}'"),
                context_json={"execution_id": execution_id, "node_key": node_key},
                status="pending",
                requested_by=triggered_by,
            )
            db.add(req)
            db.flush()
            emit_notification(
                db,
                workspace_id=ws_id,
                user_id=triggered_by,
                title=f"Workflow waiting for approval: {label}",
                message=f"Execution {execution_id[:8]} awaits approval (request {req.id[:8]}).",
                category="workflow",
                severity="warning",
                link_path="/executions",
            )
            return {"_pause_for_approval": True, "approval_request_id": req.id}, "out"
        return {**current_data, "approval_id": approved_req.id, "approved": True}, "out"

    if node_type in {"scope_validator", "exclusion_checker"}:
        res = ScopeGuardian.evaluate(
            db,
            workspace_id=ws_id,
            program_id=program_id,
            target=target,
            tool_id=str(cfg.get("tool_id") or "flaw_dns_intel"),
            operation_mode=str(cfg.get("operation_mode") or "passive"),
            approval_id=current_data.get("approval_id"),
            actor_user_id=triggered_by,
        )
        return {**current_data, **res.to_dict()}, "out"

    if node_type == "domain_allowlist":
        allowed_raw = str(cfg.get("domains") or "").split(",")
        patterns = [p.strip().lower() for p in allowed_raw if p.strip()]
        host = (urlparse(target).hostname if "://" in target else target.split("/")[0]).lower()
        ok = any(
            (host != p[2:] and host.endswith("." + p[2:])) if p.startswith("*.") else host == p
            for p in patterns
        )
        return {**current_data, "allowed": ok, "reason": f"Domain '{host}' allowlist check: {ok}"}, "out"

    if node_type == "ip_cidr_validator":
        cidrs = [c.strip() for c in str(cfg.get("cidrs") or "").split(",") if c.strip()]
        ok = False
        try:
            ip_obj = ipaddress.ip_address(target.strip())
            ok = any(ip_obj in ipaddress.ip_network(c, strict=False) for c in cidrs)
        except ValueError:
            ok = False
        return {**current_data, "allowed": ok, "reason": f"IP/CIDR validation for '{target}': {ok}"}, "out"

    if node_type == "url_path_validator":
        path = urlparse(target).path if "://" in target else "/"
        excluded = [p.strip() for p in str(cfg.get("excluded_paths") or "/admin,/logout").split(",") if p.strip()]
        blocked = any(path.startswith(ex) for ex in excluded)
        return {**current_data, "allowed": not blocked, "path": path}, "out"

    if node_type == "policy_expiry_checker":
        if not program_id:
            return {**current_data, "allowed": False, "reason": "No program_id selected"}, "out"
        policy = db.scalar(select(ProgramPolicy).where(ProgramPolicy.program_id == program_id))
        exp = ensure_utc(policy.expires_at) if policy else None
        expired = bool(exp and utcnow() > exp)
        return {**current_data, "allowed": not expired, "policy_expired": expired}, "out"

    if node_type == "rate_limit_controller":
        req_rpm = int(cfg.get("rate_rpm") or current_data.get("rate_rpm") or 20)
        req_conc = int(cfg.get("concurrency") or current_data.get("concurrency") or 1)
        policy = db.scalar(select(ProgramPolicy).where(ProgramPolicy.program_id == program_id)) if program_id else None
        max_rpm = policy.max_rate_rpm if policy else 30
        max_conc = policy.max_concurrency if policy else 2
        return {
            **current_data,
            "rate_rpm": min(req_rpm, max_rpm),
            "concurrency": min(req_conc, max_conc),
        }, "out"

    # C. Reconnaissance
    if node_type in {"subdomain_discovery", "dns_lookup", "dns_intelligence", "http_metadata_collection", "historical_url_discovery", "port_scan", "service_detection"}:
        adapter_map = {
            "subdomain_discovery": (str(cfg.get("adapter") or "flaw_ct_intel"), "query_ct"),
            "dns_lookup": ("flaw_dns_intel", "resolve_dns"),
            "dns_intelligence": ("flaw_dns_intel", "resolve_dns"),
            "http_metadata_collection": ("flaw_http_headers", "inspect_headers"),
            "historical_url_discovery": (str(cfg.get("adapter") or "gau"), "historical_urls"),
            "port_scan": ("naabu", "scan_ports"),
            "service_detection": ("nmap", "service_discovery"),
        }
        integration_id, default_op = adapter_map[node_type]
        res, scope_eval = tool_registry.execute_adapter(
            db,
            workspace_id=ws_id,
            actor_user_id=triggered_by,
            integration_id=integration_id,
            operation=str(cfg.get("operation") or default_op),
            params={"target": target, **cfg},
            program_id=program_id,
            approval_id=current_data.get("approval_id"),
            credential_id=credential_id,
        )
        if not res.success:
            raise RuntimeError(f"Tool '{integration_id}' blocked or failed: {res.error or res.summary}")
        return {
            **current_data,
            "tool": integration_id,
            "scope_evaluation": scope_eval,
            "normalized_assets": res.normalized_assets,
            "normalized_observations": res.normalized_observations,
            "tool_summary": res.summary,
        }, "out"

    if node_type == "technology_detection":
        assets = db.scalars(select(Asset).where(Asset.workspace_id == ws_id, Asset.deleted_at.is_(None))).all()
        techs = sorted({t for a in assets for t in (a.technologies_json or [])})
        return {**current_data, "technologies": techs}, "out"

    if node_type == "url_intelligence":
        urls = [a.get("value") for a in current_data.get("normalized_assets", []) if a.get("asset_type") == "url"]
        return {**current_data, "urls": urls}, "out"

    if node_type == "asset_normalization":
        raw_assets = list(current_data.get("normalized_assets", []))
        normed = [
            {**a, "value": str(a.get("value", "")).strip().lower().rstrip("/")}
            for a in raw_assets
            if a.get("value")
        ]
        return {**current_data, "normalized_assets": normed}, "out"

    if node_type == "duplicate_asset_detection":
        existing_vals = {
            a.normalized_value
            for a in db.scalars(select(Asset).where(Asset.workspace_id == ws_id, Asset.deleted_at.is_(None))).all()
        }
        incoming = list(current_data.get("normalized_assets", []))
        new_only = [a for a in incoming if str(a.get("value", "")).strip().lower().rstrip("/") not in existing_vals]
        return {**current_data, "new_assets": new_only, "duplicate_asset_count": len(incoming) - len(new_only)}, "out"

    # D. Analysis
    if node_type in {"vulnerability_template_scanner", "dependency_analysis"}:
        default_tool = "nuclei" if node_type == "vulnerability_template_scanner" else "trivy"
        integration_id = str(cfg.get("adapter") or default_tool)
        res, scope_eval = tool_registry.execute_adapter(
            db,
            workspace_id=ws_id,
            actor_user_id=triggered_by,
            integration_id=integration_id,
            operation="run",
            params={"target": target, **cfg},
            program_id=program_id,
            approval_id=current_data.get("approval_id"),
            credential_id=credential_id,
        )
        if not res.success:
            raise RuntimeError(f"Analyzer '{integration_id}' blocked or failed: {res.error or res.summary}")
        return {**current_data, "scope_evaluation": scope_eval, "normalized_observations": res.normalized_observations}, "out"

    if node_type in {"security_header_analysis", "configuration_analysis"}:
        obs = list(current_data.get("normalized_observations", []))
        gaps = []
        for item in obs:
            if item.get("missing_security_headers"):
                gaps.extend(item["missing_security_headers"])
        return {**current_data, "missing_security_headers": sorted(set(gaps)), "posture_score": max(0, 100 - len(set(gaps)) * 15)}, "out"

    if node_type == "tls_configuration_check":
        if not target:
            raise RuntimeError("TLS check requires 'target' hostname")
        scope_res = ScopeGuardian.evaluate(
            db,
            workspace_id=ws_id,
            program_id=program_id,
            target=target,
            tool_id="flaw_dns_intel",
            operation_mode="passive",
            actor_user_id=triggered_by,
        )
        if not scope_res.allowed:
            raise RuntimeError(f"Scope Guardian denied TLS check: {scope_res.reason}")
        host = urlparse(target).hostname if "://" in target else target.split("/")[0]
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    tls_ver = ssock.version()
            return {**current_data, "tls_version": tls_ver, "tls_subject": cert.get("subject"), "tls_not_after": cert.get("notAfter")}, "out"
        except Exception as exc:
            raise RuntimeError(f"TLS handshake failed for {host}: {exc}") from exc

    if node_type == "secret_detection":
        blob = json.dumps(current_data)
        hits = [name for name, pat in SECRET_SCAN_PATTERNS if pat.search(blob)]
        return {**redact_secrets(current_data), "secret_types_detected": hits, "secrets_redacted": len(hits) > 0}, "out"

    if node_type == "technology_risk_analysis":
        techs = current_data.get("technologies", [])
        return {**current_data, "technology_count": len(techs), "risk_notes": [f"Review CVE advisories for {t}" for t in techs[:10]]}, "out"

    if node_type == "risk_classification":
        missing_count = len(current_data.get("missing_security_headers", []))
        sev = "medium" if missing_count >= 3 else "low" if missing_count >= 1 else "info"
        return {**current_data, "classified_severity": sev}, "out"

    if node_type == "finding_normalizer":
        fid = cfg.get("finding_id") or current_data.get("finding_id")
        if fid:
            finding = db.get(Finding, fid)
            if finding and finding.workspace_id == ws_id:
                fp = upsert_fingerprint_for_finding(db, finding)
                return {**current_data, "fingerprint_hash": fp.fingerprint_hash}, "out"
        return current_data, "out"

    if node_type == "evidence_collection":
        return {**redact_secrets(current_data), "evidence_packaged": True}, "out"

    # E. Logic
    if node_type == "if_branch":
        expr = str(cfg.get("expression") or "True")
        passed = bool(evaluate_sandbox_expression(expr, {"data": current_data}))
        return {**current_data, "condition_result": passed}, ("true" if passed else "false")

    if node_type == "switch_branch":
        field = str(cfg.get("field") or "status")
        val = str(current_data.get(field, "default"))
        return {**current_data, "switch_value": val}, val

    if node_type in {"merge", "retry", "error_handler"}:
        return current_data, "out"

    if node_type == "stop_workflow":
        return {**current_data, "_stop_branch": True}, "out"

    if node_type == "filter":
        key = str(cfg.get("list_key") or "normalized_assets")
        expr = str(cfg.get("expression") or "True")
        items = list(current_data.get(key, []))[:100]
        kept = [item for item in items if bool(evaluate_sandbox_expression(expr, {"item": item, "data": current_data}))]
        return {**current_data, key: kept}, "out"

    if node_type == "sort":
        key = str(cfg.get("list_key") or "normalized_assets")
        skey = str(cfg.get("sort_key") or "value")
        items = sorted(list(current_data.get(key, [])), key=lambda x: str(x.get(skey, "")) if isinstance(x, dict) else str(x))
        return {**current_data, key: items}, "out"

    if node_type == "limit":
        key = str(cfg.get("list_key") or "normalized_assets")
        lim = max(1, min(100, int(cfg.get("limit") or 25)))
        items = list(current_data.get(key, []))[:lim]
        return {**current_data, key: items}, "out"

    if node_type == "loop":
        key = str(cfg.get("list_key") or "normalized_assets")
        items = list(current_data.get(key, []))[:25]
        return {**current_data, key: items, "loop_count": len(items)}, "out"

    if node_type == "wait":
        delay = min(float(cfg.get("seconds", 0.1)), 5.0)
        if delay > 0:
            time.sleep(delay)
        return current_data, "out"

    if node_type == "compare":
        k1 = str(cfg.get("left_key") or "a")
        k2 = str(cfg.get("right_key") or "b")
        return {**current_data, "equal": current_data.get(k1) == current_data.get(k2)}, "out"

    if node_type == "transform":
        mapping = dict(cfg.get("mapping") or {})
        mapped = {out_k: current_data.get(in_k) for out_k, in_k in mapping.items()}
        return {**current_data, **mapped}, "out"

    if node_type == "code_sandbox":
        code = str(cfg.get("code") or "output = data")
        res = execute_sandbox_statements(code, {"data": current_data})
        return {**current_data, **res}, "out"

    # F. AI Intelligence
    if node_type in {"ai_analyst", "program_policy_parser", "research_summarizer", "finding_classifier", "duplicate_checker", "evidence_analyst", "report_generator"}:
        agent_key_map = {
            "ai_analyst": str(cfg.get("agent_key") or "recon_analyst"),
            "program_policy_parser": "program_analyst",
            "research_summarizer": "workflow_analyst",
            "finding_classifier": "vulnerability_research_analyst",
            "duplicate_checker": "duplicate_analyst",
            "evidence_analyst": "evidence_analyst",
            "report_generator": "report_analyst",
        }
        if node_type == "duplicate_checker" and current_data.get("finding_id"):
            f = db.get(Finding, current_data["finding_id"])
            if f and f.workspace_id == ws_id:
                return {**current_data, "duplicate_candidates": find_duplicate_candidates(db, ws_id, f)}, "out"

        log = execute_ai_agent(
            db,
            workspace_id=ws_id,
            user_id=triggered_by,
            agent_key=agent_key_map[node_type],
            question=str(cfg.get("question") or f"Workflow node {label}"),
            context={"program_id": program_id, "finding_id": current_data.get("finding_id"), "target": target},
        )
        return {**current_data, "ai_output": log.output_json, "ai_explanation": log.explanation}, "out"

    # G. Integrations
    if node_type in {"rest_api_connector", "n8n_webhook", "slack_connector", "discord_connector", "email_connector"}:
        url = str(cfg.get("url") or "")
        if credential_id and not url:
            cred = db.get(Credential, credential_id)
            if cred and cred.workspace_id == ws_id:
                secret = decrypt_secret(cred.encrypted_payload)
                url = str(secret.get("webhook_url") or secret.get("url") or "")
        if node_type == "email_connector" and not url:
            return {**current_data, "email_prepared": True, "sanitized_summary": redact_secrets(current_data)}, "out"
        if not url:
            raise RuntimeError(f"{node_type} requires a target URL or credential")
        validate_outbound_url(url, allow_local=bool(cfg.get("allow_local", False)))
        body = redact_secrets({"event": "flaw.workflow", "execution_id": execution_id, "data": current_data})
        raw_bytes = json.dumps(body).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if cfg.get("hmac_secret"):
            headers["X-Flaw-Signature"] = sign_webhook_payload(str(cfg["hmac_secret"]), raw_bytes)
        resp = httpx.post(url, content=raw_bytes, headers=headers, timeout=10.0)
        return {**current_data, "webhook_status": resp.status_code}, "out"

    if node_type in {"hackerone_connector", "github_connector", "local_tool_adapter"}:
        adapter_id = (
            "hackerone"
            if node_type == "hackerone_connector"
            else "github"
            if node_type == "github_connector"
            else str(cfg.get("integration_id") or "flaw_dns_intel")
        )
        res, _ = tool_registry.execute_adapter(
            db,
            workspace_id=ws_id,
            actor_user_id=triggered_by,
            integration_id=adapter_id,
            operation=str(cfg.get("operation") or "run"),
            params={"target": target, **cfg},
            program_id=program_id,
            approval_id=current_data.get("approval_id"),
            credential_id=credential_id,
        )
        if not res.success:
            raise RuntimeError(res.error or res.summary)
        return {**current_data, "integration_observations": res.normalized_observations}, "out"

    if node_type == "postgresql":
        asset_count = db.scalar(select(func.count(Asset.id)).where(Asset.workspace_id == ws_id, Asset.deleted_at.is_(None))) or 0
        finding_count = db.scalar(select(func.count(Finding.id)).where(Finding.workspace_id == ws_id, Finding.deleted_at.is_(None))) or 0
        return {**current_data, "db_summary": {"assets": asset_count, "findings": finding_count}}, "out"

    # H. Outputs
    if node_type == "database_output":
        assets = current_data.get("normalized_assets") or []
        if assets and execution_id != "__test_node__":
            ing = ingest_normalized_assets(
                db,
                workspace_id=ws_id,
                program_id=program_id,
                project_id=project_id,
                assets_data=assets,
                in_scope=True,
            )
            return {**current_data, "ingested": ing}, "out"
        return {**current_data, "ingested": {"created": 0, "updated": 0}}, "out"

    if node_type == "save_finding":
        if execution_id == "__test_node__":
            return {**current_data, "finding_preview": True}, "out"
        finding = Finding(
            workspace_id=ws_id,
            project_id=project_id,
            program_id=program_id,
            title=str(cfg.get("title") or f"Workflow Observation ({target or label})"),
            vulnerability_type=str(cfg.get("vulnerability_type") or "Security Misconfiguration"),
            severity=str(current_data.get("classified_severity") or cfg.get("severity") or "info"),
            affected_asset=target,
            summary=json.dumps(redact_secrets(current_data))[:1500],
            created_by=triggered_by,
        )
        db.add(finding)
        db.flush()
        upsert_fingerprint_for_finding(db, finding)
        return {**current_data, "finding_id": finding.id}, "out"

    if node_type == "evidence_vault_output":
        sanitized = redact_secrets(current_data)
        if execution_id == "__test_node__":
            return {**current_data, "evidence_preview": sanitized}, "out"
        raw = json.dumps(sanitized, indent=2).encode("utf-8")
        fname = sanitize_filename(f"exec_{execution_id[:8]}_{node_key}.json")
        storage_key = f"{ws_id}/{execution_id}_{fname}"
        fpath = ensure_safe_storage_path(get_settings().evidence_dir, storage_key)
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_bytes(raw)
        ev = Evidence(
            workspace_id=ws_id,
            project_id=project_id,
            title=str(cfg.get("title") or f"Workflow Output ({label})"),
            evidence_type="json",
            file_name=fname,
            storage_key=storage_key,
            content_type="application/json",
            size_bytes=len(raw),
            sha256_hash=sha256_bytes(raw),
            provenance=f"workflow_execution:{execution_id}",
            uploaded_by=triggered_by,
            captured_at=utcnow(),
        )
        db.add(ev)
        db.flush()
        return {**current_data, "evidence_id": ev.id}, "out"

    if node_type == "report_draft_output":
        fid = cfg.get("finding_id") or current_data.get("finding_id")
        if not fid:
            return {**current_data, "report_skipped": "No finding_id provided"}, "out"
        finding = db.get(Finding, fid)
        if not finding or finding.workspace_id != ws_id:
            return {**current_data, "report_skipped": "Finding not found"}, "out"
        prog = db.get(Program, finding.program_id) if finding.program_id else None
        ev_items = db.scalars(select(Evidence).where(Evidence.finding_id == finding.id, Evidence.deleted_at.is_(None))).all()
        md, san = render_finding_markdown(finding, prog, ev_items)
        rep = Report(
            workspace_id=ws_id,
            finding_id=finding.id,
            program_id=finding.program_id,
            title=f"Draft: {finding.title}",
            status="draft",
            markdown_content=md,
            sanitized_content=san,
            created_by=triggered_by,
        )
        db.add(rep)
        db.flush()
        return {**current_data, "report_id": rep.id}, "out"

    if node_type == "notification_output":
        if execution_id != "__test_node__":
            emit_notification(
                db,
                workspace_id=ws_id,
                user_id=triggered_by,
                title=str(cfg.get("title") or f"Workflow Alert: {label}"),
                message=str(cfg.get("message") or current_data.get("reason") or "Workflow notification triggered."),
                category="workflow",
                severity=str(cfg.get("severity") or "info"),
                link_path="/executions",
            )
        return {**current_data, "notified": True}, "out"

    if node_type == "research_activity_output":
        if execution_id == "__test_node__":
            return {**current_data, "note_preview": True}, "out"
        mem = ResearchMemory(
            workspace_id=ws_id,
            program_id=program_id,
            category=str(cfg.get("category") or "tool_result"),
            title=str(cfg.get("title") or f"Workflow Run {execution_id[:8]}"),
            summary=json.dumps(redact_secrets(current_data))[:2000],
            source_entity_type="workflow_execution",
            source_entity_id=execution_id,
            created_by=triggered_by,
        )
        db.add(mem)
        db.flush()
        return {**current_data, "research_memory_id": mem.id}, "out"

    if node_type == "export_json":
        return {**current_data, "exported_json": redact_secrets(current_data)}, "out"

    if node_type == "export_csv":
        buf = io.StringIO()
        items = current_data.get("normalized_assets") or []
        if items and isinstance(items[0], dict):
            keys = sorted({k for row in items for k in row.keys()})
            writer = csv.DictWriter(buf, fieldnames=keys)
            writer.writeheader()
            writer.writerows(items)
        return {**current_data, "exported_csv": buf.getvalue()}, "out"

    if node_type == "update_research_graph":
        if target and execution_id != "__test_node__":
            upsert_graph_node(db, workspace_id=ws_id, node_type="domain", entity_id=target.lower(), label=target)
        return {**current_data, "graph_updated": True}, "out"

    return current_data, "out"


def test_single_node(
    db: Session,
    *,
    workspace_id: str,
    user_id: str,
    workflow_id: str,
    program_id: str | None,
    node_payload: dict[str, Any],
    input_payload: dict[str, Any],
) -> dict[str, Any]:
    started = time.monotonic()
    try:
        out, branch = _execute_single_node(
            db,
            ws_id=workspace_id,
            execution_id="__test_node__",
            workflow_id=workflow_id,
            project_id=None,
            default_program_id=program_id,
            triggered_by=user_id,
            node_key=str(node_payload.get("node_key") or "test_node"),
            node_type=str(node_payload.get("node_type") or "manual_trigger"),
            category=str(node_payload.get("category") or "trigger"),
            label=str(node_payload.get("label") or "Test Node"),
            cfg=dict(node_payload.get("config") or {}),
            requires_approval=bool(node_payload.get("requires_approval", False)),
            credential_id=node_payload.get("credential_id"),
            current_data=dict(input_payload or {}),
        )
        return {
            "success": True,
            "branch": branch,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "output": redact_secrets(out),
            "error": None,
        }
    except Exception as exc:
        return {
            "success": False,
            "branch": "error",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "output": {},
            "error": str(exc),
        }


def run_workflow_execution(db: Session, execution_id: str, resume_from_node_key: str | None = None) -> WorkflowExecution:
    execution = db.get(WorkflowExecution, execution_id)
    if execution is None:
        raise ValueError("Execution not found")

    if execution.cancellation_requested or execution.status == "cancelled":
        execution.status = "cancelled"
        execution.finished_at = utcnow()
        db.flush()
        return execution

    nodes = db.scalars(
        select(WorkflowNode).where(WorkflowNode.workflow_version_id == execution.workflow_version_id)
    ).all()
    edges = db.scalars(
        select(WorkflowEdge).where(WorkflowEdge.workflow_version_id == execution.workflow_version_id)
    ).all()
    if not nodes:
        execution.status = "failed"
        execution.error_message = "Workflow version contains zero nodes"
        execution.finished_at = utcnow()
        db.flush()
        return execution

    node_map = {n.node_key: n for n in nodes}
    outgoing: dict[str, list[WorkflowEdge]] = defaultdict(list)
    incoming_counts: dict[str, int] = {n.node_key: 0 for n in nodes}
    for e in edges:
        outgoing[e.source_node_key].append(e)
        if e.target_node_key in incoming_counts:
            incoming_counts[e.target_node_key] += 1

    execution.status = "running"
    if execution.started_at is None:
        execution.started_at = utcnow()
    node_states = dict(execution.node_states_json or {})
    run_start = time.monotonic()

    for k, v in (execution.inputs_json or {}).items():
        _record_variable(db, execution.workspace_id, execution.id, f"input.{k}", v, "trigger")

    _broadcast_nowait(execution.workspace_id, "execution.started", {"execution_id": execution.id})

    if resume_from_node_key and resume_from_node_key in node_map:
        queue: list[tuple[str, dict[str, Any]]] = [
            (resume_from_node_key, dict(execution.outputs_json or execution.inputs_json or {}))
        ]
    else:
        roots = [n.node_key for n in nodes if incoming_counts[n.node_key] == 0]
        if not roots:
            roots = [nodes[0].node_key]
        queue = [(r, dict(execution.inputs_json or {})) for r in roots]

    steps_executed = 0
    max_steps = 120
    last_output = dict(execution.outputs_json or execution.inputs_json or {})

    while queue:
        db.refresh(execution)
        if execution.cancellation_requested or execution.status == "cancelled":
            execution.status = "cancelled"
            execution.finished_at = utcnow()
            db.flush()
            return execution
        if execution.status == "paused":
            db.flush()
            return execution

        steps_executed += 1
        if steps_executed > max_steps:
            execution.status = "failed"
            execution.error_message = f"Exceeded maximum DAG step limit ({max_steps})"
            execution.finished_at = utcnow()
            db.flush()
            return execution

        node_key, input_payload = queue.pop(0)
        node = node_map.get(node_key)
        if node is None:
            continue

        n_start_dt = utcnow()
        n_start = time.monotonic()
        attempts = max(1, node.retry_count + 1)
        out_payload: dict[str, Any] = {}
        branch = "out"
        last_err: str | None = None
        retry_history: list[dict[str, Any]] = []
        attempt_used = 0

        for attempt in range(1, attempts + 1):
            attempt_used = attempt
            try:
                out_payload, branch = _execute_single_node(
                    db,
                    ws_id=execution.workspace_id,
                    execution_id=execution.id,
                    workflow_id=execution.workflow_id,
                    project_id=execution.project_id,
                    default_program_id=execution.program_id,
                    triggered_by=execution.triggered_by,
                    node_key=node.node_key,
                    node_type=node.node_type,
                    category=node.category,
                    label=node.label,
                    cfg=dict(node.config_json or {}),
                    requires_approval=node.requires_approval,
                    credential_id=node.credential_id,
                    current_data=input_payload,
                )
                last_err = None
                break
            except Exception as exc:
                last_err = str(exc)
                retry_history.append({"attempt": attempt, "error": last_err})

        dur_ms = int((time.monotonic() - n_start) * 1000)
        n_end_dt = utcnow()

        if last_err is not None:
            node_states[node_key] = {"status": "failed", "error": last_err, "duration_ms": dur_ms, "attempts": attempt_used}
            execution.node_states_json = node_states
            execution.status = "failed"
            execution.error_message = f"Node '{node.label}' ({node_key}) failed: {last_err}"
            execution.duration_ms = int((time.monotonic() - run_start) * 1000)
            execution.finished_at = n_end_dt
            db.add(
                NodeExecution(
                    workspace_id=execution.workspace_id,
                    execution_id=execution.id,
                    node_key=node_key,
                    node_type=node.node_type,
                    status="failed",
                    attempt_number=attempt_used,
                    inputs_json=redact_secrets(input_payload),
                    outputs_json={},
                    error_details_json={"error": last_err},
                    retry_history_json=retry_history,
                    duration_ms=dur_ms,
                    started_at=n_start_dt,
                    finished_at=n_end_dt,
                )
            )
            db.add(
                ExecutionLog(
                    workspace_id=execution.workspace_id,
                    execution_id=execution.id,
                    node_key=node_key,
                    level="error",
                    status="failed",
                    message=last_err,
                    input_snapshot_json=redact_secrets(input_payload),
                    output_snapshot_json={},
                    duration_ms=dur_ms,
                )
            )
            _broadcast_nowait(execution.workspace_id, "execution.failed", {"execution_id": execution.id, "node_key": node_key, "error": last_err})
            db.flush()
            return execution

        if out_payload.get("_pause_for_approval"):
            node_states[node_key] = {
                "status": "paused_for_approval",
                "approval_request_id": out_payload["approval_request_id"],
                "duration_ms": dur_ms,
            }
            execution.node_states_json = node_states
            execution.status = "paused_for_approval"
            execution.outputs_json = redact_secrets(input_payload)
            db.add(
                NodeExecution(
                    workspace_id=execution.workspace_id,
                    execution_id=execution.id,
                    node_key=node_key,
                    node_type=node.node_type,
                    status="paused_for_approval",
                    attempt_number=attempt_used,
                    inputs_json=redact_secrets(input_payload),
                    outputs_json=out_payload,
                    error_details_json={},
                    retry_history_json=retry_history,
                    duration_ms=dur_ms,
                    started_at=n_start_dt,
                    finished_at=n_end_dt,
                )
            )
            db.add(
                ExecutionLog(
                    workspace_id=execution.workspace_id,
                    execution_id=execution.id,
                    node_key=node_key,
                    level="warning",
                    status="paused_for_approval",
                    message=f"Paused at approval gate '{node.label}'",
                    input_snapshot_json=redact_secrets(input_payload),
                    output_snapshot_json=out_payload,
                    duration_ms=dur_ms,
                )
            )
            _broadcast_nowait(execution.workspace_id, "execution.paused", {"execution_id": execution.id, "node_key": node_key})
            db.flush()
            return execution

        node_states[node_key] = {"status": "completed", "branch": branch, "duration_ms": dur_ms, "attempts": attempt_used}
        execution.node_states_json = node_states
        last_output = out_payload
        redacted_out = redact_secrets(out_payload)

        for k, v in list(redacted_out.items())[:12]:
            if not str(k).startswith("_"):
                _record_variable(db, execution.workspace_id, execution.id, f"{node_key}.{k}", v, node_key)

        db.add(
            NodeExecution(
                workspace_id=execution.workspace_id,
                execution_id=execution.id,
                node_key=node_key,
                node_type=node.node_type,
                status="completed",
                attempt_number=attempt_used,
                inputs_json=redact_secrets(input_payload),
                outputs_json=redacted_out,
                error_details_json={},
                retry_history_json=retry_history,
                duration_ms=dur_ms,
                started_at=n_start_dt,
                finished_at=n_end_dt,
            )
        )
        db.add(
            ExecutionLog(
                workspace_id=execution.workspace_id,
                execution_id=execution.id,
                node_key=node_key,
                level="info",
                status="completed",
                message=f"Completed '{node.label}' (branch={branch})",
                input_snapshot_json=redact_secrets(input_payload),
                output_snapshot_json=redacted_out,
                duration_ms=dur_ms,
            )
        )
        _broadcast_nowait(
            execution.workspace_id,
            "execution.node",
            {"execution_id": execution.id, "node_key": node_key, "status": "completed", "branch": branch},
        )

        if out_payload.get("_stop_branch"):
            continue

        for edge in outgoing.get(node_key, []):
            if node.node_type in {"if_branch", "switch_branch"}:
                if edge.source_handle == branch or edge.condition_label == branch:
                    queue.append((edge.target_node_key, dict(out_payload)))
            else:
                queue.append((edge.target_node_key, dict(out_payload)))

    execution.status = "completed"
    execution.outputs_json = redact_secrets(last_output)
    execution.duration_ms = int((time.monotonic() - run_start) * 1000)
    execution.finished_at = utcnow()
    record_audit_event(
        db,
        action="workflow.execution.complete",
        resource_type="workflow_execution",
        resource_id=execution.id,
        workspace_id=execution.workspace_id,
        actor_user_id=execution.triggered_by,
        details={"workflow_id": execution.workflow_id, "duration_ms": execution.duration_ms},
    )
    _broadcast_nowait(execution.workspace_id, "execution.completed", {"execution_id": execution.id})
    db.flush()
    return execution
