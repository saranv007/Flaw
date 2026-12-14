from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.core.audit import record_audit_event
from flaw.core.security import ensure_utc, utcnow
from flaw.models.bounty import Program, ProgramPolicy, Project, ScopeEntry
from flaw.models.intelligence import ApprovalRequest


@dataclass
class ScopeEvaluationResult:
    decision: str  # ALLOW | DENY | REQUIRE_APPROVAL
    allowed: bool
    reason: str
    matched_rule: str | None = None
    excluded_rule: str | None = None
    policy_id: str | None = None
    policy_version_id: str | None = None
    max_rate_rpm: int = 0
    max_concurrency: int = 0
    requires_approval: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "allowed": self.allowed,
            "reason": self.reason,
            "matched_rule": self.matched_rule,
            "excluded_rule": self.excluded_rule,
            "policy_id": self.policy_id,
            "policy_version_id": self.policy_version_id,
            "max_rate_rpm": self.max_rate_rpm,
            "max_concurrency": self.max_concurrency,
            "requires_approval": self.requires_approval,
            "details": self.details,
        }


def _extract_target_parts(target: str) -> dict[str, Any]:
    raw = target.strip()
    if "://" in raw:
        parsed = urlparse(raw)
        host = (parsed.hostname or "").lower().strip(".")
        port = parsed.port or (443 if parsed.scheme == "https" else 80 if parsed.scheme == "http" else None)
        path = parsed.path or "/"
        scheme = parsed.scheme.lower()
    else:
        host_part = raw.split("/", 1)[0]
        path = "/" + raw.split("/", 1)[1] if "/" in raw else "/"
        port = None
        if ":" in host_part and not _is_ip_literal(host_part):
            maybe_host, maybe_port = host_part.rsplit(":", 1)
            if maybe_port.isdigit():
                host_part = maybe_host
                port = int(maybe_port)
        host = host_part.lower().strip(".")
        scheme = ""

    ip_obj = None
    cidr_obj = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        try:
            cidr_obj = ipaddress.ip_network(host, strict=False)
        except ValueError:
            pass

    return {
        "raw": raw,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "ip": ip_obj,
        "cidr": cidr_obj,
    }


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _matches_scope_entry(parts: dict[str, Any], entry: ScopeEntry) -> bool:
    ident = entry.identifier.strip().lower()
    atype = entry.asset_type.lower()
    host = parts["host"]
    ip_obj = parts["ip"]
    cidr_obj = parts["cidr"]

    if atype == "domain":
        return host == ident.strip(".")

    if atype == "wildcard":
        pattern = ident.strip(".")
        if pattern.startswith("*."):
            suffix = pattern[2:]
            return host != suffix and host.endswith("." + suffix)
        return host == pattern

    if atype == "ip":
        if ip_obj is None:
            return False
        try:
            return ip_obj == ipaddress.ip_address(ident)
        except ValueError:
            return False

    if atype == "cidr":
        try:
            net = ipaddress.ip_network(ident, strict=False)
        except ValueError:
            return False
        if ip_obj is not None:
            return ip_obj in net
        if cidr_obj is not None:
            return cidr_obj.subnet_of(net) if cidr_obj.version == net.version else False
        return False

    if atype in {"url", "api"}:
        ep = _extract_target_parts(ident)
        if ep["host"] != host:
            return False
        if ep["path"] != "/" and not parts["path"].startswith(ep["path"]):
            return False
        return True

    if atype == "repo":
        return parts["raw"].lower().startswith(ident)

    return host == ident


class ScopeGuardian:
    """Centralized DENY-by-default authorization and policy enforcement engine."""

    @staticmethod
    def evaluate(
        db: Session,
        *,
        workspace_id: str,
        program_id: str | None,
        target: str,
        tool_id: str,
        operation_mode: str = "passive",  # passive | active | analysis
        http_method: str = "GET",
        port: int | None = None,
        requested_rate_rpm: int = 10,
        requested_concurrency: int = 1,
        redirect_target: str | None = None,
        resolved_ips: list[str] | None = None,
        approval_id: str | None = None,
        actor_user_id: str | None = None,
        record_audit: bool = True,
    ) -> ScopeEvaluationResult:
        def _deny(
            reason: str,
            *,
            decision: str = "DENY",
            excluded_rule: str | None = None,
            policy: ProgramPolicy | None = None,
            requires_approval: bool = False,
            details: dict[str, Any] | None = None,
        ) -> ScopeEvaluationResult:
            res = ScopeEvaluationResult(
                decision=decision,
                allowed=False,
                reason=reason,
                excluded_rule=excluded_rule,
                policy_id=policy.id if policy else None,
                policy_version_id=policy.active_version_id if policy else None,
                max_rate_rpm=policy.max_rate_rpm if policy else 0,
                max_concurrency=policy.max_concurrency if policy else 0,
                requires_approval=requires_approval,
                details=details or {},
            )
            if record_audit:
                record_audit_event(
                    db,
                    action="scope.guardian.evaluate",
                    resource_type="target",
                    resource_id=target[:120],
                    workspace_id=workspace_id,
                    actor_user_id=actor_user_id,
                    decision="DENY",
                    details={"tool_id": tool_id, "mode": operation_mode, **res.to_dict()},
                )
            return res

        if not target or not target.strip():
            return _deny("Empty target identifier; Scope Guardian defaults to DENY.")

        if not program_id:
            return _deny("No authorized bug bounty program selected; target operations default to DENY.")

        program = db.scalar(
            select(Program).where(
                Program.id == program_id,
                Program.workspace_id == workspace_id,
                Program.deleted_at.is_(None),
            )
        )
        if program is None:
            return _deny("Program not found inside this workspace.")

        if program.state != "active":
            return _deny(f"Program '{program.name}' is not active (state={program.state}).")

        now = utcnow()
        if program.project_id:
            project = db.scalar(
                select(Project).where(
                    Project.id == program.project_id,
                    Project.workspace_id == workspace_id,
                    Project.deleted_at.is_(None),
                )
            )
            if project is None:
                return _deny("Linked project missing or deleted.")
            if project.authorization_status != "active":
                return _deny(
                    f"Project '{project.name}' authorization_status is '{project.authorization_status}' (must be 'active')."
                )
            auth_from = ensure_utc(project.authorized_from)
            auth_until = ensure_utc(project.authorized_until)
            if auth_from and now < auth_from:
                return _deny("Project authorization window has not started yet.")
            if auth_until and now > auth_until:
                return _deny("Project authorization window has expired.")

        policy = db.scalar(
            select(ProgramPolicy).where(
                ProgramPolicy.program_id == program.id,
                ProgramPolicy.workspace_id == workspace_id,
            )
        )
        if policy is None:
            return _deny("Program has no configured Scope Guardian policy; ambiguous scope is denied.")

        if policy.default_decision.upper() != "DENY":
            return _deny("Corrupted policy default_decision; Scope Guardian requires DENY baseline.", policy=policy)

        policy_expiry = ensure_utc(policy.expires_at)
        if policy_expiry and now > policy_expiry:
            return _deny("Program policy has expired; renew policy version before scanning.", policy=policy)

        # Time window restriction check
        tw = policy.allowed_time_window_json or {}
        if "start_hour_utc" in tw and "end_hour_utc" in tw:
            start_h = int(tw["start_hour_utc"])
            end_h = int(tw["end_hour_utc"])
            cur_h = now.hour
            if start_h <= end_h:
                in_win = start_h <= cur_h < end_h
            else:
                in_win = cur_h >= start_h or cur_h < end_h
            if not in_win:
                return _deny(
                    f"Current UTC hour ({cur_h}) is outside allowed testing window ({start_h}:00-{end_h}:00 UTC).",
                    policy=policy,
                )

        # Tool restrictions
        if tool_id in (policy.blocked_tools_json or []):
            return _deny(f"Tool '{tool_id}' is explicitly blocked by program policy.", policy=policy)
        allowed_tools = policy.allowed_tools_json or []
        if allowed_tools and tool_id not in allowed_tools:
            return _deny(f"Tool '{tool_id}' is not in the program's allowed_tools list.", policy=policy)

        # Rate & concurrency limits
        if requested_rate_rpm > policy.max_rate_rpm:
            return _deny(
                f"Requested rate ({requested_rate_rpm} rpm) exceeds policy limit ({policy.max_rate_rpm} rpm).",
                policy=policy,
            )
        if requested_concurrency > policy.max_concurrency:
            return _deny(
                f"Requested concurrency ({requested_concurrency}) exceeds policy limit ({policy.max_concurrency}).",
                policy=policy,
            )

        parts = _extract_target_parts(target)
        effective_port = port if port is not None else parts["port"]
        if not parts["host"]:
            return _deny("Could not parse valid target host from input.", policy=policy)

        entries = db.scalars(
            select(ScopeEntry).where(
                ScopeEntry.program_id == program.id,
                ScopeEntry.workspace_id == workspace_id,
            )
        ).all()
        if not entries:
            return _deny("Program has zero scope entries defined.", policy=policy)

        # 1. Exclusion rules always win over inclusion rules
        for entry in entries:
            if not entry.is_in_scope and _matches_scope_entry(parts, entry):
                return _deny(
                    f"Target '{target}' matches out-of-scope exclusion '{entry.asset_type}:{entry.identifier}'.",
                    excluded_rule=f"{entry.asset_type}:{entry.identifier}",
                    policy=policy,
                )

        # 2. Match explicit in-scope rule
        matched_entry: ScopeEntry | None = None
        for entry in entries:
            if entry.is_in_scope and _matches_scope_entry(parts, entry):
                matched_entry = entry
                break

        if matched_entry is None:
            return _deny(
                f"Target '{target}' does not match any active in-scope entry for '{program.name}'.",
                policy=policy,
            )

        # 3. Check path exclusions & inclusions on matched entry
        for ex_path in matched_entry.excluded_paths_json or []:
            if parts["path"].startswith(ex_path):
                return _deny(
                    f"Target path '{parts['path']}' matches excluded path '{ex_path}'.",
                    excluded_rule=f"path:{ex_path}",
                    policy=policy,
                )

        allowed_paths = matched_entry.allowed_paths_json or []
        if allowed_paths and not any(parts["path"].startswith(p) for p in allowed_paths):
            return _deny(
                f"Target path '{parts['path']}' is outside allowed paths {allowed_paths}.",
                policy=policy,
            )

        # 4. Check HTTP method & port restrictions
        method_up = http_method.upper().strip()
        allowed_methods = [m.upper() for m in (matched_entry.allowed_methods_json or [])]
        if allowed_methods and method_up not in allowed_methods:
            return _deny(
                f"HTTP method '{method_up}' not permitted (allowed: {allowed_methods}).",
                policy=policy,
            )

        allowed_ports = [int(p) for p in (matched_entry.allowed_ports_json or [])]
        if effective_port is not None and allowed_ports and effective_port not in allowed_ports:
            return _deny(
                f"Target port {effective_port} not permitted (allowed: {allowed_ports}).",
                policy=policy,
            )

        # 5. DNS resolution check for private/excluded IPs
        ips_to_check = list(resolved_ips or [])
        if policy.dns_resolution_required and not ips_to_check and parts["ip"] is None:
            try:
                infos = socket.getaddrinfo(parts["host"], effective_port or 443, type=socket.SOCK_STREAM)
                ips_to_check = list({info[4][0].split("%")[0] for info in infos})
            except socket.gaierror:
                # In offline environments or wildcard DNS, record unresolved status but allow passive unless IP provided
                pass

        for ip_str in ips_to_check:
            try:
                ip_val = ipaddress.ip_address(ip_str)
            except ValueError:
                return _deny(f"Invalid resolved IP '{ip_str}'.", policy=policy)
            if ip_val.is_loopback or ip_val.is_link_local or ip_val.is_multicast:
                return _deny(f"Resolved IP {ip_str} is loopback/link-local and blocked.", policy=policy)
            for entry in entries:
                if not entry.is_in_scope and _matches_scope_entry(
                    {"host": ip_str, "ip": ip_val, "cidr": None, "path": "/", "raw": ip_str},
                    entry,
                ):
                    return _deny(
                        f"Resolved IP {ip_str} hits excluded scope entry '{entry.identifier}'.",
                        excluded_rule=f"{entry.asset_type}:{entry.identifier}",
                        policy=policy,
                    )

        # 6. Redirect target safety check
        if redirect_target:
            if not policy.allow_redirects:
                return _deny(
                    f"Redirects are disabled by policy (attempted redirect to '{redirect_target}').",
                    policy=policy,
                )
            redir_eval = ScopeGuardian.evaluate(
                db,
                workspace_id=workspace_id,
                program_id=program_id,
                target=redirect_target,
                tool_id=tool_id,
                operation_mode=operation_mode,
                http_method=http_method,
                requested_rate_rpm=requested_rate_rpm,
                requested_concurrency=requested_concurrency,
                approval_id=approval_id,
                actor_user_id=actor_user_id,
                record_audit=False,
            )
            if not redir_eval.allowed:
                return _deny(
                    f"Redirect target '{redirect_target}' denied: {redir_eval.reason}",
                    policy=policy,
                )

        # 7. Active / intrusive operation explicit human approval check
        if operation_mode == "active" and policy.require_approval_for_active:
            approved = False
            if approval_id:
                req = db.scalar(
                    select(ApprovalRequest).where(
                        ApprovalRequest.id == approval_id,
                        ApprovalRequest.workspace_id == workspace_id,
                        ApprovalRequest.status == "approved",
                    )
                )
                if req and (
                    req.target_identifier == target or req.target_identifier == matched_entry.identifier
                ):
                    approved = True
            if not approved:
                return _deny(
                    f"Active operation '{tool_id}' on '{target}' requires explicit human approval.",
                    decision="REQUIRE_APPROVAL",
                    policy=policy,
                    requires_approval=True,
                )

        result = ScopeEvaluationResult(
            decision="ALLOW",
            allowed=True,
            reason=f"Authorized under scope entry '{matched_entry.asset_type}:{matched_entry.identifier}'.",
            matched_rule=f"{matched_entry.asset_type}:{matched_entry.identifier}",
            policy_id=policy.id,
            policy_version_id=policy.active_version_id,
            max_rate_rpm=policy.max_rate_rpm,
            max_concurrency=policy.max_concurrency,
            requires_approval=False,
            details={"eligible_for_bounty": matched_entry.eligible_for_bounty, "resolved_ips": ips_to_check},
        )
        if record_audit:
            record_audit_event(
                db,
                action="scope.guardian.evaluate",
                resource_type="target",
                resource_id=target[:120],
                workspace_id=workspace_id,
                actor_user_id=actor_user_id,
                decision="ALLOW",
                details={"tool_id": tool_id, "mode": operation_mode, **result.to_dict()},
            )
        return result
