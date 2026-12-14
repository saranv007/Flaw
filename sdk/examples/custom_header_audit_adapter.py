from __future__ import annotations

from typing import Any

from flaw_sdk import FlawAdapterBase, FlawAdapterSpec, FlawHealth, FlawResult


class SecurityTxtAuditAdapter(FlawAdapterBase):
    """Example community adapter auditing RFC 9116 security.txt metadata on authorized targets."""

    spec = FlawAdapterSpec(
        integration_id="community_security_txt",
        name="Security.txt Compliance Auditor",
        description="Audits /.well-known/security.txt fields on authorized target origins.",
        version="0.1.0",
        category="recon",
        permission_classification="passive",
        scope_required=True,
        install_requirements="Pure Python / flaw-sdk",
        supported_operations=["parse_security_txt"],
        input_schema={"type": "object", "required": ["content"], "properties": {"content": {"type": "string"}}},
        output_schema={"observations": "list[security_txt]"},
    )

    def check_health(self, credentials: dict[str, Any] | None = None) -> FlawHealth:
        return FlawHealth(
            status="available",
            health_status="healthy",
            detected_version=self.spec.version,
            message="Community security.txt parser ready.",
        )

    def execute(
        self,
        operation: str,
        params: dict[str, Any],
        credentials: dict[str, Any] | None = None,
    ) -> FlawResult:
        content = str(params.get("content", "")).strip()
        if not content:
            return FlawResult(success=False, status="failed", summary="Empty security.txt input", error="No content")
        fields: dict[str, list[str]] = {}
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            k, v = line.split(":", 1)
            fields.setdefault(k.strip().lower(), []).append(v.strip())
        missing = [req for req in ("contact", "expires") if req not in fields]
        return FlawResult(
            success=True,
            status="completed",
            summary=f"Parsed security.txt ({len(fields)} directives, {len(missing)} missing required fields).",
            normalized_observations=[{"kind": "security_txt", "directives": fields, "missing_required": missing}],
        )
