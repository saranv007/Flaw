from __future__ import annotations

import socket
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from flaw.adapters.base import AdapterMetadata, BaseToolAdapter, ToolExecutionResult, ToolHealthResult
from flaw.core.security import redact_secrets, validate_outbound_url


class FlawDnsIntelAdapter(BaseToolAdapter):
    metadata = AdapterMetadata(
        integration_id="flaw_dns_intel",
        name="FLAW DNS Intelligence",
        description="Built-in pure-Python DNS resolution and IP mapping adapter.",
        version="1.0.0",
        category="recon",
        permission_classification="passive",
        scope_required=True,
        install_requirements="Built-in Python standard library (socket)",
        supported_operations=["resolve_dns"],
        input_schema={"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}}},
        output_schema={"assets": "list[ip]", "observations": "list[dns_record]"},
        documentation="Resolves A/AAAA host addresses for Scope-Guardian-approved domains.",
    )

    def check_health(self, credentials: dict[str, Any] | None = None) -> ToolHealthResult:
        return ToolHealthResult(
            status="available",
            health_status="healthy",
            detected_version="built-in-1.0.0",
            message="Built-in DNS intelligence module ready.",
        )

    def execute(
        self,
        operation: str,
        params: dict[str, Any],
        credentials: dict[str, Any] | None = None,
        timeout_seconds: int = 15,
    ) -> ToolExecutionResult:
        target = str(params.get("target", "")).strip()
        host = urlparse(target).hostname if "://" in target else target.split("/")[0]
        if not host:
            return ToolExecutionResult(success=False, status="failed", summary="Invalid hostname", error="Invalid target")

        started = time.monotonic()
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            ips = sorted({info[4][0].split("%")[0] for info in infos})
        except socket.gaierror as exc:
            return ToolExecutionResult(
                success=False,
                status="failed",
                summary=f"DNS resolution failed for {host}",
                error=str(exc),
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        assets = [
            {"asset_type": "ip", "value": ip, "source_tool": "flaw_dns_intel", "parent_host": host}
            for ip in ips
        ]
        obs = [{"kind": "dns_record", "host": host, "resolved_ips": ips}]
        return ToolExecutionResult(
            success=True,
            status="completed",
            summary=f"Resolved {len(ips)} IP address(es) for {host}.",
            normalized_assets=assets,
            normalized_observations=obs,
            raw_output=f"{host} -> {', '.join(ips)}",
            duration_ms=int((time.monotonic() - started) * 1000),
        )


class FlawHttpMetadataAdapter(BaseToolAdapter):
    metadata = AdapterMetadata(
        integration_id="flaw_http_headers",
        name="FLAW HTTP Metadata Collector",
        description="Built-in single-request HTTP header, TLS, and security header inspector.",
        version="1.0.0",
        category="recon",
        permission_classification="active",
        scope_required=True,
        install_requirements="Built-in httpx client",
        supported_operations=["inspect_headers"],
        input_schema={"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}}},
        output_schema={"assets": "list[url]", "observations": "list[security_headers]"},
        documentation="Performs a single policy-approved HEAD/GET check with SSRF protection and secret redaction.",
    )

    def check_health(self, credentials: dict[str, Any] | None = None) -> ToolHealthResult:
        return ToolHealthResult(
            status="available",
            health_status="healthy",
            detected_version=f"httpx-{httpx.__version__}",
            message="Built-in HTTP metadata collector ready.",
        )

    def execute(
        self,
        operation: str,
        params: dict[str, Any],
        credentials: dict[str, Any] | None = None,
        timeout_seconds: int = 15,
    ) -> ToolExecutionResult:
        target = str(params.get("target", "")).strip()
        if "://" not in target:
            target = f"https://{target}"
        try:
            validate_outbound_url(target, allow_local=False)
        except ValueError as exc:
            return ToolExecutionResult(success=False, status="scope_denied", summary="SSRF validation blocked URL", error=str(exc))

        started = time.monotonic()
        try:
            resp = httpx.get(target, follow_redirects=False, timeout=min(timeout_seconds, 15))
        except Exception as exc:
            return ToolExecutionResult(
                success=False,
                status="failed",
                summary=f"HTTP request to {target} failed",
                error=str(exc),
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        headers = redact_secrets(dict(resp.headers))
        important = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "server"]
        present = {h: headers.get(h) for h in important if h in {k.lower(): k for k in headers}}
        missing = [h for h in important[:4] if h not in {k.lower() for k in headers}]

        assets = [
            {
                "asset_type": "url",
                "value": str(resp.url),
                "source_tool": "flaw_http_headers",
                "http_metadata": {"status_code": resp.status_code, "headers": present, "missing_security_headers": missing},
            }
        ]
        obs = [
            {
                "kind": "http_headers",
                "url": str(resp.url),
                "status_code": resp.status_code,
                "server": headers.get("server", ""),
                "missing_security_headers": missing,
            }
        ]
        return ToolExecutionResult(
            success=True,
            status="completed",
            summary=f"HTTP {resp.status_code} inspected on {target}; {len(missing)} security headers missing.",
            normalized_assets=assets,
            normalized_observations=obs,
            raw_output=f"HTTP {resp.status_code}\n" + "\n".join(f"{k}: {v}" for k, v in headers.items()),
            duration_ms=int((time.monotonic() - started) * 1000),
        )


class FlawCertTransparencyAdapter(BaseToolAdapter):
    metadata = AdapterMetadata(
        integration_id="flaw_ct_intel",
        name="FLAW Certificate Transparency",
        description="Passive Certificate Transparency log lookup via crt.sh for authorized domains.",
        version="1.0.0",
        category="recon",
        permission_classification="passive",
        scope_required=True,
        install_requirements="Built-in httpx client (requires outbound HTTPS to crt.sh)",
        supported_operations=["query_ct"],
        input_schema={"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}}},
        output_schema={"assets": "list[subdomain]"},
        documentation="Queries public CT logs for subdomains matching an authorized root domain.",
    )

    def check_health(self, credentials: dict[str, Any] | None = None) -> ToolHealthResult:
        return ToolHealthResult(
            status="available",
            health_status="healthy",
            detected_version="built-in-1.0.0",
            message="Passive CT adapter ready (requires internet access during execution).",
        )

    def execute(
        self,
        operation: str,
        params: dict[str, Any],
        credentials: dict[str, Any] | None = None,
        timeout_seconds: int = 20,
    ) -> ToolExecutionResult:
        target = str(params.get("target", "")).strip().lower().lstrip("*.")
        started = time.monotonic()
        try:
            resp = httpx.get(
                "https://crt.sh/",
                params={"q": f"%.{target}", "output": "json"},
                timeout=min(timeout_seconds, 20),
            )
            resp.raise_for_status()
            rows = resp.json()
        except Exception as exc:
            return ToolExecutionResult(
                success=False,
                status="failed",
                summary=f"CT lookup for {target} failed",
                error=str(exc),
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        names: set[str] = set()
        for row in rows[:500]:
            for name in str(row.get("name_value", "")).splitlines():
                cleaned = name.strip().lower().lstrip("*.")
                if cleaned.endswith(target) and "*" not in cleaned:
                    names.add(cleaned)

        assets = [{"asset_type": "subdomain", "value": n, "source_tool": "flaw_ct_intel"} for n in sorted(names)]
        return ToolExecutionResult(
            success=True,
            status="completed",
            summary=f"Found {len(assets)} unique subdomain(s) in CT logs for {target}.",
            normalized_assets=assets,
            normalized_observations=[{"kind": "ct_summary", "domain": target, "count": len(assets)}],
            duration_ms=int((time.monotonic() - started) * 1000),
        )


def build_passive_builtin_adapters() -> list[BaseToolAdapter]:
    return [FlawDnsIntelAdapter(), FlawHttpMetadataAdapter(), FlawCertTransparencyAdapter()]
