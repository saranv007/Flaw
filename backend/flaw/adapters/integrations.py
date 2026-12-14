from __future__ import annotations

import shutil
import socket
import subprocess
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import text

from flaw.adapters.base import AdapterMetadata, BaseToolAdapter, ToolExecutionResult, ToolHealthResult
from flaw.config import get_settings
from flaw.database import get_sessionmaker


class ConfiguredServiceAdapter(BaseToolAdapter):
    """Adapter for REST APIs and security tools requiring explicit configuration/credentials."""

    def __init__(self, metadata: AdapterMetadata, probe_fn=None, exec_fn=None) -> None:
        self.metadata = metadata
        self._probe_fn = probe_fn
        self._exec_fn = exec_fn

    def check_health(self, credentials: dict[str, Any] | None = None) -> ToolHealthResult:
        if self._probe_fn is not None:
            return self._probe_fn(credentials)
        if self.metadata.credential_requirements and not credentials:
            return ToolHealthResult(
                status="requires_configuration",
                health_status="unconfigured",
                message=f"Requires configured credential fields: {', '.join(self.metadata.credential_requirements)}",
            )
        return ToolHealthResult(status="available", health_status="healthy", message="Configured")

    def execute(
        self,
        operation: str,
        params: dict[str, Any],
        credentials: dict[str, Any] | None = None,
        timeout_seconds: int = 30,
    ) -> ToolExecutionResult:
        if self.metadata.credential_requirements and not credentials:
            return ToolExecutionResult(
                success=False,
                status="unavailable",
                summary=f"{self.metadata.name} requires credentials before execution.",
                error=f"Missing credentials: {', '.join(self.metadata.credential_requirements)}",
            )
        if self._exec_fn is not None:
            return self._exec_fn(operation, params, credentials or {}, timeout_seconds)
        return ToolExecutionResult(
            success=False,
            status="unavailable",
            summary=f"Operation '{operation}' not implemented for {self.metadata.name}.",
            error="Not configured",
        )


def _probe_postgres(_creds: dict[str, Any] | None) -> ToolHealthResult:
    try:
        SessionLocal = get_sessionmaker()
        with SessionLocal() as db:
            dialect = db.bind.dialect.name if db.bind else "unknown"
            if dialect == "postgresql":
                ver = db.execute(text("SELECT version()")).scalar_one()
                return ToolHealthResult(status="installed", health_status="healthy", detected_version=str(ver)[:80], message="Connected to PostgreSQL")
            ver = db.execute(text("SELECT sqlite_version()")).scalar_one()
            return ToolHealthResult(
                status="available",
                health_status="healthy",
                detected_version=f"sqlite-{ver} (PostgreSQL ready via DATABASE_URL)",
                message="Currently running SQLite local engine; set DATABASE_URL for PostgreSQL.",
            )
    except Exception as exc:
        return ToolHealthResult(status="unavailable", health_status="degraded", message=str(exc))


def _probe_redis(_creds: dict[str, Any] | None) -> ToolHealthResult:
    url = get_settings().redis_url
    if not url:
        return ToolHealthResult(
            status="requires_configuration",
            health_status="unconfigured",
            message="REDIS_URL is not configured (standalone local worker pool active).",
        )
    parsed = urlparse(url)
    try:
        with socket.create_connection((parsed.hostname or "127.0.0.1", parsed.port or 6379), timeout=1.5):
            return ToolHealthResult(status="installed", health_status="healthy", detected_version="reachable", message="Redis socket reachable")
    except OSError as exc:
        return ToolHealthResult(status="unavailable", health_status="unavailable", message=f"Redis unreachable: {exc}")


def _probe_docker(_creds: dict[str, Any] | None) -> ToolHealthResult:
    path = shutil.which("docker")
    if not path:
        return ToolHealthResult(
            status="unavailable",
            health_status="unavailable",
            message="Docker CLI not installed on this host.",
        )
    try:
        proc = subprocess.run([path, "version", "--format", "{{.Client.Version}}"], capture_output=True, text=True, timeout=4, shell=False)
        return ToolHealthResult(
            status="installed",
            health_status="healthy" if proc.returncode == 0 else "degraded",
            detected_version=(proc.stdout or "").strip() or "detected",
            binary_path=path,
            message="Docker CLI present",
        )
    except Exception as exc:
        return ToolHealthResult(status="installed", health_status="degraded", binary_path=path, message=str(exc))


def _probe_ollama(creds: dict[str, Any] | None) -> ToolHealthResult:
    base = (creds or {}).get("base_url") or get_settings().ollama_base_url
    try:
        resp = httpx.get(f"{base.rstrip('/')}/api/tags", timeout=2.0)
        if resp.status_code == 200:
            models = [m.get("name") for m in resp.json().get("models", [])]
            return ToolHealthResult(
                status="installed",
                health_status="healthy",
                detected_version=f"{len(models)} model(s)",
                message=f"Ollama reachable at {base}",
            )
    except Exception:
        pass
    return ToolHealthResult(
        status="requires_configuration",
        health_status="unconfigured",
        message=f"Ollama not reachable at {base}. Start Ollama or configure a remote provider.",
    )


def _exec_hackerone(operation: str, params: dict[str, Any], creds: dict[str, Any], timeout: int) -> ToolExecutionResult:
    identifier = creds.get("username") or creds.get("identifier")
    token = creds.get("api_token") or creds.get("token")
    if not identifier or not token:
        return ToolExecutionResult(
            success=False,
            status="unavailable",
            summary="HackerOne credential missing 'username'/'identifier' or 'api_token'.",
            error="Invalid HackerOne credential schema",
        )
    started = time.monotonic()
    base = get_settings().hackerone_api_base.rstrip("/")
    try:
        if operation == "list_programs":
            resp = httpx.get(f"{base}/hackers/programs", auth=(identifier, token), timeout=min(timeout, 20))
            resp.raise_for_status()
            data = resp.json()
            return ToolExecutionResult(
                success=True,
                status="completed",
                summary=f"Retrieved {len(data.get('data', []))} HackerOne programs.",
                normalized_observations=[{"kind": "hackerone_programs", "count": len(data.get("data", [])), "data": data.get("data", [])}],
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        if operation == "get_program":
            handle = str(params.get("handle", "")).strip()
            resp = httpx.get(f"{base}/hackers/programs/{handle}", auth=(identifier, token), timeout=min(timeout, 20))
            resp.raise_for_status()
            return ToolExecutionResult(
                success=True,
                status="completed",
                summary=f"Synced HackerOne program '{handle}'.",
                normalized_observations=[{"kind": "hackerone_program", "data": resp.json()}],
                duration_ms=int((time.monotonic() - started) * 1000),
            )
        return ToolExecutionResult(success=False, status="failed", summary=f"Unsupported HackerOne operation '{operation}'", error="Unsupported operation")
    except Exception as exc:
        return ToolExecutionResult(
            success=False,
            status="failed",
            summary="HackerOne API request failed",
            error=str(exc),
            duration_ms=int((time.monotonic() - started) * 1000),
        )


def build_integration_adapters() -> list[BaseToolAdapter]:
    return [
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="owasp_zap",
                name="OWASP ZAP",
                description="OWASP Zed Attack Proxy API integration for authorized passive/active web audits.",
                version="1.0.0",
                category="scanner",
                permission_classification="active",
                scope_required=True,
                install_requirements="Run ZAP daemon with API enabled and configure zap credential (base_url, api_key).",
                credential_requirements=["base_url", "api_key"],
                supported_operations=["spider", "active_scan", "alerts"],
                documentation="Requires explicit Scope Guardian approval and running ZAP instance.",
            )
        ),
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="burp_suite",
                name="Burp Suite",
                description="Burp Suite Enterprise / REST API connector where licensed API access is configured.",
                version="1.0.0",
                category="scanner",
                permission_classification="active",
                scope_required=True,
                install_requirements="Configure Burp Suite REST API base_url and api_key in Credentials.",
                credential_requirements=["base_url", "api_key"],
                supported_operations=["schedule_scan", "fetch_issues"],
                documentation="Integrates only with user-supplied authorized Burp Suite API endpoint.",
            )
        ),
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="hackerone",
                name="HackerOne API",
                description="Official HackerOne Hacker API v1 integration for authorized program sync & draft management.",
                version="1.0.0",
                category="integration",
                permission_classification="integration",
                scope_required=False,
                install_requirements="Store HackerOne API identifier and api_token in Credentials.",
                credential_requirements=["username", "api_token"],
                supported_operations=["list_programs", "get_program"],
                documentation="Uses HTTP Basic Auth against https://api.hackerone.com/v1.",
            ),
            exec_fn=_exec_hackerone,
        ),
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="github",
                name="GitHub Connector",
                description="GitHub REST API v3 connector for repository intelligence and issue export.",
                version="1.0.0",
                category="integration",
                permission_classification="integration",
                scope_required=False,
                install_requirements="Store GitHub personal access token in Credentials.",
                credential_requirements=["token"],
                supported_operations=["get_repo", "create_issue"],
                documentation="Connects via authorized GitHub PAT.",
            )
        ),
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="n8n",
                name="n8n Workflow Bridge",
                description="Bi-directional webhook & workflow JSON interoperability with n8n.",
                version="1.0.0",
                category="integration",
                permission_classification="integration",
                scope_required=False,
                install_requirements="Configure N8N_BASE_URL or store n8n webhook secret in Credentials.",
                credential_requirements=["webhook_url"],
                supported_operations=["trigger_webhook", "import_workflow", "export_workflow"],
                documentation="Supports n8n workflow JSON import/export and HMAC-signed webhooks.",
            )
        ),
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="ollama",
                name="Ollama Local LLM",
                description="Local LLM inference server adapter for private security analysis.",
                version="1.0.0",
                category="ai",
                permission_classification="analysis",
                scope_required=False,
                install_requirements="Install Ollama locally (https://ollama.com) and run ollama serve.",
                supported_operations=["list_models", "chat"],
                documentation="Local offline-capable model provider.",
            ),
            probe_fn=_probe_ollama,
        ),
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="docker",
                name="Docker Worker Runtime",
                description="Container isolation runtime for sandboxed active tool workers.",
                version="1.0.0",
                category="infrastructure",
                permission_classification="analysis",
                scope_required=False,
                install_requirements="Install Docker Engine and add user to docker group.",
                binary_name="docker",
                supported_operations=["health", "worker_status"],
                documentation="Used for isolated worker containers in multi-service deployments.",
            ),
            probe_fn=_probe_docker,
        ),
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="postgresql",
                name="PostgreSQL",
                description="Primary relational database backend for production FLAW deployments.",
                version="18.x",
                category="infrastructure",
                permission_classification="analysis",
                scope_required=False,
                install_requirements="Set DATABASE_URL=postgresql+psycopg://... or run docker compose.",
                supported_operations=["health"],
                documentation="Supports PostgreSQL 15+ and SQLite local fallback.",
            ),
            probe_fn=_probe_postgres,
        ),
        ConfiguredServiceAdapter(
            AdapterMetadata(
                integration_id="redis",
                name="Redis Queue & Cache",
                description="Distributed worker job queue and ephemeral rate-limit backend.",
                version="7.x",
                category="infrastructure",
                permission_classification="analysis",
                scope_required=False,
                install_requirements="Set REDIS_URL=redis://localhost:6379/0",
                supported_operations=["health"],
                documentation="Optional in standalone mode; recommended for horizontal worker pools.",
            ),
            probe_fn=_probe_redis,
        ),
    ]
