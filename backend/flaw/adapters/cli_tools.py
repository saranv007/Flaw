from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from typing import Any

from flaw.adapters.base import AdapterMetadata, BaseToolAdapter, ToolExecutionResult, ToolHealthResult

SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")


def _validate_target(target: str) -> str:
    cleaned = target.strip()
    if not cleaned or len(cleaned) > 512 or not SAFE_HOST_RE.match(cleaned):
        raise ValueError(f"Target contains disallowed characters: {target!r}")
    if cleaned.startswith("-"):
        raise ValueError("Target cannot begin with '-'")
    return cleaned


class CliSecurityToolAdapter(BaseToolAdapter):
    """Generic safe subprocess adapter for external security CLI binaries (shell=False)."""

    def __init__(
        self,
        metadata: AdapterMetadata,
        version_args: list[str],
        build_args_fn,
        parse_output_fn,
    ) -> None:
        self.metadata = metadata
        self._version_args = version_args
        self._build_args_fn = build_args_fn
        self._parse_output_fn = parse_output_fn

    def check_health(self, credentials: dict[str, Any] | None = None) -> ToolHealthResult:
        binary = self.metadata.binary_name or self.metadata.integration_id
        path = shutil.which(binary)
        if not path:
            return ToolHealthResult(
                status="unavailable",
                health_status="unavailable",
                detected_version=None,
                binary_path=None,
                message=f"Binary '{binary}' not found on PATH. Install: {self.metadata.install_requirements}",
            )
        try:
            proc = subprocess.run(
                [path, *self._version_args],
                capture_output=True,
                text=True,
                timeout=5,
                shell=False,
            )
            out = (proc.stdout or proc.stderr or "").strip().splitlines()
            ver = out[0][:120] if out else "detected"
            return ToolHealthResult(
                status="installed",
                health_status="healthy",
                detected_version=ver,
                binary_path=path,
                message=f"Binary found at {path}",
            )
        except Exception as exc:
            return ToolHealthResult(
                status="installed",
                health_status="degraded",
                detected_version="unknown",
                binary_path=path,
                message=f"Binary found at {path}, version check error: {exc}",
            )

    def execute(
        self,
        operation: str,
        params: dict[str, Any],
        credentials: dict[str, Any] | None = None,
        timeout_seconds: int = 60,
    ) -> ToolExecutionResult:
        binary = self.metadata.binary_name or self.metadata.integration_id
        path = shutil.which(binary)
        if not path:
            return ToolExecutionResult(
                success=False,
                status="unavailable",
                summary=f"{self.metadata.name} binary '{binary}' is not installed on this host.",
                error=f"Missing binary '{binary}'. Install via: {self.metadata.install_requirements}",
            )

        target = _validate_target(str(params.get("target", "")))
        args = self._build_args_fn(target, operation, params)
        started = time.monotonic()
        try:
            proc = subprocess.run(
                [path, *args],
                capture_output=True,
                text=True,
                timeout=min(timeout_seconds, int(self.metadata.execution_limits.get("timeout_seconds", 60))),
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return ToolExecutionResult(
                success=False,
                status="failed",
                summary=f"{self.metadata.name} timed out after {timeout_seconds}s",
                error="Execution timeout exceeded",
                duration_ms=int((time.monotonic() - started) * 1000),
            )

        duration_ms = int((time.monotonic() - started) * 1000)
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        if proc.returncode != 0 and not stdout.strip():
            return ToolExecutionResult(
                success=False,
                status="failed",
                summary=f"{self.metadata.name} exited with code {proc.returncode}",
                raw_output=stderr[:8000],
                error=stderr[:1000] or f"Exit code {proc.returncode}",
                duration_ms=duration_ms,
            )

        assets, observations = self._parse_output_fn(target, stdout)
        return ToolExecutionResult(
            success=True,
            status="completed",
            summary=f"{self.metadata.name} collected {len(assets)} assets and {len(observations)} observations.",
            normalized_assets=assets,
            normalized_observations=observations,
            raw_output=stdout[:12000],
            duration_ms=duration_ms,
        )


def _parse_lines_as_subdomains(tool_id: str, _target: str, stdout: str):
    assets = []
    seen = set()
    for line in stdout.splitlines():
        val = line.strip().lower()
        if not val or val in seen:
            continue
        if val.startswith("{"):
            try:
                obj = json.loads(val)
                val = str(obj.get("host") or obj.get("name") or "").strip().lower()
            except json.JSONDecodeError:
                continue
        if val and val not in seen:
            seen.add(val)
            assets.append({"asset_type": "subdomain", "value": val, "source_tool": tool_id})
    return assets, []


def _parse_urls_output(tool_id: str, _target: str, stdout: str):
    assets = []
    seen = set()
    for line in stdout.splitlines():
        val = line.strip()
        if val and val not in seen and (val.startswith("http://") or val.startswith("https://")):
            seen.add(val)
            assets.append({"asset_type": "url", "value": val, "source_tool": tool_id})
    return assets, []


def _parse_httpx_jsonl(_target: str, stdout: str):
    assets = []
    obs = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = obj.get("url")
        if url:
            assets.append(
                {
                    "asset_type": "url",
                    "value": url,
                    "source_tool": "httpx",
                    "technologies": obj.get("tech", []),
                    "http_metadata": {
                        "status_code": obj.get("status_code"),
                        "title": obj.get("title"),
                        "webserver": obj.get("webserver"),
                        "content_length": obj.get("content_length"),
                    },
                }
            )
            obs.append({"kind": "http_service", "url": url, "status_code": obj.get("status_code"), "tech": obj.get("tech", [])})
    return assets, obs


def _parse_dnsx_jsonl(_target: str, stdout: str):
    assets = []
    obs = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = obj.get("host")
        if host:
            assets.append(
                {
                    "asset_type": "subdomain",
                    "value": host,
                    "source_tool": "dnsx",
                    "dns_records": {"a": obj.get("a", []), "cname": obj.get("cname", [])},
                }
            )
        for ip in obj.get("a", []) or []:
            assets.append({"asset_type": "ip", "value": ip, "source_tool": "dnsx", "parent_host": host})
        obs.append({"kind": "dns_record", "host": host, "records": obj})
    return assets, obs


def _parse_nuclei_jsonl(_target: str, stdout: str):
    obs = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            obs.append(
                {
                    "kind": "vulnerability_observation",
                    "template_id": obj.get("template-id"),
                    "name": obj.get("info", {}).get("name"),
                    "severity": obj.get("info", {}).get("severity", "info"),
                    "matched_at": obj.get("matched-at"),
                }
            )
        except json.JSONDecodeError:
            continue
    return [], obs


def _parse_json_report(tool_id: str, _target: str, stdout: str):
    try:
        data = json.loads(stdout) if stdout.strip() else {}
    except json.JSONDecodeError:
        return [], [{"kind": "raw_output", "tool": tool_id, "text": stdout[:4000]}]
    return [], [{"kind": f"{tool_id}_report", "data": data}]


def build_cli_adapters() -> list[BaseToolAdapter]:
    target_schema = {"type": "object", "required": ["target"], "properties": {"target": {"type": "string"}}}
    return [
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="subfinder",
                name="Subfinder",
                description="Fast passive subdomain discovery tool using passive online sources.",
                version="1.0.0",
                category="recon",
                permission_classification="passive",
                scope_required=True,
                binary_name="subfinder",
                install_requirements="go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
                supported_operations=["discover_subdomains"],
                input_schema=target_schema,
                output_schema={"assets": "list[subdomain]"},
                execution_limits={"timeout_seconds": 60, "max_concurrency": 2},
                documentation="Passive subdomain enumeration constrained by Scope Guardian domain rules.",
            ),
            ["-version"],
            lambda target, _op, _p: ["-d", target, "-silent", "-oJ"],
            lambda t, s: _parse_lines_as_subdomains("subfinder", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="amass",
                name="OWASP Amass",
                description="In-depth attack surface mapping and passive asset discovery.",
                version="1.0.0",
                category="recon",
                permission_classification="passive",
                scope_required=True,
                binary_name="amass",
                install_requirements="go install -v github.com/owasp-amass/amass/v4/...@master",
                supported_operations=["enum_passive"],
                input_schema=target_schema,
                output_schema={"assets": "list[subdomain]"},
                execution_limits={"timeout_seconds": 120, "max_concurrency": 1},
                documentation="Runs OWASP Amass in passive (-passive) mode only by default.",
            ),
            ["-version"],
            lambda target, _op, _p: ["enum", "-passive", "-d", target],
            lambda t, s: _parse_lines_as_subdomains("amass", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="assetfinder",
                name="Assetfinder",
                description="Find domains and subdomains related to an authorized root domain.",
                version="1.0.0",
                category="recon",
                permission_classification="passive",
                scope_required=True,
                binary_name="assetfinder",
                install_requirements="go install github.com/tomnomnom/assetfinder@latest",
                supported_operations=["discover_subdomains"],
                input_schema=target_schema,
                output_schema={"assets": "list[subdomain]"},
                documentation="Passive subdomain discovery via certificate transparency and public sources.",
            ),
            ["--help"],
            lambda target, _op, _p: ["--subs-only", target],
            lambda t, s: _parse_lines_as_subdomains("assetfinder", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="dnsx",
                name="dnsx",
                description="Fast multi-purpose DNS toolkit for resolving and validating DNS records.",
                version="1.0.0",
                category="recon",
                permission_classification="passive",
                scope_required=True,
                binary_name="dnsx",
                install_requirements="go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
                supported_operations=["resolve_dns"],
                input_schema=target_schema,
                output_schema={"assets": "list[subdomain|ip]", "observations": "list[dns_record]"},
                documentation="Resolves A/CNAME records for Scope-Guardian-approved domains.",
            ),
            ["-version"],
            lambda target, _op, _p: ["-d", target, "-a", "-cname", "-resp", "-json", "-silent"],
            _parse_dnsx_jsonl,
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="gau",
                name="GAU (GetAllUrls)",
                description="Fetches known historical URLs from AlienVault OTX, Wayback Machine, and Common Crawl.",
                version="1.0.0",
                category="recon",
                permission_classification="passive",
                scope_required=True,
                binary_name="gau",
                install_requirements="go install github.com/lc/gau/v2/cmd/gau@latest",
                supported_operations=["historical_urls"],
                input_schema=target_schema,
                output_schema={"assets": "list[url]"},
                documentation="Passive historical URL extraction.",
            ),
            ["--version"],
            lambda target, _op, _p: ["--subs", target],
            lambda t, s: _parse_urls_output("gau", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="waybackurls",
                name="Waybackurls",
                description="Fetch archived URLs from the Internet Archive Wayback Machine.",
                version="1.0.0",
                category="recon",
                permission_classification="passive",
                scope_required=True,
                binary_name="waybackurls",
                install_requirements="go install github.com/tomnomnom/waybackurls@latest",
                supported_operations=["wayback_discovery"],
                input_schema=target_schema,
                output_schema={"assets": "list[url]"},
                documentation="Passive Wayback Machine URL collection.",
            ),
            ["--help"],
            lambda target, _op, _p: [target],
            lambda t, s: _parse_urls_output("waybackurls", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="httpx",
                name="httpx",
                description="Fast HTTP prober for status codes, titles, TLS, and tech detection.",
                version="1.0.0",
                category="recon",
                permission_classification="active",
                scope_required=True,
                binary_name="httpx",
                install_requirements="go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
                supported_operations=["probe_http"],
                input_schema=target_schema,
                output_schema={"assets": "list[url]", "observations": "list[http_service]"},
                execution_limits={"timeout_seconds": 60, "max_concurrency": 2, "rate_limit_rpm": 30},
                documentation="Active HTTP metadata probe gated by Scope Guardian + explicit approval.",
            ),
            ["-version"],
            lambda target, _op, _p: ["-u", target, "-tech-detect", "-status-code", "-title", "-json", "-silent", "-rl", "2"],
            _parse_httpx_jsonl,
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="naabu",
                name="Naabu",
                description="Fast port scanner constrained to policy-allowed ports.",
                version="1.0.0",
                category="recon",
                permission_classification="active",
                scope_required=True,
                binary_name="naabu",
                install_requirements="go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
                supported_operations=["scan_ports"],
                input_schema=target_schema,
                execution_limits={"timeout_seconds": 60, "max_concurrency": 1},
                documentation="Active port scan requiring Scope Guardian approval and allowed port list.",
            ),
            ["-version"],
            lambda target, _op, p: ["-host", target, "-p", str(p.get("ports", "80,443")), "-json", "-silent"],
            lambda t, s: ([], [{"kind": "port_scan", "raw": s[:4000]}]),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="nmap",
                name="Nmap",
                description="Network mapper and service/version detection scanner.",
                version="1.0.0",
                category="recon",
                permission_classification="active",
                scope_required=True,
                binary_name="nmap",
                install_requirements="sudo apt-get install -y nmap",
                supported_operations=["service_discovery"],
                input_schema=target_schema,
                execution_limits={"timeout_seconds": 90, "max_concurrency": 1},
                documentation="Active service scan constrained to authorized target IP/host and ports.",
            ),
            ["--version"],
            lambda target, _op, p: ["-sV", "-Pn", "-p", str(p.get("ports", "80,443")), target],
            lambda t, s: ([], [{"kind": "nmap_output", "target": t, "text": s[:6000]}]),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="whatweb",
                name="WhatWeb",
                description="Next-generation web technology fingerprinter.",
                version="1.0.0",
                category="recon",
                permission_classification="active",
                scope_required=True,
                binary_name="whatweb",
                install_requirements="sudo apt-get install -y whatweb",
                supported_operations=["fingerprint_tech"],
                input_schema=target_schema,
                documentation="Active web fingerprinting gated by Scope Guardian.",
            ),
            ["--version"],
            lambda target, _op, _p: ["--log-json=-", "-a", "1", target],
            lambda t, s: _parse_json_report("whatweb", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="katana",
                name="Katana",
                description="Crawling and spidering framework for authorized endpoints.",
                version="1.0.0",
                category="recon",
                permission_classification="active",
                scope_required=True,
                binary_name="katana",
                install_requirements="go install github.com/projectdiscovery/katana/cmd/katana@latest",
                supported_operations=["crawl_urls"],
                input_schema=target_schema,
                documentation="Active crawler limited to depth 2 and Scope Guardian rules.",
            ),
            ["-version"],
            lambda target, _op, _p: ["-u", target, "-d", "2", "-silent", "-rl", "2"],
            lambda t, s: _parse_urls_output("katana", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="nuclei",
                name="Nuclei",
                description="Template-based vulnerability scanner requiring strict human approval.",
                version="1.0.0",
                category="scanner",
                permission_classification="active",
                scope_required=True,
                binary_name="nuclei",
                install_requirements="go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
                supported_operations=["template_scan"],
                input_schema=target_schema,
                execution_limits={"timeout_seconds": 120, "max_concurrency": 1, "rate_limit_rpm": 20},
                documentation="Active vulnerability template verification strictly requiring Scope Guardian approval.",
            ),
            ["-version"],
            lambda target, _op, _p: ["-u", target, "-severity", "low,medium,high,critical", "-jsonl", "-silent", "-rl", "2"],
            _parse_nuclei_jsonl,
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="semgrep",
                name="Semgrep",
                description="Static code analysis for source repositories and local audit workspaces.",
                version="1.0.0",
                category="static_analysis",
                permission_classification="analysis",
                scope_required=False,
                binary_name="semgrep",
                install_requirements="pip install semgrep",
                supported_operations=["scan_code"],
                input_schema=target_schema,
                documentation="Offline/local static code analysis.",
            ),
            ["--version"],
            lambda target, _op, _p: ["--json", "--quiet", target],
            lambda t, s: _parse_json_report("semgrep", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="trivy",
                name="Trivy",
                description="Dependency, container image, and IaC vulnerability scanner.",
                version="1.0.0",
                category="static_analysis",
                permission_classification="analysis",
                scope_required=False,
                binary_name="trivy",
                install_requirements="https://aquasecurity.github.io/trivy/latest/getting-started/installation/",
                supported_operations=["scan_fs"],
                input_schema=target_schema,
                documentation="Local filesystem/SBOM vulnerability scan.",
            ),
            ["--version"],
            lambda target, _op, _p: ["fs", "--format", "json", "--quiet", target],
            lambda t, s: _parse_json_report("trivy", t, s),
        ),
        CliSecurityToolAdapter(
            AdapterMetadata(
                integration_id="gitleaks",
                name="Gitleaks",
                description="Secret and credential leak detector for git repositories.",
                version="1.0.0",
                category="static_analysis",
                permission_classification="analysis",
                scope_required=False,
                binary_name="gitleaks",
                install_requirements="go install github.com/gitleaks/gitleaks/v8@latest",
                supported_operations=["detect_secrets"],
                input_schema=target_schema,
                documentation="Local repository secret scanning.",
            ),
            ["version"],
            lambda target, _op, _p: ["detect", "--source", target, "--report-format", "json", "--no-git"],
            lambda t, s: _parse_json_report("gitleaks", t, s),
        ),
    ]
