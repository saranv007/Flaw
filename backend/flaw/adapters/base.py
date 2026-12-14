from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class AdapterMetadata:
    integration_id: str
    name: str
    description: str
    version: str
    category: str  # recon | scanner | static_analysis | integration | ai | infrastructure
    permission_classification: str  # passive | active | analysis | integration
    scope_required: bool
    install_requirements: str
    binary_name: str | None = None
    credential_requirements: list[str] = field(default_factory=list)
    supported_operations: list[str] = field(default_factory=list)
    config_schema: dict[str, Any] = field(default_factory=dict)
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] = field(default_factory=dict)
    execution_limits: dict[str, Any] = field(default_factory=lambda: {"timeout_seconds": 60, "max_concurrency": 2})
    documentation: str = ""


@dataclass
class ToolHealthResult:
    status: str  # installed | available | requires_configuration | unavailable
    health_status: str  # healthy | degraded | unconfigured | unavailable
    detected_version: str | None = None
    binary_path: str | None = None
    message: str = ""


@dataclass
class ToolExecutionResult:
    success: bool
    status: str  # completed | scope_denied | approval_required | unavailable | failed
    summary: str
    normalized_assets: list[dict[str, Any]] = field(default_factory=list)
    normalized_observations: list[dict[str, Any]] = field(default_factory=list)
    raw_output: str = ""
    error: str | None = None
    duration_ms: int = 0


class BaseToolAdapter(ABC):
    metadata: AdapterMetadata

    @abstractmethod
    def check_health(self, credentials: dict[str, Any] | None = None) -> ToolHealthResult:
        raise NotImplementedError

    @abstractmethod
    def execute(
        self,
        operation: str,
        params: dict[str, Any],
        credentials: dict[str, Any] | None = None,
        timeout_seconds: int = 60,
    ) -> ToolExecutionResult:
        raise NotImplementedError
