from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class FlawAdapterSpec:
    integration_id: str
    name: str
    description: str
    version: str
    category: str
    permission_classification: str  # passive | active | analysis | integration
    scope_required: bool = True
    install_requirements: str = ""
    credential_requirements: list[str] = field(default_factory=list)
    supported_operations: list[str] = field(default_factory=list)
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] = field(default_factory=dict)
    execution_limits: dict[str, Any] = field(default_factory=lambda: {"timeout_seconds": 60, "max_concurrency": 2})


@dataclass
class FlawHealth:
    status: str  # installed | available | requires_configuration | unavailable
    health_status: str  # healthy | degraded | unconfigured | unavailable
    detected_version: str | None = None
    message: str = ""


@dataclass
class FlawResult:
    success: bool
    status: str
    summary: str
    normalized_assets: list[dict[str, Any]] = field(default_factory=list)
    normalized_observations: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None


class FlawAdapterBase(ABC):
    spec: FlawAdapterSpec

    @abstractmethod
    def check_health(self, credentials: dict[str, Any] | None = None) -> FlawHealth:
        raise NotImplementedError

    @abstractmethod
    def execute(
        self,
        operation: str,
        params: dict[str, Any],
        credentials: dict[str, Any] | None = None,
    ) -> FlawResult:
        raise NotImplementedError
