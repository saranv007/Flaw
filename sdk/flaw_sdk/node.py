from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class FlawNodeSpec:
    node_type: str
    category: str  # trigger | intelligence | ai | logic | integration | output
    label: str
    description: str
    config_schema: dict[str, Any] = field(default_factory=dict)
    requires_approval: bool = False


class FlawNodeBase(ABC):
    spec: FlawNodeSpec

    @abstractmethod
    def run(self, config: dict[str, Any], input_payload: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Return (output_payload, branch_handle)."""
        raise NotImplementedError
