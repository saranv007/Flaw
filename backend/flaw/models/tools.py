from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from flaw.database import Base
from flaw.models.base import SoftDeleteMixin, TimestampMixin, UUIDPrimaryKeyMixin


class ToolIntegration(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "tool_integrations"
    __table_args__ = (
        UniqueConstraint("integration_id", name="uq_tool_integration_id"),
    )

    integration_id: Mapped[str] = mapped_column(String(96), nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    version: Mapped[str] = mapped_column(String(64), default="0.1.0", nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    permission_classification: Mapped[str] = mapped_column(
        String(32), default="passive", nullable=False
    )  # passive | active | analysis | integration
    status: Mapped[str] = mapped_column(
        String(32), default="unavailable", nullable=False
    )  # installed | available | requires_configuration | unavailable
    health_status: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    binary_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    install_requirements: Mapped[str] = mapped_column(Text, default="", nullable=False)
    config_schema_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    input_schema_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    output_schema_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    execution_limits_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    scope_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    documentation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    last_successful_execution_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    versions: Mapped[list[ToolVersion]] = relationship(
        back_populates="tool_integration", cascade="all, delete-orphan"
    )


class ToolVersion(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "tool_versions"

    tool_integration_id: Mapped[str] = mapped_column(
        ForeignKey("tool_integrations.id", ondelete="CASCADE"), nullable=False
    )
    detected_version: Mapped[str] = mapped_column(String(128), nullable=False)
    binary_path: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    is_current: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    tool_integration: Mapped[ToolIntegration] = relationship(back_populates="versions")


class Credential(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "credentials"
    __table_args__ = (
        Index("ix_credentials_workspace", "workspace_id"),
        UniqueConstraint("workspace_id", "name", name="uq_credential_ws_name"),
    )

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)  # hackerone | github | openai | ollama | slack | discord | webhook | zap | burp
    encrypted_payload: Mapped[str] = mapped_column(Text, nullable=False)
    redacted_preview: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    scopes_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    last_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rotation_interval_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
