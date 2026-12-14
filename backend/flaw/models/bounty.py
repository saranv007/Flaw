from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from flaw.database import Base
from flaw.models.base import SoftDeleteMixin, TimestampMixin, UUIDPrimaryKeyMixin


class Project(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "projects"
    __table_args__ = (Index("ix_projects_workspace", "workspace_id"),)

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(180), nullable=False)
    slug: Mapped[str] = mapped_column(String(140), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    authorization_status: Mapped[str] = mapped_column(
        String(32), default="pending", nullable=False
    )  # pending | active | suspended | expired
    authorized_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    authorized_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)

    programs: Mapped[list[Program]] = relationship(back_populates="project")


class Program(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "programs"
    __table_args__ = (
        Index("ix_programs_workspace", "workspace_id"),
        UniqueConstraint("workspace_id", "handle", name="uq_program_workspace_handle"),
    )

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL"), nullable=True
    )
    platform: Mapped[str] = mapped_column(String(64), default="manual", nullable=False)  # hackerone | manual | private
    handle: Mapped[str] = mapped_column(String(160), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    url: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    state: Mapped[str] = mapped_column(String(32), default="active", nullable=False)
    offers_bounties: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    reward_min: Mapped[float | None] = mapped_column(Float, nullable=True)
    reward_max: Mapped[float | None] = mapped_column(Float, nullable=True)
    currency: Mapped[str] = mapped_column(String(12), default="USD", nullable=False)
    severity_guidelines_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    restrictions_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    policy_hash: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)

    project: Mapped[Project | None] = relationship(back_populates="programs")
    policies: Mapped[list[ProgramPolicy]] = relationship(
        back_populates="program", cascade="all, delete-orphan"
    )
    scope_entries: Mapped[list[ScopeEntry]] = relationship(
        back_populates="program", cascade="all, delete-orphan"
    )


class ProgramPolicy(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "program_policies"
    __table_args__ = (Index("ix_program_policies_ws", "workspace_id"),)

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    program_id: Mapped[str] = mapped_column(
        ForeignKey("programs.id", ondelete="CASCADE"), nullable=False
    )
    active_version_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    default_decision: Mapped[str] = mapped_column(String(16), default="DENY", nullable=False)
    require_approval_for_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_rate_rpm: Mapped[int] = mapped_column(Integer, default=30, nullable=False)
    max_concurrency: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    allow_redirects: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    dns_resolution_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    allowed_time_window_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    allowed_tools_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    blocked_tools_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    program: Mapped[Program] = relationship(back_populates="policies")
    versions: Mapped[list[PolicyVersion]] = relationship(
        back_populates="policy", cascade="all, delete-orphan"
    )


class PolicyVersion(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "policy_versions"
    __table_args__ = (
        UniqueConstraint("policy_id", "version_number", name="uq_policy_version_num"),
    )

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    policy_id: Mapped[str] = mapped_column(
        ForeignKey("program_policies.id", ondelete="CASCADE"), nullable=False
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_markdown: Mapped[str] = mapped_column(Text, default="", nullable=False)
    policy_snapshot_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    diff_summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    checksum: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)

    policy: Mapped[ProgramPolicy] = relationship(back_populates="versions")


class ScopeEntry(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "scope_entries"
    __table_args__ = (Index("ix_scope_entries_program", "program_id"),)

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    program_id: Mapped[str] = mapped_column(
        ForeignKey("programs.id", ondelete="CASCADE"), nullable=False
    )
    asset_type: Mapped[str] = mapped_column(String(48), nullable=False)  # domain | wildcard | cidr | ip | url | repo | api
    identifier: Mapped[str] = mapped_column(String(512), nullable=False)
    is_in_scope: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    eligible_for_bounty: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    max_severity: Mapped[str] = mapped_column(String(32), default="critical", nullable=False)
    allowed_methods_json: Mapped[list] = mapped_column(JSON, default=lambda: ["GET", "HEAD", "OPTIONS"], nullable=False)
    allowed_ports_json: Mapped[list] = mapped_column(JSON, default=lambda: [80, 443], nullable=False)
    allowed_paths_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    excluded_paths_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    instructions: Mapped[str] = mapped_column(Text, default="", nullable=False)

    program: Mapped[Program] = relationship(back_populates="scope_entries")


class Asset(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "assets"
    __table_args__ = (
        Index("ix_assets_workspace", "workspace_id"),
        UniqueConstraint("workspace_id", "asset_type", "value", name="uq_asset_ws_type_value"),
    )

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL"), nullable=True
    )
    program_id: Mapped[str | None] = mapped_column(
        ForeignKey("programs.id", ondelete="SET NULL"), nullable=True
    )
    asset_type: Mapped[str] = mapped_column(String(48), nullable=False)  # domain | subdomain | ip | service | url | technology
    value: Mapped[str] = mapped_column(String(1024), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(1024), index=True, nullable=False)
    source_tool: Mapped[str] = mapped_column(String(80), default="manual", nullable=False)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="discovered", nullable=False)
    technologies_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    dns_records_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    http_metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AssetRelationship(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "asset_relationships"
    __table_args__ = (
        UniqueConstraint("source_asset_id", "target_asset_id", "relation_type", name="uq_asset_rel"),
    )

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    source_asset_id: Mapped[str] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    target_asset_id: Mapped[str] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    relation_type: Mapped[str] = mapped_column(String(64), nullable=False)  # resolves_to | subdomain_of | hosts_service | serves_url | uses_tech
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
