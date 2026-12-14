from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from flaw.database import Base
from flaw.models.base import SoftDeleteMixin, TimestampMixin, UUIDPrimaryKeyMixin


class Finding(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_ws_status", "workspace_id", "status"),)

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL"), nullable=True
    )
    program_id: Mapped[str | None] = mapped_column(
        ForeignKey("programs.id", ondelete="SET NULL"), nullable=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    vulnerability_type: Mapped[str] = mapped_column(String(96), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="draft", nullable=False
    )  # draft | under_review | verified | report_ready | submitted | triaged | resolved | duplicate | informative
    severity: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)  # info | low | medium | high | critical
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    cwe_id: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    owasp_category: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    affected_asset: Mapped[str] = mapped_column(String(512), default="", nullable=False)
    affected_endpoint: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    affected_parameter: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    preconditions: Mapped[str] = mapped_column(Text, default="", nullable=False)
    reproduction_steps: Mapped[str] = mapped_column(Text, default="", nullable=False)
    expected_behavior: Mapped[str] = mapped_column(Text, default="", nullable=False)
    actual_behavior: Mapped[str] = mapped_column(Text, default="", nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, default="", nullable=False)
    impact: Mapped[str] = mapped_column(Text, default="", nullable=False)
    remediation: Mapped[str] = mapped_column(Text, default="", nullable=False)
    references_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    is_false_positive: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    false_positive_reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)

    fingerprints: Mapped[list[FindingFingerprint]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class FindingFingerprint(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "finding_fingerprints"
    __table_args__ = (Index("ix_fingerprint_hash", "fingerprint_hash"),)

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    finding_id: Mapped[str] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), nullable=False
    )
    fingerprint_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    canonical_signature: Mapped[str] = mapped_column(Text, nullable=False)
    components_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    finding: Mapped[Finding] = relationship(back_populates="fingerprints")


class Evidence(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "evidence"
    __table_args__ = (Index("ix_evidence_workspace", "workspace_id"),)

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL"), nullable=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(48), nullable=False)  # screenshot | http_exchange | log | text | json | har | tool_output | note
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    storage_key: Mapped[str] = mapped_column(String(512), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    provenance: Mapped[str] = mapped_column(String(255), default="manual_upload", nullable=False)
    tags_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    retention_days: Mapped[int] = mapped_column(Integer, default=365, nullable=False)
    captured_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    uploaded_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)


class EvidenceRelationship(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "evidence_relationships"

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    evidence_id: Mapped[str] = mapped_column(
        ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False
    )
    entity_type: Mapped[str] = mapped_column(String(48), nullable=False)  # finding | asset | execution | report
    entity_id: Mapped[str] = mapped_column(String(36), nullable=False)
    relation_note: Mapped[str] = mapped_column(String(500), default="", nullable=False)


class ResearchNote(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "research_notes"

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    project_id: Mapped[str | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL"), nullable=True
    )
    program_id: Mapped[str | None] = mapped_column(
        ForeignKey("programs.id", ondelete="SET NULL"), nullable=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    content_markdown: Mapped[str] = mapped_column(Text, default="", nullable=False)
    tags_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)


class ResearchMemory(Base, UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "research_memory"
    __table_args__ = (Index("ix_research_memory_ws_cat", "workspace_id", "category"),)

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    program_id: Mapped[str | None] = mapped_column(
        ForeignKey("programs.id", ondelete="SET NULL"), nullable=True
    )
    category: Mapped[str] = mapped_column(String(64), nullable=False)  # program_note | verified_finding | false_positive | tool_result | reproduction_method | lesson_learned
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    source_entity_type: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    source_entity_id: Mapped[str] = mapped_column(String(36), default="", nullable=False)
    tags_json: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)


class ResearchGraphNode(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "research_graph_nodes"
    __table_args__ = (
        UniqueConstraint("workspace_id", "node_type", "entity_id", name="uq_graph_ws_type_entity"),
    )

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    node_type: Mapped[str] = mapped_column(String(48), nullable=False)  # program | domain | subdomain | ip | service | technology | url | finding | evidence | researcher | execution
    entity_id: Mapped[str] = mapped_column(String(120), nullable=False)
    label: Mapped[str] = mapped_column(String(320), nullable=False)
    properties_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class ResearchGraphEdge(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "research_graph_edges"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id", "source_node_id", "target_node_id", "relation",
            name="uq_graph_edge"
        ),
    )

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    source_node_id: Mapped[str] = mapped_column(
        ForeignKey("research_graph_nodes.id", ondelete="CASCADE"), nullable=False
    )
    target_node_id: Mapped[str] = mapped_column(
        ForeignKey("research_graph_nodes.id", ondelete="CASCADE"), nullable=False
    )
    relation: Mapped[str] = mapped_column(String(64), nullable=False)
    weight: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    properties_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class ApprovalRequest(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "approval_requests"
    __table_args__ = (Index("ix_approvals_ws_status", "workspace_id", "status"),)

    workspace_id: Mapped[str] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    program_id: Mapped[str | None] = mapped_column(
        ForeignKey("programs.id", ondelete="SET NULL"), nullable=True
    )
    operation_type: Mapped[str] = mapped_column(String(64), nullable=False)  # tool_execution | workflow_node | report_submission
    target_identifier: Mapped[str] = mapped_column(String(512), nullable=False)
    tool_or_agent_id: Mapped[str] = mapped_column(String(96), nullable=False)
    justification: Mapped[str] = mapped_column(Text, default="", nullable=False)
    context_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)  # pending | approved | rejected | consumed | expired
    requested_by: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    reviewed_by: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
