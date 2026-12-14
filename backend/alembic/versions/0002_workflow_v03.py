"""Workflow Engine v0.3.0 schema additions (node_executions, execution_variables, version change_summary).

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-15 00:30:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002"
down_revision: Union[str, None] = "0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)

    wf_ver_cols = {c["name"] for c in inspector.get_columns("workflow_versions")}
    if "change_summary" not in wf_ver_cols:
        op.add_column(
            "workflow_versions",
            sa.Column(
                "change_summary",
                sa.String(length=500),
                nullable=False,
                server_default="Updated workflow graph",
            ),
        )

    if not inspector.has_table("node_executions"):
        op.create_table(
            "node_executions",
            sa.Column("workspace_id", sa.String(length=36), nullable=False),
            sa.Column("execution_id", sa.String(length=36), nullable=False),
            sa.Column("node_key", sa.String(length=80), nullable=False),
            sa.Column("node_type", sa.String(length=80), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False),
            sa.Column("attempt_number", sa.Integer(), nullable=False),
            sa.Column("inputs_json", sa.JSON(), nullable=False),
            sa.Column("outputs_json", sa.JSON(), nullable=False),
            sa.Column("error_details_json", sa.JSON(), nullable=False),
            sa.Column("retry_history_json", sa.JSON(), nullable=False),
            sa.Column("duration_ms", sa.Integer(), nullable=False),
            sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["execution_id"], ["workflow_executions.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_node_exec_execution", "node_executions", ["execution_id"], unique=False)

    if not inspector.has_table("execution_variables"):
        op.create_table(
            "execution_variables",
            sa.Column("workspace_id", sa.String(length=36), nullable=False),
            sa.Column("execution_id", sa.String(length=36), nullable=False),
            sa.Column("key", sa.String(length=120), nullable=False),
            sa.Column("value_json", sa.JSON(), nullable=False),
            sa.Column("source_node_key", sa.String(length=80), nullable=False),
            sa.Column("id", sa.String(length=36), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["execution_id"], ["workflow_executions.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("execution_id", "key", name="uq_exec_var_key"),
        )


def downgrade() -> None:
    op.drop_table("execution_variables")
    op.drop_index("ix_node_exec_execution", table_name="node_executions")
    op.drop_table("node_executions")
    op.drop_column("workflow_versions", "change_summary")
