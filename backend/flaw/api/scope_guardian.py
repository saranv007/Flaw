from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.core.audit import emit_notification, record_audit_event
from flaw.core.scope_guardian import ScopeGuardian
from flaw.core.security import utcnow
from flaw.database import get_db
from flaw.models.intelligence import ApprovalRequest

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["scope-guardian"])


class EvaluateScopeRequest(BaseModel):
    program_id: str | None = None
    target: str = Field(min_length=1, max_length=1024)
    tool_id: str = Field(default="flaw_dns_intel", min_length=1, max_length=96)
    operation_mode: Literal["passive", "active", "analysis"] = "passive"
    http_method: str = "GET"
    port: int | None = Field(default=None, ge=1, le=65535)
    requested_rate_rpm: int = Field(default=10, ge=1, le=2000)
    requested_concurrency: int = Field(default=1, ge=1, le=100)
    redirect_target: str | None = None
    resolved_ips: list[str] | None = None
    approval_id: str | None = None


class CreateApprovalRequest(BaseModel):
    program_id: str | None = None
    operation_type: Literal["tool_execution", "workflow_node", "report_submission"] = "tool_execution"
    target_identifier: str = Field(min_length=1, max_length=512)
    tool_or_agent_id: str = Field(min_length=1, max_length=96)
    justification: str = Field(min_length=3, max_length=2000)
    context: dict = Field(default_factory=dict)


class DecideApprovalRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    review_note: str = ""


@router.post("/scope-guardian/evaluate")
def evaluate_scope(
    payload: EvaluateScopeRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("scope:evaluate")),
    db: Session = Depends(get_db),
):
    res = ScopeGuardian.evaluate(
        db,
        workspace_id=ctx.workspace.id,
        program_id=payload.program_id,
        target=payload.target,
        tool_id=payload.tool_id,
        operation_mode=payload.operation_mode,
        http_method=payload.http_method,
        port=payload.port,
        requested_rate_rpm=payload.requested_rate_rpm,
        requested_concurrency=payload.requested_concurrency,
        redirect_target=payload.redirect_target,
        resolved_ips=payload.resolved_ips,
        approval_id=payload.approval_id,
        actor_user_id=ctx.user.id,
    )
    db.commit()
    return res.to_dict()


@router.get("/approvals")
def list_approvals(
    status_filter: str | None = None,
    ctx: WorkspaceContext = Depends(require_workspace_permission("scope:evaluate")),
    db: Session = Depends(get_db),
):
    stmt = select(ApprovalRequest).where(ApprovalRequest.workspace_id == ctx.workspace.id)
    if status_filter:
        stmt = stmt.where(ApprovalRequest.status == status_filter)
    rows = db.scalars(stmt.order_by(ApprovalRequest.created_at.desc())).all()
    return {
        "items": [
            {
                "id": r.id,
                "program_id": r.program_id,
                "operation_type": r.operation_type,
                "target_identifier": r.target_identifier,
                "tool_or_agent_id": r.tool_or_agent_id,
                "justification": r.justification,
                "context": r.context_json,
                "status": r.status,
                "requested_by": r.requested_by,
                "reviewed_by": r.reviewed_by,
                "reviewed_at": r.reviewed_at.isoformat() if r.reviewed_at else None,
                "review_note": r.review_note,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/approvals", status_code=status.HTTP_201_CREATED)
def request_approval(
    payload: CreateApprovalRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("scope:evaluate")),
    db: Session = Depends(get_db),
):
    req = ApprovalRequest(
        workspace_id=ctx.workspace.id,
        program_id=payload.program_id,
        operation_type=payload.operation_type,
        target_identifier=payload.target_identifier,
        tool_or_agent_id=payload.tool_or_agent_id,
        justification=payload.justification,
        context_json=payload.context,
        status="pending",
        requested_by=ctx.user.id,
    )
    db.add(req)
    record_audit_event(
        db,
        action="approval.request",
        resource_type="approval_request",
        resource_id=req.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"target": req.target_identifier, "tool": req.tool_or_agent_id},
    )
    db.commit()
    return {
        "id": req.id,
        "status": req.status,
        "target_identifier": req.target_identifier,
        "tool_or_agent_id": req.tool_or_agent_id,
        "created_at": req.created_at.isoformat(),
    }


@router.post("/approvals/{approval_id}/decide")
def decide_approval(
    approval_id: str,
    payload: DecideApprovalRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("scope:approve")),
    db: Session = Depends(get_db),
):
    req = db.scalar(
        select(ApprovalRequest).where(
            ApprovalRequest.id == approval_id,
            ApprovalRequest.workspace_id == ctx.workspace.id,
        )
    )
    if req is None:
        raise HTTPException(status_code=404, detail="Approval request not found")
    if req.status != "pending":
        raise HTTPException(status_code=409, detail=f"Approval request is already '{req.status}'")

    req.status = payload.decision
    req.reviewed_by = ctx.user.id
    req.reviewed_at = utcnow()
    req.review_note = payload.review_note

    emit_notification(
        db,
        workspace_id=ctx.workspace.id,
        user_id=req.requested_by,
        title=f"Approval {payload.decision}: {req.tool_or_agent_id}",
        message=f"Target {req.target_identifier} was {payload.decision}.",
        category="scope_guardian",
        severity="info" if payload.decision == "approved" else "warning",
        link_path="/recon",
    )
    record_audit_event(
        db,
        action=f"approval.{payload.decision}",
        resource_type="approval_request",
        resource_id=req.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        decision="ALLOW" if payload.decision == "approved" else "DENY",
        details={"target": req.target_identifier, "tool": req.tool_or_agent_id, "note": payload.review_note},
    )
    db.commit()
    return {"id": req.id, "status": req.status, "reviewed_at": req.reviewed_at.isoformat()}
