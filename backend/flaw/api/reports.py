from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.core.audit import record_audit_event
from flaw.core.report_engine import render_finding_markdown, render_markdown_to_pdf_bytes
from flaw.core.security import utcnow
from flaw.database import get_db
from flaw.models.bounty import Program
from flaw.models.intelligence import Evidence, Finding
from flaw.models.management import Report, Submission

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["reports-submissions"])


class GenerateReportRequest(BaseModel):
    finding_id: str
    template_name: Literal["standard_v1", "hackerone_disclosure_v1", "executive_summary_v1"] = "standard_v1"
    title: str | None = None


class CreateSubmissionRequest(BaseModel):
    report_id: str
    platform: Literal["manual_export", "hackerone_api"] = "manual_export"
    human_confirmed: bool = False
    external_reference: str = ""


class UpdateSubmissionStatusRequest(BaseModel):
    status: Literal["submitted", "triaged", "resolved", "duplicate", "informative"]
    external_reference: str | None = None


def _serialize_report(r: Report) -> dict:
    return {
        "id": r.id,
        "finding_id": r.finding_id,
        "program_id": r.program_id,
        "title": r.title,
        "template_name": r.template_name,
        "status": r.status,
        "markdown_content": r.markdown_content,
        "sanitized_content": r.sanitized_content,
        "created_at": r.created_at.isoformat(),
        "updated_at": r.updated_at.isoformat(),
    }


@router.get("/reports")
def list_reports(
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:read")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(Report)
        .where(Report.workspace_id == ctx.workspace.id, Report.deleted_at.is_(None))
        .order_by(Report.created_at.desc())
    ).all()
    return {"items": [_serialize_report(r) for r in rows]}


@router.post("/reports/generate", status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: GenerateReportRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("report:write")),
    db: Session = Depends(get_db),
):
    finding = db.scalar(
        select(Finding).where(
            Finding.id == payload.finding_id,
            Finding.workspace_id == ctx.workspace.id,
            Finding.deleted_at.is_(None),
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")

    prog = db.get(Program, finding.program_id) if finding.program_id else None
    ev_items = db.scalars(
        select(Evidence).where(Evidence.finding_id == finding.id, Evidence.deleted_at.is_(None))
    ).all()
    raw_md, san_md = render_finding_markdown(finding, prog, ev_items, template_name=payload.template_name)

    rep = Report(
        workspace_id=ctx.workspace.id,
        finding_id=finding.id,
        program_id=finding.program_id,
        title=payload.title or f"Disclosure Report: {finding.title}",
        template_name=payload.template_name,
        status="ready_for_review",
        markdown_content=raw_md,
        sanitized_content=san_md,
        metadata_json={"evidence_count": len(ev_items)},
        created_by=ctx.user.id,
    )
    db.add(rep)
    record_audit_event(
        db,
        action="report.generate",
        resource_type="report",
        resource_id=rep.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"finding_id": finding.id, "template": payload.template_name},
    )
    db.commit()
    return _serialize_report(rep)


@router.get("/reports/{report_id}/export/markdown")
def export_report_markdown(
    report_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:read")),
    db: Session = Depends(get_db),
):
    rep = db.scalar(
        select(Report).where(
            Report.id == report_id, Report.workspace_id == ctx.workspace.id, Report.deleted_at.is_(None)
        )
    )
    if rep is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return Response(
        content=rep.sanitized_content.encode("utf-8"),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="flaw-report-{rep.id[:8]}.md"'},
    )


@router.get("/reports/{report_id}/export/pdf")
def export_report_pdf(
    report_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:read")),
    db: Session = Depends(get_db),
):
    rep = db.scalar(
        select(Report).where(
            Report.id == report_id, Report.workspace_id == ctx.workspace.id, Report.deleted_at.is_(None)
        )
    )
    if rep is None:
        raise HTTPException(status_code=404, detail="Report not found")
    pdf_bytes = render_markdown_to_pdf_bytes(rep.title, rep.sanitized_content)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="flaw-report-{rep.id[:8]}.pdf"'},
    )


@router.get("/submissions")
def list_submissions(
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:read")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(Submission)
        .where(Submission.workspace_id == ctx.workspace.id)
        .order_by(Submission.created_at.desc())
    ).all()
    return {
        "items": [
            {
                "id": s.id,
                "report_id": s.report_id,
                "program_id": s.program_id,
                "platform": s.platform,
                "external_reference": s.external_reference,
                "status": s.status,
                "human_confirmed": s.human_confirmed,
                "confirmed_by": s.confirmed_by,
                "confirmed_at": s.confirmed_at.isoformat() if s.confirmed_at else None,
                "response_payload": s.response_payload_json,
                "created_at": s.created_at.isoformat(),
            }
            for s in rows
        ]
    }


@router.post("/submissions", status_code=status.HTTP_201_CREATED)
def create_submission(
    payload: CreateSubmissionRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("report:submit_confirm")),
    db: Session = Depends(get_db),
):
    if not payload.human_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Automatic submission is prohibited. Explicit human_confirmed=true is mandatory.",
        )

    rep = db.scalar(
        select(Report).where(
            Report.id == payload.report_id, Report.workspace_id == ctx.workspace.id, Report.deleted_at.is_(None)
        )
    )
    if rep is None:
        raise HTTPException(status_code=404, detail="Report not found")

    now = utcnow()
    sub = Submission(
        workspace_id=ctx.workspace.id,
        report_id=rep.id,
        program_id=rep.program_id,
        platform=payload.platform,
        external_reference=payload.external_reference,
        status="confirmed_manual" if payload.platform == "manual_export" else "submitted",
        human_confirmed=True,
        confirmed_by=ctx.user.id,
        confirmed_at=now,
        response_payload_json={
            "note": (
                "Sanitized draft confirmed for manual researcher submission."
                if payload.platform == "manual_export"
                else "Confirmed by human reviewer; use exported sanitized draft with authorized HackerOne credential."
            )
        },
    )
    db.add(sub)
    finding = db.get(Finding, rep.finding_id)
    if finding and finding.status in {"draft", "under_review", "verified", "report_ready"}:
        finding.status = "submitted"
    rep.status = "approved"
    record_audit_event(
        db,
        action="submission.confirm",
        resource_type="submission",
        resource_id=sub.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"report_id": rep.id, "platform": payload.platform, "human_confirmed": True},
    )
    db.commit()
    return {
        "id": sub.id,
        "report_id": sub.report_id,
        "platform": sub.platform,
        "status": sub.status,
        "human_confirmed": sub.human_confirmed,
        "confirmed_at": sub.confirmed_at.isoformat() if sub.confirmed_at else None,
    }


@router.patch("/submissions/{submission_id}")
def update_submission_status(
    submission_id: str,
    payload: UpdateSubmissionStatusRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:write")),
    db: Session = Depends(get_db),
):
    sub = db.scalar(
        select(Submission).where(Submission.id == submission_id, Submission.workspace_id == ctx.workspace.id)
    )
    if sub is None:
        raise HTTPException(status_code=404, detail="Submission not found")
    sub.status = payload.status
    if payload.external_reference is not None:
        sub.external_reference = payload.external_reference
    rep = db.get(Report, sub.report_id)
    if rep:
        finding = db.get(Finding, rep.finding_id)
        if finding:
            finding.status = payload.status
    db.commit()
    return {"id": sub.id, "status": sub.status, "external_reference": sub.external_reference}
