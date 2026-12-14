from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.core.asset_ingestor import upsert_graph_edge, upsert_graph_node
from flaw.core.audit import record_audit_event
from flaw.core.correlation import correlate_workspace_intelligence
from flaw.core.fingerprint import find_duplicate_candidates, upsert_fingerprint_for_finding
from flaw.core.planner import generate_research_plan
from flaw.core.security import utcnow
from flaw.database import get_db
from flaw.models.intelligence import (
    Finding,
    FindingFingerprint,
    ResearchGraphEdge,
    ResearchGraphNode,
    ResearchMemory,
)

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["intelligence"])

FINDING_STATUSES = {
    "draft",
    "under_review",
    "verified",
    "report_ready",
    "submitted",
    "triaged",
    "resolved",
    "duplicate",
    "informative",
}


class CreateFindingRequest(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    summary: str = ""
    vulnerability_type: str = Field(min_length=2, max_length=96)
    status: Literal[
        "draft",
        "under_review",
        "verified",
        "report_ready",
        "submitted",
        "triaged",
        "resolved",
        "duplicate",
        "informative",
    ] = "draft"
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str = ""
    cwe_id: str = ""
    owasp_category: str = ""
    program_id: str | None = None
    project_id: str | None = None
    asset_id: str | None = None
    affected_asset: str = ""
    affected_endpoint: str = ""
    affected_parameter: str = ""
    preconditions: str = ""
    reproduction_steps: str = ""
    expected_behavior: str = ""
    actual_behavior: str = ""
    root_cause: str = ""
    impact: str = ""
    remediation: str = ""
    references: list[str] = Field(default_factory=list)


class UpdateFindingRequest(BaseModel):
    title: str | None = None
    summary: str | None = None
    vulnerability_type: str | None = None
    status: str | None = None
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    cwe_id: str | None = None
    owasp_category: str | None = None
    affected_asset: str | None = None
    affected_endpoint: str | None = None
    affected_parameter: str | None = None
    preconditions: str | None = None
    reproduction_steps: str | None = None
    expected_behavior: str | None = None
    actual_behavior: str | None = None
    root_cause: str | None = None
    impact: str | None = None
    remediation: str | None = None
    is_false_positive: bool | None = None
    false_positive_reason: str | None = None


class CreateMemoryRequest(BaseModel):
    category: Literal[
        "program_note",
        "verified_finding",
        "false_positive",
        "tool_result",
        "reproduction_method",
        "lesson_learned",
        "knowledge_base",
    ] = "lesson_learned"
    title: str = Field(min_length=2, max_length=240)
    summary: str = Field(min_length=2)
    program_id: str | None = None
    tags: list[str] = Field(default_factory=list)


class ResearchPlanRequest(BaseModel):
    program_id: str
    objective: str = Field(min_length=3, max_length=1000)


class CreateGraphEdgeRequest(BaseModel):
    source_node_id: str
    target_node_id: str
    relation: str = Field(min_length=2, max_length=64)


def _serialize_finding(db: Session, f: Finding) -> dict[str, Any]:
    fp = db.scalar(select(FindingFingerprint).where(FindingFingerprint.finding_id == f.id))
    return {
        "id": f.id,
        "program_id": f.program_id,
        "project_id": f.project_id,
        "asset_id": f.asset_id,
        "title": f.title,
        "summary": f.summary,
        "vulnerability_type": f.vulnerability_type,
        "status": f.status,
        "severity": f.severity,
        "cvss_score": f.cvss_score,
        "cvss_vector": f.cvss_vector,
        "cwe_id": f.cwe_id,
        "owasp_category": f.owasp_category,
        "affected_asset": f.affected_asset,
        "affected_endpoint": f.affected_endpoint,
        "affected_parameter": f.affected_parameter,
        "preconditions": f.preconditions,
        "reproduction_steps": f.reproduction_steps,
        "expected_behavior": f.expected_behavior,
        "actual_behavior": f.actual_behavior,
        "root_cause": f.root_cause,
        "impact": f.impact,
        "remediation": f.remediation,
        "references": f.references_json,
        "is_false_positive": f.is_false_positive,
        "false_positive_reason": f.false_positive_reason,
        "fingerprint_hash": fp.fingerprint_hash if fp else None,
        "created_at": f.created_at.isoformat(),
        "updated_at": f.updated_at.isoformat(),
    }


@router.get("/findings")
def list_findings(
    status_filter: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:read")),
    db: Session = Depends(get_db),
):
    stmt = select(Finding).where(Finding.workspace_id == ctx.workspace.id, Finding.deleted_at.is_(None))
    if status_filter:
        stmt = stmt.where(Finding.status == status_filter)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    items = db.scalars(stmt.order_by(Finding.updated_at.desc())).all()
    return {"items": [_serialize_finding(db, f) for f in items]}


@router.post("/findings", status_code=status.HTTP_201_CREATED)
def create_finding(
    payload: CreateFindingRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:write")),
    db: Session = Depends(get_db),
):
    finding = Finding(
        workspace_id=ctx.workspace.id,
        program_id=payload.program_id,
        project_id=payload.project_id,
        asset_id=payload.asset_id,
        title=payload.title,
        summary=payload.summary,
        vulnerability_type=payload.vulnerability_type,
        status=payload.status,
        severity=payload.severity,
        cvss_score=payload.cvss_score,
        cvss_vector=payload.cvss_vector,
        cwe_id=payload.cwe_id,
        owasp_category=payload.owasp_category,
        affected_asset=payload.affected_asset,
        affected_endpoint=payload.affected_endpoint,
        affected_parameter=payload.affected_parameter,
        preconditions=payload.preconditions,
        reproduction_steps=payload.reproduction_steps,
        expected_behavior=payload.expected_behavior,
        actual_behavior=payload.actual_behavior,
        root_cause=payload.root_cause,
        impact=payload.impact,
        remediation=payload.remediation,
        references_json=payload.references,
        created_by=ctx.user.id,
    )
    db.add(finding)
    db.flush()
    upsert_fingerprint_for_finding(db, finding)

    fnode = upsert_graph_node(
        db,
        workspace_id=ctx.workspace.id,
        node_type="finding",
        entity_id=finding.id,
        label=finding.title,
        properties={"severity": finding.severity, "type": finding.vulnerability_type},
    )
    if finding.program_id:
        pnode = db.scalar(
            select(ResearchGraphNode).where(
                ResearchGraphNode.workspace_id == ctx.workspace.id,
                ResearchGraphNode.node_type == "program",
                ResearchGraphNode.entity_id == finding.program_id,
            )
        )
        if pnode:
            upsert_graph_edge(
                db,
                workspace_id=ctx.workspace.id,
                source_node_id=pnode.id,
                target_node_id=fnode.id,
                relation="has_finding",
            )

    record_audit_event(
        db,
        action="finding.create",
        resource_type="finding",
        resource_id=finding.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"title": finding.title, "severity": finding.severity},
    )
    db.commit()
    return _serialize_finding(db, finding)


@router.patch("/findings/{finding_id}")
def update_finding(
    finding_id: str,
    payload: UpdateFindingRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:write")),
    db: Session = Depends(get_db),
):
    finding = db.scalar(
        select(Finding).where(
            Finding.id == finding_id,
            Finding.workspace_id == ctx.workspace.id,
            Finding.deleted_at.is_(None),
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    data = payload.model_dump(exclude_none=True)
    if "status" in data and data["status"] not in FINDING_STATUSES:
        raise HTTPException(status_code=400, detail=f"Invalid lifecycle status: {data['status']}")
    for k, v in data.items():
        setattr(finding, k, v)
    upsert_fingerprint_for_finding(db, finding)
    db.commit()
    return _serialize_finding(db, finding)


@router.get("/findings/{finding_id}/duplicates")
def check_finding_duplicates(
    finding_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:read")),
    db: Session = Depends(get_db),
):
    finding = db.scalar(
        select(Finding).where(
            Finding.id == finding_id,
            Finding.workspace_id == ctx.workspace.id,
            Finding.deleted_at.is_(None),
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    candidates = find_duplicate_candidates(db, ctx.workspace.id, finding)
    return {"finding_id": finding.id, "candidates": candidates}


@router.get("/fingerprints")
def list_fingerprints(
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:read")),
    db: Session = Depends(get_db),
):
    fps = db.scalars(
        select(FindingFingerprint).where(FindingFingerprint.workspace_id == ctx.workspace.id)
    ).all()
    return {
        "items": [
            {
                "id": fp.id,
                "finding_id": fp.finding_id,
                "fingerprint_hash": fp.fingerprint_hash,
                "canonical_signature": fp.canonical_signature,
                "components": fp.components_json,
            }
            for fp in fps
        ]
    }


@router.get("/correlation")
def get_cross_tool_correlation(
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:read")),
    db: Session = Depends(get_db),
):
    return correlate_workspace_intelligence(db, ctx.workspace.id)


@router.post("/planner")
def build_research_plan(
    payload: ResearchPlanRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("program:read")),
    db: Session = Depends(get_db),
):
    try:
        plan = generate_research_plan(
            db,
            workspace_id=ctx.workspace.id,
            program_id=payload.program_id,
            objective=payload.objective,
        )
        db.commit()
        return plan
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/graph")
def get_research_graph(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    nodes = db.scalars(
        select(ResearchGraphNode).where(ResearchGraphNode.workspace_id == ctx.workspace.id)
    ).all()
    edges = db.scalars(
        select(ResearchGraphEdge).where(ResearchGraphEdge.workspace_id == ctx.workspace.id)
    ).all()
    return {
        "nodes": [
            {
                "id": n.id,
                "node_type": n.node_type,
                "entity_id": n.entity_id,
                "label": n.label,
                "properties": n.properties_json,
            }
            for n in nodes
        ],
        "edges": [
            {
                "id": e.id,
                "source_node_id": e.source_node_id,
                "target_node_id": e.target_node_id,
                "relation": e.relation,
                "weight": e.weight,
            }
            for e in edges
        ],
    }


@router.post("/graph/edges", status_code=status.HTTP_201_CREATED)
def add_graph_edge(
    payload: CreateGraphEdgeRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:write")),
    db: Session = Depends(get_db),
):
    src = db.scalar(
        select(ResearchGraphNode).where(
            ResearchGraphNode.id == payload.source_node_id,
            ResearchGraphNode.workspace_id == ctx.workspace.id,
        )
    )
    dst = db.scalar(
        select(ResearchGraphNode).where(
            ResearchGraphNode.id == payload.target_node_id,
            ResearchGraphNode.workspace_id == ctx.workspace.id,
        )
    )
    if src is None or dst is None:
        raise HTTPException(status_code=404, detail="Graph node not found")
    edge = upsert_graph_edge(
        db,
        workspace_id=ctx.workspace.id,
        source_node_id=src.id,
        target_node_id=dst.id,
        relation=payload.relation,
    )
    db.commit()
    return {"id": edge.id, "relation": edge.relation}


@router.get("/memory")
def list_research_memory(
    category: str | None = Query(default=None),
    q: str | None = Query(default=None),
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    stmt = select(ResearchMemory).where(
        ResearchMemory.workspace_id == ctx.workspace.id,
        ResearchMemory.deleted_at.is_(None),
    )
    if category:
        stmt = stmt.where(ResearchMemory.category == category)
    if q:
        stmt = stmt.where(ResearchMemory.title.ilike(f"%{q}%") | ResearchMemory.summary.ilike(f"%{q}%"))
    rows = db.scalars(stmt.order_by(ResearchMemory.updated_at.desc())).all()
    return {
        "items": [
            {
                "id": m.id,
                "category": m.category,
                "title": m.title,
                "summary": m.summary,
                "program_id": m.program_id,
                "tags": m.tags_json,
                "created_at": m.created_at.isoformat(),
            }
            for m in rows
        ]
    }


@router.post("/memory", status_code=status.HTTP_201_CREATED)
def create_research_memory(
    payload: CreateMemoryRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:write")),
    db: Session = Depends(get_db),
):
    mem = ResearchMemory(
        workspace_id=ctx.workspace.id,
        program_id=payload.program_id,
        category=payload.category,
        title=payload.title,
        summary=payload.summary,
        tags_json=payload.tags,
        created_by=ctx.user.id,
    )
    db.add(mem)
    db.commit()
    return {
        "id": mem.id,
        "category": mem.category,
        "title": mem.title,
        "summary": mem.summary,
        "tags": mem.tags_json,
        "created_at": mem.created_at.isoformat(),
    }


@router.delete("/memory/{memory_id}")
def delete_research_memory(
    memory_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("finding:write")),
    db: Session = Depends(get_db),
):
    mem = db.scalar(
        select(ResearchMemory).where(
            ResearchMemory.id == memory_id,
            ResearchMemory.workspace_id == ctx.workspace.id,
            ResearchMemory.deleted_at.is_(None),
        )
    )
    if mem is None:
        raise HTTPException(status_code=404, detail="Memory item not found")
    mem.deleted_at = utcnow()
    db.commit()
    return {"deleted": True, "id": memory_id}
