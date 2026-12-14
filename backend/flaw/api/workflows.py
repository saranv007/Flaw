from __future__ import annotations

import secrets
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.core.audit import record_audit_event
from flaw.core.security import hash_token, utcnow, verify_webhook_signature
from flaw.database import get_db
from flaw.models.auth import User
from flaw.models.intelligence import ApprovalRequest
from flaw.models.workflows import (
    ExecutionLog,
    ExecutionVariable,
    NodeExecution,
    Workflow,
    WorkflowEdge,
    WorkflowExecution,
    WorkflowNode,
    WorkflowSchedule,
    WorkflowVersion,
)
from flaw.workflow_engine.engine import run_workflow_execution, test_single_node
from flaw.workflow_engine.n8n_interop import export_to_n8n_json, import_from_n8n_json
from flaw.workflow_engine.nodes import NODE_CATALOG, WORKFLOW_LIBRARY_TEMPLATES
from flaw.workflow_engine.validator import validate_workflow_graph

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["workflows"])


class WorkflowNodeInput(BaseModel):
    node_key: str = Field(min_length=1, max_length=80)
    node_type: str = Field(min_length=1, max_length=80)
    category: Literal["trigger", "scope", "recon", "analysis", "intelligence", "ai", "logic", "integration", "output"]
    label: str = Field(min_length=1, max_length=160)
    position_x: int = 0
    position_y: int = 0
    config: dict[str, Any] = Field(default_factory=dict)
    retry_count: int = Field(default=0, ge=0, le=5)
    timeout_seconds: int = Field(default=30, ge=1, le=300)
    requires_approval: bool = False
    credential_id: str | None = None


class WorkflowEdgeInput(BaseModel):
    edge_key: str = Field(min_length=1, max_length=80)
    source_node_key: str = Field(min_length=1, max_length=80)
    target_node_key: str = Field(min_length=1, max_length=80)
    source_handle: str = "out"
    target_handle: str = "in"
    condition_label: str = ""


class CreateWorkflowRequest(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    description: str = ""
    project_id: str | None = None
    program_id: str | None = None
    trigger_type: str = "manual"
    tags: list[str] = Field(default_factory=list)
    nodes: list[WorkflowNodeInput] = Field(default_factory=list)
    edges: list[WorkflowEdgeInput] = Field(default_factory=list)


class SaveWorkflowGraphRequest(BaseModel):
    nodes: list[WorkflowNodeInput]
    edges: list[WorkflowEdgeInput] = Field(default_factory=list)
    description: str | None = None
    program_id: str | None = None
    change_summary: str = "Updated workflow graph"


class UpdateWorkflowMetaRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=180)
    description: str | None = None
    program_id: str | None = None


class ValidateWorkflowRequest(BaseModel):
    nodes: list[WorkflowNodeInput] | None = None
    edges: list[WorkflowEdgeInput] | None = None
    program_id: str | None = None


class TestNodeRequest(BaseModel):
    node: WorkflowNodeInput
    inputs: dict[str, Any] = Field(default_factory=dict)
    program_id: str | None = None


class RestoreVersionRequest(BaseModel):
    version_id: str | None = None
    version_number: int | None = None


class ImportTemplateRequest(BaseModel):
    name: str | None = None
    program_id: str | None = None


class ExecuteWorkflowRequest(BaseModel):
    inputs: dict[str, Any] = Field(default_factory=dict)
    program_id: str | None = None


class ResumeExecutionRequest(BaseModel):
    approval_id: str | None = None
    approve_pending: bool = False
    review_note: str = ""


class CreateScheduleRequest(BaseModel):
    workflow_id: str
    cron_expression: str = Field(min_length=5, max_length=120)
    timezone: str = "UTC"
    is_enabled: bool = True


class ToggleScheduleRequest(BaseModel):
    is_enabled: bool


class ImportN8nRequest(BaseModel):
    n8n_json: dict[str, Any]
    program_id: str | None = None


def _save_new_version(
    db: Session,
    wf: Workflow,
    user_id: str,
    nodes: list[WorkflowNodeInput],
    edges: list[WorkflowEdgeInput],
    publish: bool = False,
    change_summary: str = "Updated workflow graph",
) -> WorkflowVersion:
    latest = db.scalar(
        select(WorkflowVersion)
        .where(WorkflowVersion.workflow_id == wf.id)
        .order_by(WorkflowVersion.version_number.desc())
    )
    next_num = (latest.version_number + 1) if latest else 1
    ver = WorkflowVersion(
        workspace_id=wf.workspace_id,
        workflow_id=wf.id,
        version_number=next_num,
        is_published=publish,
        change_summary=change_summary[:500],
        definition_json={
            "nodes": [n.model_dump() for n in nodes],
            "edges": [e.model_dump() for e in edges],
        },
        created_by=user_id,
    )
    db.add(ver)
    db.flush()

    for n in nodes:
        db.add(
            WorkflowNode(
                workspace_id=wf.workspace_id,
                workflow_version_id=ver.id,
                node_key=n.node_key,
                node_type=n.node_type,
                category=n.category,
                label=n.label,
                position_x=n.position_x,
                position_y=n.position_y,
                config_json=n.config,
                retry_count=n.retry_count,
                timeout_seconds=n.timeout_seconds,
                requires_approval=n.requires_approval,
                credential_id=n.credential_id,
            )
        )
    for e in edges:
        db.add(
            WorkflowEdge(
                workspace_id=wf.workspace_id,
                workflow_version_id=ver.id,
                edge_key=e.edge_key,
                source_node_key=e.source_node_key,
                target_node_key=e.target_node_key,
                source_handle=e.source_handle,
                target_handle=e.target_handle,
                condition_label=e.condition_label,
            )
        )
    wf.active_version_id = ver.id
    if publish:
        wf.status = "published"
    db.flush()
    return ver


def _serialize_workflow(db: Session, wf: Workflow) -> dict[str, Any]:
    ver = db.get(WorkflowVersion, wf.active_version_id) if wf.active_version_id else None
    versions = db.scalars(
        select(WorkflowVersion)
        .where(WorkflowVersion.workflow_id == wf.id)
        .order_by(WorkflowVersion.version_number.desc())
    ).all()
    nodes = (
        db.scalars(select(WorkflowNode).where(WorkflowNode.workflow_version_id == ver.id)).all()
        if ver
        else []
    )
    edges = (
        db.scalars(select(WorkflowEdge).where(WorkflowEdge.workflow_version_id == ver.id)).all()
        if ver
        else []
    )
    return {
        "id": wf.id,
        "name": wf.name,
        "description": wf.description,
        "project_id": wf.project_id,
        "program_id": wf.program_id,
        "status": wf.status,
        "trigger_type": wf.trigger_type,
        "active_version_id": wf.active_version_id,
        "version_number": ver.version_number if ver else 1,
        "tags": wf.tags_json,
        "versions": [
            {
                "id": v.id,
                "version_number": v.version_number,
                "is_published": v.is_published,
                "created_at": v.created_at.isoformat(),
            }
            for v in versions
        ],
        "nodes": [
            {
                "node_key": n.node_key,
                "node_type": n.node_type,
                "category": n.category,
                "label": n.label,
                "position_x": n.position_x,
                "position_y": n.position_y,
                "config": n.config_json,
                "retry_count": n.retry_count,
                "timeout_seconds": n.timeout_seconds,
                "requires_approval": n.requires_approval,
                "credential_id": n.credential_id,
            }
            for n in nodes
        ],
        "edges": [
            {
                "edge_key": e.edge_key,
                "source_node_key": e.source_node_key,
                "target_node_key": e.target_node_key,
                "source_handle": e.source_handle,
                "target_handle": e.target_handle,
                "condition_label": e.condition_label,
            }
            for e in edges
        ],
        "created_at": wf.created_at.isoformat(),
        "updated_at": wf.updated_at.isoformat(),
    }


def _serialize_execution(db: Session, ex: WorkflowExecution) -> dict[str, Any]:
    logs = db.scalars(
        select(ExecutionLog)
        .where(ExecutionLog.execution_id == ex.id)
        .order_by(ExecutionLog.created_at.asc())
    ).all()
    node_execs = db.scalars(
        select(NodeExecution)
        .where(NodeExecution.execution_id == ex.id)
        .order_by(NodeExecution.created_at.asc())
    ).all()
    vars_rows = db.scalars(
        select(ExecutionVariable)
        .where(ExecutionVariable.execution_id == ex.id)
        .order_by(ExecutionVariable.created_at.asc())
    ).all()
    return {
        "id": ex.id,
        "workflow_id": ex.workflow_id,
        "workflow_version_id": ex.workflow_version_id,
        "program_id": ex.program_id,
        "trigger_source": ex.trigger_source,
        "status": ex.status,
        "inputs": ex.inputs_json,
        "outputs": ex.outputs_json,
        "node_states": ex.node_states_json,
        "error_message": ex.error_message,
        "duration_ms": ex.duration_ms,
        "started_at": ex.started_at.isoformat() if ex.started_at else None,
        "finished_at": ex.finished_at.isoformat() if ex.finished_at else None,
        "created_at": ex.created_at.isoformat(),
        "variables": [
            {
                "key": v.key,
                "value": v.value_json.get("value"),
                "source_node_key": v.source_node_key,
            }
            for v in vars_rows
        ],
        "node_executions": [
            {
                "id": ne.id,
                "node_key": ne.node_key,
                "node_type": ne.node_type,
                "status": ne.status,
                "attempt_number": ne.attempt_number,
                "inputs": ne.inputs_json,
                "outputs": ne.outputs_json,
                "error_details": ne.error_details_json,
                "retry_history": ne.retry_history_json,
                "duration_ms": ne.duration_ms,
                "started_at": ne.started_at.isoformat() if ne.started_at else None,
                "finished_at": ne.finished_at.isoformat() if ne.finished_at else None,
            }
            for ne in node_execs
        ],
        "logs": [
            {
                "id": l.id,
                "node_key": l.node_key,
                "level": l.level,
                "status": l.status,
                "message": l.message,
                "inputs": l.input_snapshot_json,
                "outputs": l.output_snapshot_json,
                "duration_ms": l.duration_ms,
                "created_at": l.created_at.isoformat(),
            }
            for l in logs
        ],
    }


@router.get("/workflow-nodes")
def get_node_catalog(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
):
    return {"items": NODE_CATALOG, "templates": WORKFLOW_LIBRARY_TEMPLATES}


@router.get("/nodes")
def list_nodes(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
):
    return {"items": NODE_CATALOG}


@router.get("/templates")
def list_templates(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
):
    return {"items": WORKFLOW_LIBRARY_TEMPLATES}


@router.post("/templates/{template_id}/import", status_code=status.HTTP_201_CREATED)
def import_template(
    template_id: str,
    payload: ImportTemplateRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    tpl = next((t for t in WORKFLOW_LIBRARY_TEMPLATES if t["template_id"] == template_id), None)
    if tpl is None:
        raise HTTPException(status_code=404, detail=f"Template '{template_id}' not found")
    wf = Workflow(
        workspace_id=ctx.workspace.id,
        program_id=payload.program_id,
        name=payload.name or tpl["name"],
        description=tpl["description"],
        status="draft",
        trigger_type=tpl.get("trigger_type", "manual"),
        tags_json=["template", template_id],
        created_by=ctx.user.id,
    )
    db.add(wf)
    db.flush()
    nodes = [WorkflowNodeInput(**n) for n in tpl["nodes"]]
    edges = [WorkflowEdgeInput(**e) for e in tpl["edges"]]
    _save_new_version(db, wf, ctx.user.id, nodes, edges, publish=False, change_summary=f"Imported template {template_id}")
    record_audit_event(
        db,
        action="workflow.template.import",
        resource_type="workflow",
        resource_id=wf.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"template_id": template_id},
    )
    db.commit()
    return _serialize_workflow(db, wf)


@router.get("/workflows")
def list_workflows(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
    db: Session = Depends(get_db),
):
    wfs = db.scalars(
        select(Workflow)
        .where(Workflow.workspace_id == ctx.workspace.id, Workflow.deleted_at.is_(None))
        .order_by(Workflow.updated_at.desc())
    ).all()
    return {"items": [_serialize_workflow(db, w) for w in wfs]}


@router.post("/workflows", status_code=status.HTTP_201_CREATED)
def create_workflow(
    payload: CreateWorkflowRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    wf = Workflow(
        workspace_id=ctx.workspace.id,
        project_id=payload.project_id,
        program_id=payload.program_id,
        name=payload.name,
        description=payload.description,
        status="draft",
        trigger_type=payload.trigger_type,
        tags_json=payload.tags,
        created_by=ctx.user.id,
    )
    db.add(wf)
    db.flush()
    nodes = payload.nodes or [
        WorkflowNodeInput(
            node_key="start_1",
            node_type="manual_trigger",
            category="trigger",
            label="Manual Trigger",
            position_x=80,
            position_y=140,
        )
    ]
    _save_new_version(db, wf, ctx.user.id, nodes, payload.edges, publish=False)
    record_audit_event(
        db,
        action="workflow.create",
        resource_type="workflow",
        resource_id=wf.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"name": wf.name, "node_count": len(nodes)},
    )
    db.commit()
    return _serialize_workflow(db, wf)


@router.get("/workflows/{workflow_id}")
def get_workflow(
    workflow_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    return _serialize_workflow(db, wf)


@router.put("/workflows/{workflow_id}")
def update_workflow_meta(
    workflow_id: str,
    payload: UpdateWorkflowMetaRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    if payload.name is not None:
        wf.name = payload.name
    if payload.description is not None:
        wf.description = payload.description
    if payload.program_id is not None:
        wf.program_id = payload.program_id
    db.commit()
    return _serialize_workflow(db, wf)


@router.delete("/workflows/{workflow_id}")
def delete_workflow(
    workflow_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    wf.deleted_at = utcnow()
    record_audit_event(
        db,
        action="workflow.delete",
        resource_type="workflow",
        resource_id=wf.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
    )
    db.commit()
    return {"deleted": True, "id": workflow_id}


@router.post("/workflows/{workflow_id}/validate")
def validate_workflow(
    workflow_id: str,
    payload: ValidateWorkflowRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    if payload.nodes is not None:
        nodes = [n.model_dump() for n in payload.nodes]
        edges = [e.model_dump() for e in (payload.edges or [])]
    else:
        data = _serialize_workflow(db, wf)
        nodes = data["nodes"]
        edges = data["edges"]
    return validate_workflow_graph(nodes, edges, program_id=payload.program_id or wf.program_id)


@router.post("/workflows/{workflow_id}/test-node")
def test_workflow_node(
    workflow_id: str,
    payload: TestNodeRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:execute")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    res = test_single_node(
        db,
        workspace_id=ctx.workspace.id,
        user_id=ctx.user.id,
        workflow_id=wf.id,
        program_id=payload.program_id or wf.program_id,
        node_payload=payload.node.model_dump(),
        input_payload=payload.inputs,
    )
    db.commit()
    return res


@router.get("/workflows/{workflow_id}/versions")
def list_workflow_versions(
    workflow_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    versions = db.scalars(
        select(WorkflowVersion)
        .where(WorkflowVersion.workflow_id == wf.id)
        .order_by(WorkflowVersion.version_number.desc())
    ).all()
    users = {u.id: u.username for u in db.scalars(select(User)).all()}
    items = []
    for v in versions:
        defn = v.definition_json or {}
        items.append(
            {
                "id": v.id,
                "version_number": v.version_number,
                "is_published": v.is_published,
                "is_active": v.id == wf.active_version_id,
                "change_summary": v.change_summary,
                "author_username": users.get(v.created_by, v.created_by),
                "node_count": len(defn.get("nodes", [])),
                "edge_count": len(defn.get("edges", [])),
                "nodes": defn.get("nodes", []),
                "edges": defn.get("edges", []),
                "created_at": v.created_at.isoformat(),
            }
        )
    return {"items": items}


@router.post("/workflows/{workflow_id}/restore")
def restore_workflow_version(
    workflow_id: str,
    payload: RestoreVersionRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    target_ver = None
    if payload.version_id:
        target_ver = db.scalar(
            select(WorkflowVersion).where(
                WorkflowVersion.id == payload.version_id,
                WorkflowVersion.workflow_id == wf.id,
            )
        )
    elif payload.version_number is not None:
        target_ver = db.scalar(
            select(WorkflowVersion).where(
                WorkflowVersion.version_number == payload.version_number,
                WorkflowVersion.workflow_id == wf.id,
            )
        )
    if target_ver is None:
        raise HTTPException(status_code=404, detail="Target workflow version not found")

    defn = target_ver.definition_json or {}
    nodes = [WorkflowNodeInput(**n) for n in defn.get("nodes", [])]
    edges = [WorkflowEdgeInput(**e) for e in defn.get("edges", [])]
    restored = _save_new_version(
        db,
        wf,
        ctx.user.id,
        nodes,
        edges,
        publish=False,
        change_summary=f"Restored from v{target_ver.version_number}",
    )
    wf.status = "draft"
    record_audit_event(
        db,
        action="workflow.version.restore",
        resource_type="workflow",
        resource_id=wf.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"restored_from": target_ver.version_number, "new_version": restored.version_number},
    )
    db.commit()
    return _serialize_workflow(db, wf)


@router.put("/workflows/{workflow_id}/graph")
def save_workflow_graph(
    workflow_id: str,
    payload: SaveWorkflowGraphRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    if payload.description is not None:
        wf.description = payload.description
    if payload.program_id is not None:
        wf.program_id = payload.program_id
    # Never silently overwrite a published version — saving creates a new draft version
    if wf.status == "published":
        wf.status = "draft"
    _save_new_version(
        db,
        wf,
        ctx.user.id,
        payload.nodes,
        payload.edges,
        publish=False,
        change_summary=payload.change_summary,
    )
    record_audit_event(
        db,
        action="workflow.graph.save",
        resource_type="workflow",
        resource_id=wf.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
        details={"nodes": len(payload.nodes), "edges": len(payload.edges)},
    )
    db.commit()
    return _serialize_workflow(db, wf)


@router.post("/workflows/{workflow_id}/publish")
def publish_workflow(
    workflow_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None or not wf.active_version_id:
        raise HTTPException(status_code=404, detail="Workflow not found")
    ver = db.get(WorkflowVersion, wf.active_version_id)
    if ver:
        ver.is_published = True
    wf.status = "published"
    webhook_secret = None
    if not wf.webhook_secret_hash:
        webhook_secret = f"whsec_{secrets.token_urlsafe(24)}"
        wf.webhook_secret_hash = hash_token(webhook_secret)
    db.commit()
    return {**_serialize_workflow(db, wf), "generated_webhook_secret": webhook_secret}


@router.post("/workflows/{workflow_id}/execute", status_code=status.HTTP_201_CREATED)
def execute_workflow(
    workflow_id: str,
    payload: ExecuteWorkflowRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:execute")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None or not wf.active_version_id:
        raise HTTPException(status_code=404, detail="Workflow not found")

    ex = WorkflowExecution(
        workspace_id=ctx.workspace.id,
        workflow_id=wf.id,
        workflow_version_id=wf.active_version_id,
        project_id=wf.project_id,
        program_id=payload.program_id or wf.program_id,
        triggered_by=ctx.user.id,
        trigger_source="manual",
        status="queued",
        inputs_json=payload.inputs,
    )
    db.add(ex)
    db.flush()
    run_workflow_execution(db, ex.id)
    db.commit()
    return _serialize_execution(db, ex)


@router.get("/executions")
def list_executions(
    workflow_id: str | None = None,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
    db: Session = Depends(get_db),
):
    stmt = select(WorkflowExecution).where(WorkflowExecution.workspace_id == ctx.workspace.id)
    if workflow_id:
        stmt = stmt.where(WorkflowExecution.workflow_id == workflow_id)
    items = db.scalars(stmt.order_by(WorkflowExecution.created_at.desc()).limit(100)).all()
    return {"items": [_serialize_execution(db, x) for x in items]}


@router.get("/executions/{execution_id}")
def get_execution(
    execution_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
    db: Session = Depends(get_db),
):
    ex = db.scalar(
        select(WorkflowExecution).where(
            WorkflowExecution.id == execution_id,
            WorkflowExecution.workspace_id == ctx.workspace.id,
        )
    )
    if ex is None:
        raise HTTPException(status_code=404, detail="Execution not found")
    return _serialize_execution(db, ex)


@router.post("/executions/{execution_id}/pause")
def pause_execution(
    execution_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:execute")),
    db: Session = Depends(get_db),
):
    ex = db.scalar(
        select(WorkflowExecution).where(
            WorkflowExecution.id == execution_id,
            WorkflowExecution.workspace_id == ctx.workspace.id,
        )
    )
    if ex is None:
        raise HTTPException(status_code=404, detail="Execution not found")
    if ex.status in {"completed", "failed", "cancelled"}:
        raise HTTPException(status_code=409, detail=f"Cannot pause execution in '{ex.status}' state")
    ex.status = "paused"
    db.commit()
    return _serialize_execution(db, ex)


@router.post("/executions/{execution_id}/cancel")
def cancel_execution(
    execution_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:execute")),
    db: Session = Depends(get_db),
):
    ex = db.scalar(
        select(WorkflowExecution).where(
            WorkflowExecution.id == execution_id,
            WorkflowExecution.workspace_id == ctx.workspace.id,
        )
    )
    if ex is None:
        raise HTTPException(status_code=404, detail="Execution not found")
    ex.cancellation_requested = True
    ex.status = "cancelled"
    ex.finished_at = utcnow()
    db.commit()
    return _serialize_execution(db, ex)


@router.post("/executions/{execution_id}/resume")
def resume_execution(
    execution_id: str,
    payload: ResumeExecutionRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:execute")),
    db: Session = Depends(get_db),
):
    ex = db.scalar(
        select(WorkflowExecution).where(
            WorkflowExecution.id == execution_id,
            WorkflowExecution.workspace_id == ctx.workspace.id,
        )
    )
    if ex is None:
        raise HTTPException(status_code=404, detail="Execution not found")
    if ex.status not in {"paused_for_approval", "paused"}:
        raise HTTPException(status_code=409, detail=f"Execution is '{ex.status}', not paused")

    paused_node_key = next(
        (k for k, st in (ex.node_states_json or {}).items() if st.get("status") == "paused_for_approval"),
        None,
    )
    if payload.approve_pending:
        if "scope:approve" not in ctx.permissions and not ctx.user.is_superuser:
            raise HTTPException(status_code=403, detail="Approving workflow gate requires 'scope:approve' permission")
        pending_reqs = db.scalars(
            select(ApprovalRequest).where(
                ApprovalRequest.workspace_id == ctx.workspace.id,
                ApprovalRequest.status == "pending",
            )
        ).all()
        for req in pending_reqs:
            if req.context_json.get("execution_id") == ex.id or req.id == payload.approval_id:
                req.status = "approved"
                req.reviewed_by = ctx.user.id
                req.reviewed_at = utcnow()
                req.review_note = payload.review_note
        db.flush()

    run_workflow_execution(db, ex.id, resume_from_node_key=paused_node_key)
    db.commit()
    return _serialize_execution(db, ex)


@router.get("/schedules")
def list_schedules(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(WorkflowSchedule).where(WorkflowSchedule.workspace_id == ctx.workspace.id)
    ).all()
    return {
        "items": [
            {
                "id": s.id,
                "workflow_id": s.workflow_id,
                "cron_expression": s.cron_expression,
                "timezone": s.timezone,
                "is_enabled": s.is_enabled,
                "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
                "created_at": s.created_at.isoformat(),
            }
            for s in rows
        ]
    }


@router.post("/schedules", status_code=status.HTTP_201_CREATED)
def create_schedule(
    payload: CreateScheduleRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(Workflow.id == payload.workflow_id, Workflow.workspace_id == ctx.workspace.id)
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    parts = payload.cron_expression.strip().split()
    if len(parts) != 5:
        raise HTTPException(status_code=400, detail="cron_expression must have exactly 5 fields (e.g. '0 * * * *')")

    sched = WorkflowSchedule(
        workspace_id=ctx.workspace.id,
        workflow_id=wf.id,
        cron_expression=payload.cron_expression.strip(),
        timezone=payload.timezone,
        is_enabled=payload.is_enabled,
        created_by=ctx.user.id,
    )
    db.add(sched)
    db.commit()
    return {
        "id": sched.id,
        "workflow_id": sched.workflow_id,
        "cron_expression": sched.cron_expression,
        "is_enabled": sched.is_enabled,
    }


@router.patch("/schedules/{schedule_id}")
def toggle_schedule(
    schedule_id: str,
    payload: ToggleScheduleRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    sched = db.scalar(
        select(WorkflowSchedule).where(
            WorkflowSchedule.id == schedule_id, WorkflowSchedule.workspace_id == ctx.workspace.id
        )
    )
    if sched is None:
        raise HTTPException(status_code=404, detail="Schedule not found")
    sched.is_enabled = payload.is_enabled
    db.commit()
    return {"id": sched.id, "is_enabled": sched.is_enabled}


@router.post("/workflows/{workflow_id}/export-n8n")
def export_workflow_n8n(
    workflow_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:read")),
    db: Session = Depends(get_db),
):
    wf = db.scalar(
        select(Workflow).where(
            Workflow.id == workflow_id,
            Workflow.workspace_id == ctx.workspace.id,
            Workflow.deleted_at.is_(None),
        )
    )
    if wf is None:
        raise HTTPException(status_code=404, detail="Workflow not found")
    data = _serialize_workflow(db, wf)
    return export_to_n8n_json(wf.name, data["nodes"], data["edges"])


@router.post("/workflows/import-n8n", status_code=status.HTTP_201_CREATED)
def import_workflow_n8n(
    payload: ImportN8nRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("workflow:write")),
    db: Session = Depends(get_db),
):
    converted = import_from_n8n_json(payload.n8n_json)
    wf = Workflow(
        workspace_id=ctx.workspace.id,
        program_id=payload.program_id,
        name=converted["name"],
        description="Imported from n8n workflow JSON",
        status="draft",
        trigger_type="manual",
        tags_json=["n8n-import"],
        created_by=ctx.user.id,
    )
    db.add(wf)
    db.flush()
    nodes = [WorkflowNodeInput(**n) for n in converted["nodes"]]
    edges = [WorkflowEdgeInput(**e) for e in converted["edges"]]
    _save_new_version(db, wf, ctx.user.id, nodes, edges, publish=False)
    db.commit()
    return _serialize_workflow(db, wf)


@router.post("/workflows/{workflow_id}/webhook-trigger")
async def trigger_workflow_webhook(
    workflow_id: str,
    request: Request,
    x_flaw_signature: str | None = Header(default=None),
    x_webhook_secret: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    wf = db.scalar(select(Workflow).where(Workflow.id == workflow_id, Workflow.deleted_at.is_(None)))
    if wf is None or not wf.active_version_id:
        raise HTTPException(status_code=404, detail="Workflow not found")
    if not wf.webhook_secret_hash:
        raise HTTPException(status_code=403, detail="Webhook trigger is not enabled on this workflow")

    body = await request.body()
    if not x_webhook_secret or hash_token(x_webhook_secret) != wf.webhook_secret_hash:
        if not (x_webhook_secret and verify_webhook_signature(x_webhook_secret, body, x_flaw_signature)):
            raise HTTPException(status_code=401, detail="Invalid webhook signature or secret")

    inputs = await request.json() if body else {}
    ex = WorkflowExecution(
        workspace_id=wf.workspace_id,
        workflow_id=wf.id,
        workflow_version_id=wf.active_version_id,
        project_id=wf.project_id,
        program_id=wf.program_id,
        triggered_by=wf.created_by,
        trigger_source="webhook",
        status="queued",
        inputs_json=inputs if isinstance(inputs, dict) else {"payload": inputs},
    )
    db.add(ex)
    db.flush()
    run_workflow_execution(db, ex.id)
    db.commit()
    return _serialize_execution(db, ex)
