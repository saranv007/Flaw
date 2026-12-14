from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.agents.orchestrator import execute_ai_agent
from flaw.api.auth import seed_workspace_defaults
from flaw.api.deps import WorkspaceContext, require_workspace_permission
from flaw.core.audit import record_audit_event
from flaw.database import get_db
from flaw.models.ai import AiAgent, AiExecutionLog, ModelProvider

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["ai-agents"])


class ExecuteAgentRequest(BaseModel):
    question: str = Field(default="Analyze current workspace context.", max_length=4000)
    context: dict[str, Any] = Field(default_factory=dict)
    provider_id: str | None = None


class UpdateAgentRequest(BaseModel):
    system_prompt: str | None = None
    model_provider_id: str | None = None
    model_name: str | None = None
    temperature: float | None = Field(default=None, ge=0.0, le=1.5)
    requires_human_approval: bool | None = None
    is_enabled: bool | None = None


class CreateProviderRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    provider_type: Literal["ollama", "openai_compatible", "local_policy_analyzer"]
    base_url: str = ""
    default_model: str = Field(min_length=1, max_length=120)
    credential_id: str | None = None
    is_default: bool = False


@router.get("/agents")
def list_agents(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    agents = db.scalars(
        select(AiAgent)
        .where(AiAgent.workspace_id == ctx.workspace.id)
        .order_by(AiAgent.name.asc())
    ).all()
    if not agents:
        seed_workspace_defaults(db, ctx.workspace.id)
        db.commit()
        agents = db.scalars(
            select(AiAgent)
            .where(AiAgent.workspace_id == ctx.workspace.id)
            .order_by(AiAgent.name.asc())
        ).all()

    return {
        "items": [
            {
                "id": a.id,
                "agent_key": a.agent_key,
                "name": a.name,
                "specialty": a.specialty,
                "description": a.description,
                "system_prompt": a.system_prompt,
                "model_provider_id": a.model_provider_id,
                "model_name": a.model_name,
                "temperature": a.temperature,
                "requires_human_approval": a.requires_human_approval,
                "is_enabled": a.is_enabled,
            }
            for a in agents
        ]
    }


@router.patch("/agents/{agent_key}")
def update_agent(
    agent_key: str,
    payload: UpdateAgentRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("ai:configure")),
    db: Session = Depends(get_db),
):
    agent = db.scalar(
        select(AiAgent).where(AiAgent.workspace_id == ctx.workspace.id, AiAgent.agent_key == agent_key)
    )
    if agent is None:
        raise HTTPException(status_code=404, detail="AI agent not found")
    for k, v in payload.model_dump(exclude_none=True).items():
        setattr(agent, k, v)
    record_audit_event(
        db,
        action=f"ai.agent.update.{agent_key}",
        resource_type="ai_agent",
        resource_id=agent.id,
        workspace_id=ctx.workspace.id,
        actor_user_id=ctx.user.id,
    )
    db.commit()
    return {"id": agent.id, "agent_key": agent.agent_key, "model_name": agent.model_name}


@router.post("/agents/{agent_key}/execute")
def run_agent(
    agent_key: str,
    payload: ExecuteAgentRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("ai:use")),
    db: Session = Depends(get_db),
):
    try:
        log = execute_ai_agent(
            db,
            workspace_id=ctx.workspace.id,
            user_id=ctx.user.id,
            agent_key=agent_key,
            question=payload.question,
            context=payload.context,
            provider_id_override=payload.provider_id,
        )
        db.commit()
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Model provider invocation failed: {exc}") from exc

    return {
        "id": log.id,
        "agent_key": agent_key,
        "provider_used": log.provider_used,
        "model_used": log.model_used,
        "output": log.output_json,
        "explanation": log.explanation,
        "prompt_tokens": log.prompt_tokens,
        "completion_tokens": log.completion_tokens,
        "estimated_cost_usd": log.estimated_cost_usd,
        "approval_status": log.approval_status,
        "duration_ms": log.duration_ms,
        "created_at": log.created_at.isoformat(),
    }


@router.get("/agents/history")
def list_agent_history(
    ctx: WorkspaceContext = Depends(require_workspace_permission("ai:use")),
    db: Session = Depends(get_db),
):
    logs = db.scalars(
        select(AiExecutionLog)
        .where(AiExecutionLog.workspace_id == ctx.workspace.id)
        .order_by(AiExecutionLog.created_at.desc())
        .limit(100)
    ).all()
    agents = {a.id: a.agent_key for a in db.scalars(select(AiAgent).where(AiAgent.workspace_id == ctx.workspace.id)).all()}
    total_tokens = sum(l.prompt_tokens + l.completion_tokens for l in logs)
    total_cost = round(sum(l.estimated_cost_usd for l in logs), 6)
    return {
        "totals": {"executions": len(logs), "total_tokens": total_tokens, "estimated_cost_usd": total_cost},
        "items": [
            {
                "id": l.id,
                "agent_key": agents.get(l.agent_id, l.agent_id),
                "provider_used": l.provider_used,
                "model_used": l.model_used,
                "explanation": l.explanation,
                "output": l.output_json,
                "prompt_tokens": l.prompt_tokens,
                "completion_tokens": l.completion_tokens,
                "estimated_cost_usd": l.estimated_cost_usd,
                "approval_status": l.approval_status,
                "duration_ms": l.duration_ms,
                "created_at": l.created_at.isoformat(),
            }
            for l in logs
        ],
    }


@router.get("/model-providers")
def list_model_providers(
    ctx: WorkspaceContext = Depends(require_workspace_permission("workspace:read")),
    db: Session = Depends(get_db),
):
    providers = db.scalars(
        select(ModelProvider).where(ModelProvider.workspace_id == ctx.workspace.id)
    ).all()
    return {
        "items": [
            {
                "id": p.id,
                "name": p.name,
                "provider_type": p.provider_type,
                "base_url": p.base_url,
                "default_model": p.default_model,
                "credential_id": p.credential_id,
                "is_enabled": p.is_enabled,
                "is_default": p.is_default,
                "created_at": p.created_at.isoformat(),
            }
            for p in providers
        ]
    }


@router.post("/model-providers", status_code=status.HTTP_201_CREATED)
def create_model_provider(
    payload: CreateProviderRequest,
    ctx: WorkspaceContext = Depends(require_workspace_permission("ai:configure")),
    db: Session = Depends(get_db),
):
    if payload.is_default:
        others = db.scalars(select(ModelProvider).where(ModelProvider.workspace_id == ctx.workspace.id)).all()
        for o in others:
            o.is_default = False

    prov = ModelProvider(
        workspace_id=ctx.workspace.id,
        name=payload.name,
        provider_type=payload.provider_type,
        base_url=payload.base_url,
        default_model=payload.default_model,
        credential_id=payload.credential_id,
        is_enabled=True,
        is_default=payload.is_default,
    )
    db.add(prov)
    db.commit()
    return {"id": prov.id, "name": prov.name, "provider_type": prov.provider_type, "default_model": prov.default_model}


@router.delete("/model-providers/{provider_id}")
def delete_model_provider(
    provider_id: str,
    ctx: WorkspaceContext = Depends(require_workspace_permission("ai:configure")),
    db: Session = Depends(get_db),
):
    prov = db.scalar(
        select(ModelProvider).where(
            ModelProvider.id == provider_id, ModelProvider.workspace_id == ctx.workspace.id
        )
    )
    if prov is None:
        raise HTTPException(status_code=404, detail="Provider not found")
    if prov.provider_type == "local_policy_analyzer":
        raise HTTPException(status_code=400, detail="Cannot remove built-in FLAW deterministic provider")
    db.delete(prov)
    db.commit()
    return {"deleted": True, "id": provider_id}
