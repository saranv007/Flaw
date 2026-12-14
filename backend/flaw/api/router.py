from fastapi import APIRouter

from flaw.api import (
    agents,
    assets,
    auth,
    evidence,
    intelligence,
    programs,
    reports,
    scope_guardian,
    system,
    tools,
    workflows,
    workspaces,
)

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth.router)
api_router.include_router(workspaces.router)
api_router.include_router(programs.router)
api_router.include_router(scope_guardian.router)
api_router.include_router(tools.router)
api_router.include_router(assets.router)
api_router.include_router(workflows.router)
api_router.include_router(intelligence.router)
api_router.include_router(agents.router)
api_router.include_router(evidence.router)
api_router.include_router(reports.router)
api_router.include_router(system.router)
