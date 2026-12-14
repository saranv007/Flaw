"""Explicit Local-Lab Environment Seed Script.

Run manually ONLY for local evaluation or training labs:
    cd backend && ../.venv/bin/python -m scripts.seed_local_lab --confirm-local-lab
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from flaw.api.auth import seed_workspace_defaults
from flaw.core.asset_ingestor import ingest_normalized_assets, upsert_graph_node
from flaw.core.audit import record_audit_event
from flaw.core.fingerprint import upsert_fingerprint_for_finding
from flaw.core.rbac import ensure_default_rbac
from flaw.core.security import hash_password, utcnow
from flaw.database import Base, get_engine, get_sessionmaker
from flaw.models.auth import Organization, User, Workspace, WorkspaceMember
from flaw.models.bounty import PolicyVersion, Program, ProgramPolicy, Project, ScopeEntry
from flaw.models.intelligence import Finding, ResearchMemory
from flaw.models.workflows import Workflow, WorkflowEdge, WorkflowNode, WorkflowVersion
from flaw.workflow_engine.nodes import WORKFLOW_LIBRARY_TEMPLATES


def seed_local_lab() -> None:
    engine = get_engine()
    Base.metadata.create_all(bind=engine)
    SessionLocal = get_sessionmaker()

    with SessionLocal() as db:
        roles = ensure_default_rbac(db)
        user = db.scalar(select(User).where(User.email == "lab@flaw.local"))
        if user is None:
            user = User(
                email="lab@flaw.local",
                username="lab_researcher",
                full_name="Local Lab Researcher",
                password_hash=hash_password("FlawLocalLab!2026"),
                auth_provider="local",
                is_active=True,
                last_login_at=utcnow(),
            )
            db.add(user)
            db.flush()

            org = Organization(
                name="FLAW Local Lab Org",
                slug="flaw-local-lab",
                description="Explicit local-lab test environment",
                owner_id=user.id,
            )
            db.add(org)
            db.flush()

            ws = Workspace(
                organization_id=org.id,
                name="Local-Lab Sandbox Workspace",
                slug="local-lab-ws",
                workspace_type="personal",
                description="Explicitly seeded local-lab workspace (RFC 2606 example.com targets only)",
                created_by=user.id,
            )
            db.add(ws)
            db.flush()

            db.add(WorkspaceMember(workspace_id=ws.id, user_id=user.id, role_id=roles["owner"].id))
            seed_workspace_defaults(db, ws.id)

            proj = Project(
                workspace_id=ws.id,
                name="Local-Lab Authorized Target (RFC 2606)",
                slug="local-lab-rfc2606",
                description="Example documentation domain lab — never scans real external targets.",
                authorization_status="active",
                authorized_from=datetime.now(timezone.utc) - timedelta(days=1),
                authorized_until=datetime.now(timezone.utc) + timedelta(days=90),
                created_by=user.id,
            )
            db.add(proj)
            db.flush()

            prog = Program(
                workspace_id=ws.id,
                project_id=proj.id,
                platform="manual",
                handle="local-lab-example",
                name="Example.com Local Lab Program",
                url="https://example.com",
                state="active",
                offers_bounties=False,
                created_by=user.id,
            )
            db.add(prog)
            db.flush()

            pol = ProgramPolicy(
                workspace_id=ws.id,
                program_id=prog.id,
                default_decision="DENY",
                require_approval_for_active=True,
                max_rate_rpm=20,
                max_concurrency=1,
            )
            db.add(pol)
            db.flush()
            ver = PolicyVersion(
                workspace_id=ws.id,
                policy_id=pol.id,
                version_number=1,
                policy_markdown="# Local Lab Policy\nOnly RFC 2606 example.com subdomains are authorized for local-lab verification.",
                diff_summary="Local lab baseline",
                checksum="local-lab-v1",
                created_by=user.id,
            )
            db.add(ver)
            db.flush()
            pol.active_version_id = ver.id

            db.add(ScopeEntry(workspace_id=ws.id, program_id=prog.id, asset_type="wildcard", identifier="*.example.com", is_in_scope=True))
            db.add(ScopeEntry(workspace_id=ws.id, program_id=prog.id, asset_type="domain", identifier="admin.example.com", is_in_scope=False))
            upsert_graph_node(db, workspace_id=ws.id, node_type="program", entity_id=prog.id, label=prog.name)

            ingest_normalized_assets(
                db,
                workspace_id=ws.id,
                program_id=prog.id,
                project_id=proj.id,
                assets_data=[
                    {"asset_type": "subdomain", "value": "api.example.com", "source_tool": "local_lab_seed", "technologies": ["nginx", "fastapi"]},
                    {"asset_type": "subdomain", "value": "portal.example.com", "source_tool": "local_lab_seed", "technologies": ["react"]},
                ],
                in_scope=True,
            )

            f = Finding(
                workspace_id=ws.id,
                project_id=proj.id,
                program_id=prog.id,
                title="[LOCAL-LAB SAMPLE] Missing Tenant Filter on /api/v1/orders/{id}",
                vulnerability_type="IDOR / BOLA",
                status="verified",
                severity="high",
                cvss_score=7.5,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                cwe_id="CWE-639",
                owasp_category="API1:2023 Broken Object Level Authorization",
                affected_asset="api.example.com",
                affected_endpoint="/api/v1/orders/101",
                affected_parameter="order_id",
                root_cause="Lab example missing workspace_id predicate",
                reproduction_steps="1. Authenticate as lab account A.\n2. Request /api/v1/orders/102 created by lab account B.",
                impact="Cross-tenant order metadata exposure in local lab.",
                remediation="Filter order queries by authenticated workspace_id.",
                created_by=user.id,
            )
            db.add(f)
            db.flush()
            upsert_fingerprint_for_finding(db, f)

            tpl = WORKFLOW_LIBRARY_TEMPLATES[0]
            wf = Workflow(
                workspace_id=ws.id,
                project_id=proj.id,
                program_id=prog.id,
                name=tpl["name"],
                description=tpl["description"],
                status="published",
                trigger_type="manual",
                created_by=user.id,
            )
            db.add(wf)
            db.flush()
            wver = WorkflowVersion(
                workspace_id=ws.id,
                workflow_id=wf.id,
                version_number=1,
                is_published=True,
                created_by=user.id,
            )
            db.add(wver)
            db.flush()
            wf.active_version_id = wver.id
            for n in tpl["nodes"]:
                db.add(
                    WorkflowNode(
                        workspace_id=ws.id,
                        workflow_version_id=wver.id,
                        node_key=n["node_key"],
                        node_type=n["node_type"],
                        category=n["category"],
                        label=n["label"],
                        position_x=n["position_x"],
                        position_y=n["position_y"],
                        config_json=n.get("config", {}),
                    )
                )
            for e in tpl["edges"]:
                db.add(
                    WorkflowEdge(
                        workspace_id=ws.id,
                        workflow_version_id=wver.id,
                        edge_key=e["edge_key"],
                        source_node_key=e["source_node_key"],
                        target_node_key=e["target_node_key"],
                        source_handle=e.get("source_handle", "out"),
                        target_handle=e.get("target_handle", "in"),
                        condition_label=e.get("condition_label", ""),
                    )
                )

            db.add(
                ResearchMemory(
                    workspace_id=ws.id,
                    program_id=prog.id,
                    category="lesson_learned",
                    title="Local-Lab Note: Scope Exclusions Precedence",
                    summary="admin.example.com is explicitly excluded even though *.example.com is in scope.",
                    created_by=user.id,
                )
            )
            record_audit_event(
                db,
                action="local_lab.seed",
                resource_type="workspace",
                resource_id=ws.id,
                workspace_id=ws.id,
                actor_user_id=user.id,
                details={"note": "Explicit local-lab sample environment seeded"},
            )
            db.commit()
            print("Seeded local-lab environment: email=lab@flaw.local password=FlawLocalLab!2026")
        else:
            print("Local-lab seed already exists (lab@flaw.local).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed explicit FLAW local-lab environment")
    parser.add_argument("--confirm-local-lab", action="store_true", required=True)
    args = parser.parse_args()
    if args.confirm_local_lab:
        seed_local_lab()
