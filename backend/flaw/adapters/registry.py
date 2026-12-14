from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from flaw.adapters.base import BaseToolAdapter, ToolExecutionResult
from flaw.adapters.cli_tools import build_cli_adapters
from flaw.adapters.integrations import build_integration_adapters
from flaw.adapters.passive_dns_ct import build_passive_builtin_adapters
from flaw.core.audit import record_audit_event
from flaw.core.scope_guardian import ScopeGuardian
from flaw.core.security import decrypt_secret, utcnow
from flaw.models.tools import Credential, ToolIntegration, ToolVersion


class ToolAdapterRegistry:
    def __init__(self) -> None:
        self._adapters: dict[str, BaseToolAdapter] = {}
        for adapter in [
            *build_passive_builtin_adapters(),
            *build_cli_adapters(),
            *build_integration_adapters(),
        ]:
            self._adapters[adapter.metadata.integration_id] = adapter

    def register(self, adapter: BaseToolAdapter) -> None:
        self._adapters[adapter.metadata.integration_id] = adapter

    def list_adapters(self) -> list[BaseToolAdapter]:
        return list(self._adapters.values())

    def get(self, integration_id: str) -> BaseToolAdapter | None:
        return self._adapters.get(integration_id)

    def sync_catalog_to_db(self, db: Session, workspace_id: str | None = None) -> list[ToolIntegration]:
        creds_by_provider: dict[str, dict[str, Any]] = {}
        if workspace_id:
            creds = db.scalars(
                select(Credential).where(
                    Credential.workspace_id == workspace_id,
                    Credential.deleted_at.is_(None),
                )
            ).all()
            for c in creds:
                try:
                    creds_by_provider[c.provider] = decrypt_secret(c.encrypted_payload)
                except Exception:
                    pass

        records: list[ToolIntegration] = []
        now = utcnow()
        for adapter in self._adapters.values():
            meta = adapter.metadata
            health = adapter.check_health(creds_by_provider.get(meta.integration_id))
            rec = db.scalar(
                select(ToolIntegration).where(ToolIntegration.integration_id == meta.integration_id)
            )
            if rec is None:
                rec = ToolIntegration(
                    integration_id=meta.integration_id,
                    name=meta.name,
                    description=meta.description,
                    version=meta.version,
                    category=meta.category,
                    permission_classification=meta.permission_classification,
                    status=health.status,
                    health_status=health.health_status,
                    binary_name=meta.binary_name,
                    install_requirements=meta.install_requirements,
                    config_schema_json=meta.config_schema,
                    input_schema_json=meta.input_schema,
                    output_schema_json=meta.output_schema,
                    execution_limits_json=meta.execution_limits,
                    scope_required=meta.scope_required,
                    documentation=meta.documentation,
                )
                db.add(rec)
                db.flush()
            else:
                rec.status = health.status
                rec.health_status = health.health_status
                rec.version = health.detected_version or meta.version
                rec.description = meta.description
                rec.install_requirements = meta.install_requirements
                rec.execution_limits_json = meta.execution_limits
                rec.documentation = meta.documentation

            if health.detected_version or health.binary_path:
                ver_row = db.scalar(
                    select(ToolVersion).where(
                        ToolVersion.tool_integration_id == rec.id,
                        ToolVersion.is_current.is_(True),
                    )
                )
                det_ver = health.detected_version or meta.version
                if ver_row is None or ver_row.detected_version != det_ver:
                    if ver_row is not None:
                        ver_row.is_current = False
                    db.add(
                        ToolVersion(
                            tool_integration_id=rec.id,
                            detected_version=det_ver,
                            binary_path=health.binary_path or "",
                            is_current=True,
                            checked_at=now,
                        )
                    )
                else:
                    ver_row.checked_at = now
            records.append(rec)

        db.flush()
        return records

    def execute_adapter(
        self,
        db: Session,
        *,
        workspace_id: str,
        actor_user_id: str,
        integration_id: str,
        operation: str,
        params: dict[str, Any],
        program_id: str | None = None,
        approval_id: str | None = None,
        credential_id: str | None = None,
    ) -> tuple[ToolExecutionResult, dict[str, Any] | None]:
        adapter = self.get(integration_id)
        if adapter is None:
            return (
                ToolExecutionResult(
                    success=False,
                    status="unavailable",
                    summary=f"Unknown adapter '{integration_id}'",
                    error="Adapter not registered",
                ),
                None,
            )

        meta = adapter.metadata
        scope_dict: dict[str, Any] | None = None
        if meta.scope_required:
            target = str(params.get("target", "")).strip()
            scope_res = ScopeGuardian.evaluate(
                db,
                workspace_id=workspace_id,
                program_id=program_id,
                target=target,
                tool_id=integration_id,
                operation_mode=meta.permission_classification,
                requested_rate_rpm=int(params.get("rate_rpm", 10)),
                requested_concurrency=int(params.get("concurrency", 1)),
                approval_id=approval_id,
                actor_user_id=actor_user_id,
            )
            scope_dict = scope_res.to_dict()
            if not scope_res.allowed:
                return (
                    ToolExecutionResult(
                        success=False,
                        status="approval_required" if scope_res.requires_approval else "scope_denied",
                        summary=scope_res.reason,
                        error=scope_res.reason,
                    ),
                    scope_dict,
                )

        creds: dict[str, Any] | None = None
        if credential_id:
            cred = db.scalar(
                select(Credential).where(
                    Credential.id == credential_id,
                    Credential.workspace_id == workspace_id,
                    Credential.deleted_at.is_(None),
                )
            )
            if cred is None:
                return (
                    ToolExecutionResult(
                        success=False,
                        status="failed",
                        summary="Referenced credential not found in workspace.",
                        error="Credential missing",
                    ),
                    scope_dict,
                )
            creds = decrypt_secret(cred.encrypted_payload)

        timeout_s = int(meta.execution_limits.get("timeout_seconds", 60))
        res = adapter.execute(operation, params, credentials=creds, timeout_seconds=timeout_s)

        rec = db.scalar(select(ToolIntegration).where(ToolIntegration.integration_id == integration_id))
        if rec is not None and res.success:
            rec.last_successful_execution_at = utcnow()

        record_audit_event(
            db,
            action=f"tool.execute.{integration_id}",
            resource_type="tool_integration",
            resource_id=integration_id,
            workspace_id=workspace_id,
            actor_user_id=actor_user_id,
            decision="ALLOW" if res.success else "DENY" if res.status in {"scope_denied", "approval_required"} else "ERROR",
            details={"operation": operation, "status": res.status, "summary": res.summary},
        )
        db.flush()
        return res, scope_dict


tool_registry = ToolAdapterRegistry()
