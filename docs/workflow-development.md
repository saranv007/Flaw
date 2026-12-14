# Workflow Studio Development Guide (v0.3.0)

## Node Categories (8 Categories)
- **A. Triggers**: `manual_trigger`, `schedule_trigger`, `webhook_trigger`, `asset_change_trigger`, `finding_created_trigger`, `policy_update_trigger`, `workflow_completion_trigger`
- **B. Scope & Authorization**: `scope_validator`, `domain_allowlist`, `ip_cidr_validator`, `url_path_validator`, `exclusion_checker`, `policy_expiry_checker`, `rate_limit_controller`, `human_review`
- **C. Reconnaissance**: `subdomain_discovery`, `dns_lookup`, `dns_intelligence`, `http_metadata_collection`, `technology_detection`, `url_intelligence`, `historical_url_discovery`, `port_scan`, `service_detection`, `asset_normalization`, `duplicate_asset_detection`
- **D. Analysis**: `vulnerability_template_scanner`, `configuration_analysis`, `security_header_analysis`, `tls_configuration_check`, `dependency_analysis`, `secret_detection`, `technology_risk_analysis`, `risk_classification`, `finding_normalizer`, `evidence_collection`
- **E. Logic**: `if_branch`, `switch_branch`, `merge`, `filter`, `loop`, `wait`, `compare`, `transform`, `sort`, `limit`, `retry`, `error_handler`, `stop_workflow`, `code_sandbox`
- **F. AI Intelligence**: `ai_analyst`, `program_policy_parser`, `finding_classifier`, `duplicate_checker`, `evidence_analyst`, `report_generator`, `research_summarizer`
- **G. Integrations**: `hackerone_connector`, `github_connector`, `slack_connector`, `discord_connector`, `email_connector`, `n8n_webhook`, `rest_api_connector`, `local_tool_adapter`, `postgresql`
- **H. Outputs**: `database_output`, `save_finding`, `evidence_vault_output`, `report_draft_output`, `notification_output`, `research_activity_output`, `export_json`, `export_csv`, `update_research_graph`

## Validation, Versioning & Safety
- `POST /api/v1/workspaces/{workspace_id}/workflows/{id}/validate` runs DAG cycle detection, edge integrity, required field checks, and Scope Guardian presence checks.
- Saving a published workflow creates a new `draft` version rather than silently overwriting the published snapshot.
- `POST /api/v1/workspaces/{workspace_id}/workflows/{id}/restore` clones any historical version into a new draft version.
- `code_sandbox` and `if_branch` use an AST allowlist parser (`backend/flaw/workflow_engine/sandbox.py`); imports, private attributes, and OS/file operations are blocked.
- `human_review` pauses execution in `paused_for_approval` state until an authorized reviewer approves via `/executions/{id}/resume`.
