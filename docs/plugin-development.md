# Plugin & Adapter Development Guide (FLAW SDK)

Community developers can build custom Tool Bridge adapters and Workflow Studio nodes using `sdk/flaw_sdk`.

## Creating a Tool Adapter

1. Subclass `FlawAdapterBase` and define `FlawAdapterSpec` (`integration_id`, `permission_classification`, `scope_required`, schemas, execution limits).
2. Implement `check_health()` to honestly detect missing binaries, versions, or required credentials.
3. Implement `execute()` returning `FlawResult` with `normalized_assets` and `normalized_observations`.
4. See [sdk/examples/custom_header_audit_adapter.py](../sdk/examples/custom_header_audit_adapter.py) and run `pytest -v sdk/tests`.
