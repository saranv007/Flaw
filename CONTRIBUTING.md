# Contributing to FLAW

Thank you for contributing to FLAW!

## Development Rules

1. **Authorized Operations Only**: Any new tool adapter or workflow node interacting with external targets MUST call `ScopeGuardian.evaluate(...)` before network or active operations.
2. **No `shell=True`**: External CLI invocations must pass explicit argument lists with validated inputs.
3. **Zero Fabricated Metrics or Results**: Tool health checks must reflect real host availability (`installed`, `available`, `requires_configuration`, `unavailable`). Never mock live tool output in production code.
4. **Tests Required**: Add unit or API integration tests under `backend/tests/` or `sdk/tests/` for every behavioral change.

## Pull Request Process

1. Fork and create a feature branch.
2. Run `pytest -v backend/tests`, `pytest -v sdk/tests`, and `cd frontend && npm run build`.
3. Fill out the PR template security checklist.
