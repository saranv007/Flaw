## Summary

Describe the change and link any relevant issue.

## Security & Scope Safety Checklist

- [ ] No hardcoded credentials, API tokens, or master keys
- [ ] Target-facing operations consult `ScopeGuardian.evaluate(...)`
- [ ] Active operations remain strictly gated by explicit human approval
- [ ] No `shell=True` subprocess invocations
- [ ] Unit/integration tests added and passing
