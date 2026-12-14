# Security Policy

FLAW is a security research platform built around defensive authorization guarantees:

- **Default DENY Scope Guardian** on all target operations.
- **AES-256-GCM** encrypted credential storage (`FLAW_MASTER_KEY`).
- **AST-restricted** Workflow Studio expression and code sandbox.
- **Secret redaction** on evidence exports, audit logs, and disclosure reports.
- **Mandatory human confirmation** prior to external submission.

To report a security vulnerability in FLAW itself, please avoid opening public issues with exploit payloads and coordinate privately with the maintainers via a security advisory.
