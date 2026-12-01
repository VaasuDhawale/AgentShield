# Changelog

## Unreleased

### Added

- Workspace operations console with agent registration, scoped credentials, live activity, approvals, incidents, audit logs, and security analytics.
- Gateway and protected executor for prompt and DLP inspection, policy evaluation, action-bound human approval, and reviewed MCP tool dispatch.
- Python SDK for agent integration, action evaluation, execution, and delegated runs.
- Approval expiry worker, versioned PostgreSQL schema, audit chain exports, and offline signed checkpoint verification.
- Development, local AI, observability, and production-example Compose configurations with deployment and recovery runbooks.
- Release documentation, synthetic dashboard screenshots, and a release checklist.

### Repository publication

- Added a walkthrough MP4 captured with synthetic records in the running application.
- Published an all-rights-reserved notice for the original project materials. Third-party terms continue to apply to third-party components.

### Validation

- The frontend production build, TypeScript, ESLint, and local browser regressions passed. Backend pytest passed 243 tests and skipped two external-service tests.
- Backend Ruff and mypy failures, live dependency verification, and distribution checks remain open. [Release review](docs/FINAL_PROJECT_REPORT.md)
