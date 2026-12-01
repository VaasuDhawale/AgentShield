# AgentShield release checklist

Candidate review dated **1 December 2026**. An unchecked item is pending. Evidence and findings are recorded in the [final project report](FINAL_PROJECT_REPORT.md).

## Review and local evidence

- [x] Complete the initial read-only review and record severity, file, root cause, impact, fix and verification criteria for each finding.
- [x] Run the production frontend build, ESLint, TypeScript unused checks, Node tests, Vitest and Playwright.
- [x] Start FastAPI locally and verify authentication, roles, live activity, and incident workflows with a synthetic workspace.
- [x] Run backend pytest and record coverage, dependency skips and warnings.
- [x] Verify the single Alembic head and render migrations offline.
- [x] Record separate calibration and held-out results on synthetic data, with native inference coverage identified.
- [x] Check frontend and Python runtime package advisories and sample the ignore rules.
- [x] Inspect the dashboard and agent registry screenshots for sensitive information.
- [ ] Obtain review approval and resolve the agreed findings. Re-run the affected and full regression suites.
- [ ] Pass the full Ruff and mypy gates.

## Deployment validation

- [ ] Build every release target on a Docker-enabled host and validate the rendered Compose configuration.
- [ ] Apply migrations with explicit approval to clean and upgraded isolated PostgreSQL targets. Verify revision compatibility, grants, RLS and cross-tenant denial.
- [ ] Verify PostgreSQL and Redis behavior during failures and after recovery, including concurrent distributed rate limiting.
- [ ] Complete real Keycloak login, tenant switching, session revocation and credential rotation with a least-privileged workspace.
- [ ] Check proxy TLS, response headers, public routes, trusted source rate limiting, private administration endpoints and service egress.
- [ ] Run the API, executor and approval worker with the expected identities. Verify durable action binding, approval consumption and reconciliation after interruption.
- [ ] Run a delegated agent workflow against an approved live MCP endpoint and selected real model provider. Check DLP and policy behavior throughout the workflow.
- [ ] Validate optional native detector load, inference, latency and fail-closed behavior for any enabled profile.
- [ ] Verify live event delivery, analytics, metrics and traces with the deployed telemetry stack. Verify an exported audit chain against an independently stored checkpoint.
- [ ] Measure p50, p95 and p99 at planned concurrency and check memory, queue growth, database locks and backpressure with the deployment configuration.
- [ ] Back up and restore PostgreSQL in a named isolated environment. Verify data, audit state and application health after restore. Record recovery time and rollback steps.

## Repository and distribution

- [ ] Confirm the canonical GitHub repository and candidate commit. Review the tracked tree and history for credentials, real environment files, private data, SDK build output, virtual environments, dependency installs and model caches.
- [ ] Run hosted CI, integration, Playwright, CodeQL where enabled, dependency review, secret scan and container scans. Review findings at the actual app image digests.
- [ ] Generate and inspect SBOMs and attestations. Verify the candidate commit and artifact digests agree with provenance.
- [ ] Review approved Redis, Grafana, font, transitive package and model license obligations against the distributed artifacts.
- [ ] Enable and verify GitHub private vulnerability reporting. Confirm maintainer routing and supported-version wording.
- [ ] Verify the repository CI workflow URL before adding its badge. Review the README, changelog and known limitations against release evidence.
- [ ] Obtain explicit approval before tagging or pushing any release to GitHub or deploying it to public infrastructure.
