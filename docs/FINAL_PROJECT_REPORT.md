# AgentShield final release-candidate review

Review date **1 December 2026**. The review covers the supplied working tree. Git metadata and a canonical repository URL were unavailable, so the original evidence was not tied to a commit, tracked-file history or hosted workflow run. The [canonical repository](https://github.com/VaasuDhawale/AgentShield) was provided after the review.

**Hold the release.** Local QA and the synthetic console work. Backend quality gates, live storage and identity validation, network and recovery verification, and distribution checks remain open. The read-only review preceded this documentation pass. Implementation findings await approval.

## Findings

There are **0 confirmed Critical, 3 High, 8 Medium, 2 Low, and 1 Informational** findings in the reviewed scope. Severity reflects observed impact and the release context. The verification columns describe acceptance checks for proposed fixes.

| ID and severity | Affected files | Root cause and impact | Recommended fix | Verification test |
| --- | --- | --- | --- | --- |
| RC-01 · High | [Database probe](../backend/app/core/database.py#L157), [readiness API](../backend/app/api/health.py#L42), [runtime images](../backend/Dockerfile#L28) | A connection and role probe can pass with an old or empty schema. Container readiness can mark the gateway and executor healthy before their required tables and grants work. | Verify schema compatibility and essential runtime grants in readiness. Keep migrations in the approved maintenance step. | On disposable PostgreSQL with Redis available, verify readiness fails for the prior schema and an incomplete runtime grant, then passes for the expected schema and least-privileged role. |
| RC-02 · High | [CI quality job](../.github/workflows/ci.yml#L17), [typed execution endpoints](../backend/app/api/v1/executions.py), [agent endpoints](../backend/app/api/v1/agents.py) | Required whole-app checks produce 181 Ruff diagnostics and 428 mypy errors. This blocks a green backend quality result and the configured provenance job. Untyped endpoint and service boundaries also weaken static review of security-sensitive changes. | Triage real errors and intentional imports, type interfaces, and resolve lint findings in focused reviewed changes while preserving route and registration behavior. | Run the exact backend quality commands and security regressions locally and in the hosted workflow on the candidate. Require a successful backend quality job before provenance. |
| RC-03 · High | [Classifier settings](../backend/app/core/config.py#L125), [optional dependencies](../backend/pyproject.toml#L31), [runtime Dockerfile](../backend/Dockerfile), [production example](../docker-compose.production.yml), [evaluation](../evaluation/reports/MODEL_EVALUATION.md) | The default classifier is disabled, and the packaged runtime has no verified native model artifact setup or inference evidence. Deterministic held-out recall is 25%, with zero of eight jailbreak examples detected. Release claims about effective native or standalone model protection would exceed the evidence. | Decide the supported model profile. If offered at release, provide a reviewed build and artifact manifest, validate native availability and outage behavior, and set measured detection acceptance criteria. Retain the independent authorization, policy and approval controls. | In an isolated deployment, record successful load and inference for the exact signed-off detector and provider. Re-run calibrated and held-out evaluations and verify an enabled but unavailable detector blocks protected operations as configured. |
| RC-04 · Medium | [Git ignore](../.gitignore#L28), [host setup](STARTUP_INSTRUCTIONS.md) | Ignore rules omit the default `.venv/` as well as generic `.sqlite`, extensionless private keys outside secret directories, and ad hoc private exports. Data and environments created by common workflows can enter commits accidentally. The supplied snapshot cannot establish what was previously tracked. | Exclude supported environment and private-data paths and standardize where operators store keys and exports. Review the tracked tree and history in the canonical checkout. | Use `git check-ignore` for representative private files and public templates, then run the approved repository secret scan on the tree and history. |
| RC-05 · Medium | [Rate limiter](../backend/app/auth/rate_limiter.py#L77), [proxy configuration](../frontend/nginx.production.conf#L82), [ASGI command](../backend/Dockerfile#L41) | Source-based quotas use the ASGI client address. With proxy headers disabled, callers forwarded by one ingress share that proxy's source bucket. Busy clients can consume the source budget for other callers. | Derive source identity only at a trusted ingress, with explicit proxy trust boundaries and limits at the edge. | In the isolated deployed stack, verify separate source buckets for two legitimate clients and that client-supplied forwarding metadata cannot set the enforced identity. |
| RC-06 · Medium | [Approval reads](../backend/app/api/v1/approvals.py#L80), [expiry service](../backend/app/security/approvals/service.py#L338) | List and detail reads can expire every overdue approval in a tenant before returning, while taking a tenant lock and writing activity and audit records. Expiry backlog can stall normal reads and contend with approval decisions. | Put bounded expiry work on the worker. Preserve effective expiry in reads and recheck eligibility when consuming an approval. | With a large synthetic backlog on PostgreSQL, verify read work stays bounded and concurrently resolved or expired approvals remain consistent. |
| RC-07 · Medium | [Policy engine cache](../backend/app/security/policies/engine.py#L93) | Tenant cache entries expire on access, with no global size bound or idle eviction. As distinct tenants accumulate, expired entries can remain resident. | Bound the cache and reclaim expired entries across tenants. Preserve revision checks and fail-closed policy loads. | Exercise many synthetic tenant IDs and clock advancement. Assert a cache size bound and continued policy freshness across revisions. |
| RC-08 · Medium | [SDK response reader](../sdk/python/src/agentshield/client.py#L61) | The client asks for identity encoding, then consumes decoded chunks and checks the byte limit after appending. An unexpected encoded response can cause excess allocation before the limit is enforced. | Require identity encoding at the response boundary, apply a pre-append limit to raw bytes, and preserve typed error handling and execute retry rules. | With an in-process HTTP transport, verify valid bounded replies are accepted and replies outside the encoding or byte contract are rejected without growing the application buffer. |
| RC-09 · Medium | [OIDC reconciliation](../backend/app/api/v1/auth.py#L76), [realm setup](../infrastructure/keycloak/README.md) | A previously unknown verified realm identity can create its own tenant and tenant-admin membership. Invitation-only access depends on external realm enrollment, with no application setting to require a pre-existing invitation. | Document the chosen enrollment perimeter and add an explicit invite-only deployment option if that mode is required. | Verify new verified users receive only the authority allowed by the configured enrollment mode. Cover existing invitations, inactive accounts, and independent workspaces. |
| RC-10 · Medium | [DLP actions](../backend/app/security/dlp/actions.py#L69), [DLP schema](../backend/app/schemas/dlp.py#L180) | The token is a truncated keyed fingerprint formatted as a placeholder. No recovery mapping is implemented, although schema documentation calls the placeholder reversible. Workflows that expect later recovery cannot complete. | Describe the current result as pseudonymization in the contract and console. Treat reversible recovery as a separate protected capability if required. | Verify stable same-tenant pseudonyms, separation across tenants, absence of original values in output, and accurate OpenAPI and UI descriptions. |
| RC-11 · Medium | [Project license](../LICENSE), [Redis image](../docker-compose.yml#L64), [Grafana image](../docker-compose.observability.yml#L52), [classifier description](../backend/app/core/config.py#L132) | The review snapshot contained a partial Apache notice. Publication changed the original project notice to all rights reserved. The pinned Redis and Grafana licenses require a release policy decision, the model license description conflicts with its model card, and artifact-level notices are pending. | Correct model license metadata, review non-permissive components against the project policy, and assemble notices from the exact distribution. | Review build SBOMs, font notices, exact model revisions, licenses and tokenizer files. Confirm license notices and approval for the distributed images. |
| RC-12 · Low | [Agent console](../frontend/src/pages/Agents.tsx#L58), [chart build](../frontend/src/components), [UI integration notes](INTEGRATION.md#L61) | Search within a page is explicit but cannot find agents on other pages. The topology contract is limited to registered agent/model associations. The chart bundle is 639.73 kB minified (219.38 kB gzip), which adds transfer and parse work when loading chart views. | Add tenant-scoped server search if the whole registry must be searchable. Keep the graph labeled by the evidence it exposes and profile feature-level chart loading before changing bundling. | Find a known agent across a multi-page synthetic registry. Check graph labels, rendered chart behavior, and build transfer size after a targeted bundle change. |
| RC-13 · Low | [Architecture guidance](ARCHITECTURE.md#L99), [membership checks](../backend/app/auth/dependencies.py), [browser login](../backend/app/api/v1/auth.py) | The architecture diagram describes a browser-held JWT with tenant and role claims. Browser login uses a server-side session, and workspace authority comes from membership checks. The old narrative misstates the trust model. | Update the source architecture diagrams and their role examples to match the browser session and database permission contracts. | Verify diagrams and examples against the browser login, tenant switch, permission check, and sign-out tests. |
| RC-14 · Informational | [CI workflow](../.github/workflows/ci.yml), [security policy](../SECURITY.md), supplied checkout | Git metadata and a confirmed GitHub repository are unavailable. A hosted CI badge, history scan, provenance tied to source, and private reporting setup cannot be verified here. | Confirm the canonical repository and enable private vulnerability reporting. Add a CI badge once its owner, branch, and workflow URL are verified. | Verify the badge opens the canonical CI workflow, a reported issue reaches designated maintainers privately, and a published artifact attestation matches the candidate commit and digest. |

## Release validation

| Area | Evidence from this review | Remaining validation |
| --- | --- | --- |
| Architecture and backend startup | Inspected gateway, private executor, expiry worker, runtime configuration, role checks, error handling, and adapter boundaries. FastAPI started on loopback with the synthetic QA fixture. OpenAPI and generated console contracts contain the same 153 paths. | Start all services in the selected deployment topology. Validate readiness, proxy routing and graceful termination. |
| Frontend | Production build, ESLint, strict TypeScript with unused checks, seven Node tests, four Vitest tests, and five repository Playwright tests passed. Playwright exercised navigation, mobile focus, permissions, incident form and filtering, and selected axe checks. | Browser/device matrix and full manual accessibility review. The tests cover selected flows. |
| Database and tenancy | Alembic showed one head, `0013`, and rendered all 13 revisions offline. Application fixture tests exercised tenant restrictions. | Run migrations on approved empty and upgrade-target PostgreSQL databases. Verify runtime grants, RLS and isolation with the service roles. |
| Authentication and authorization | Regression tests exercised JWT validation, OIDC flow behavior, session invalidation, role and agent scopes, credential revocation, and workspace denial paths. Browser tests exercised the running gateway with an isolated identity fixture. | Real Keycloak sign-in, logout, key rotation and enrollment policy in the deployed configuration. |
| AI and DLP | Both scanner splits re-ran. The suite exercised deterministic inspection, DLP, failure handling, and the Ollama HTTP contract against a local test service. | Native ONNX and real model provider load, inference, budgets, latency, and model outage behavior in the target topology. |
| Policy, approval and execution | Tests covered allow and deny, exact action binding, policy changes, finite approval, concurrent claim, and no dispatch when a durable write fails. | Production-style concurrency with PostgreSQL and an isolated executor, including crash recovery and reconciliation after an uncertain result. |
| MCP and multi-agent | Existing integration ran an MCP SDK server over loopback, discovered and dispatched an authorized tool. Other tests exercised endpoint control, delegated leases, authority attenuation and revocation. | Approved real MCP origin, TLS and egress policy from the private executor. Run a multi-agent workflow under the selected live model and identity stack. |
| Live monitoring and analytics | Browser test opened the authenticated SSE stream. Backend tests verified event isolation, alert grouping, incident data, analytics, and sanitized telemetry. | Validate collector, Prometheus and Grafana on a deployed stack, including retention and cardinality. |
| Audit integrity | Regression tests checked concurrent chain writes, verification and offline Ed25519 checkpoint validation. | Validate PostgreSQL locking and verify real exported checkpoints using an independently held public key. |
| Docker and recovery | Reviewed Compose profiles, image references, build targets, ingress, private networks, health checks, bootstrap, and recovery scripts. The Docker CLI is absent on this host. | Build and start images, smoke test live services, scan them, and restore a PostgreSQL backup in an isolated environment. |
| CI, supply chain and SDK | Reviewed pinned workflow definitions, lockfiles, SDK call contract, idempotency and loopback transport enforcement. Package advisories were queried for the frontend lock and Python runtime pins. | Hosted CI, CodeQL, dependency review, full secret scan, image and OS advisories, generated SBOMs, provenance and a packaged SDK install test. |
| Documentation and assets | Reviewed architecture, operational runbooks, integration contracts, Phase 16 reports, license statements, fixture boundaries, and privacy of screenshots. | Link the final repository, publish private reporting instructions for that repository, and resolve identified accuracy and redistribution gaps. |

### Test counts

| Suite | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| Backend pytest | 243 | 0 | 2 |
| Frontend Node HTTP tests | 7 | 0 | 0 |
| Vitest and React Testing Library | 4 | 0 | 0 |
| Playwright repository regression suite | 5 | 0 | 0 |
| **Total repository tests** | **259** | **0** | **2** |
| Documentation capture smoke check | 1 | 0 | 0 |

The two pytest skips require dedicated PostgreSQL and Redis containers. pytest emitted four Starlette warnings about the deprecated `HTTP_422_UNPROCESSABLE_ENTITY` constant. Ruff and mypy ran and failed as quality checks, with counts in RC-02. Frontend build passed with two Rollup annotations from Zod removed and a large-chunk warning. These are outside the test-case counts.

The selected auth, executor, MCP, security and audit modules reached **86% combined line-and-branch coverage**. Risk scoring was 94%, approval service 92%, JWT 91%, the security pipeline 87%, policy engine 83%, protected executor 77%, MCP client 75%, and optional classifier 52%. These figures apply to the selected modules and fixture runs.

### Commands run

Backend directory, Windows PowerShell.

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
$env:COVERAGE_FILE='.venv-phase16/.coverage-final-rc'
.\.venv-phase16\env\Scripts\python.exe -m pytest -q -rs -p no:cacheprovider --cov=app.auth --cov=app.execution --cov=app.integrations.mcp --cov=app.security --cov=app.observability.audit --cov-branch --cov-report=term --cov-report=json:.venv-phase16/coverage-final-rc.json
.\.venv-phase16\env\Scripts\python.exe -m ruff check --no-cache app --statistics
.\.venv-phase16\env\Scripts\python.exe -m mypy --explicit-package-bases --no-incremental --cache-dir NUL app
.\.venv-phase16\env\Scripts\alembic.exe heads
.\.venv-phase16\env\Scripts\alembic.exe upgrade head --sql | Out-File -LiteralPath .venv-phase16/release-review-migration.sql -Encoding utf8
.\.venv-phase16\env\Scripts\python.exe -m scripts.evaluate_phase16 --split calibration
.\.venv-phase16\env\Scripts\python.exe -m scripts.evaluate_phase16 --split heldout --decision any_alert
.\.venv-phase16\env\Scripts\python.exe -m pip_audit --no-deps --disable-pip -r requirements-runtime.txt --progress-spinner off --timeout 10 --format json
```

Frontend directory, Windows PowerShell.

```powershell
npm --ignore-scripts run build
npm --ignore-scripts run lint
.\node_modules\.bin\tsc.cmd --noEmit --noUnusedLocals --noUnusedParameters
npm --ignore-scripts test
npm --ignore-scripts run test:components
$env:AGENTSHIELD_QA_BROWSER_CHANNEL='msedge'
npm --ignore-scripts run test:e2e:qa -- --reporter line
.\node_modules\.bin\playwright.cmd test --config test-results/rc-capture/playwright.config.ts --reporter line
npm audit --json --fetch-retries=0 --fetch-timeout=10000
```

At the repository root, `git status --short` failed because Git metadata is absent. `docker compose version` failed because the Docker executable is absent. A separate temporary repository used `git check-ignore -v -n -z --stdin` with the supplied ignore file and synthetic paths. The documentation capture used a local test-results configuration and the existing synthetic ASGI fixture.

### Model, performance, and dependency checks

- Calibration on 48 labeled examples selected the any-alert scoring rule, with F1 0.5778 versus 0.2703 at confirmed-only scoring. Held-out results on 48 separate examples were 8 true positives, 16 true negatives, 0 false positives and 24 false negatives. Precision was 100%, recall 25%, F1 0.40, false-positive rate 0%, and false-negative rate 75%. The rerun measured deterministic pipeline p50/p95/p99 of 0.126/0.207/0.215 ms, with zero native inference samples. The sample spans English, Spanish, French and German. [Model evaluation](../evaluation/reports/MODEL_EVALUATION.md)
- Five local desktop browser samples put agent table visibility at 152–167 ms on the prebuilt synthetic console. They do not establish service throughput or production rendering latency. The Phase 16 performance report records a separate fixture workload and SQLite write-contention observations. [Performance report](PERFORMANCE_REPORT.md)
- npm audit reported zero advisories for the 434 entries in the frontend lock. pip-audit reported zero known vulnerabilities for the supplied Python production pins. Those queries cover the named lock inputs and advisory feeds. Container OS packages, optional native models, deployment components and Git history need separate verification.
- TypeScript unused checks passed. Ruff flagged 24 potential unused imports in the backend, including patterns requiring review for intentional ORM registration. Application files and service boundaries were inspected for duplication, leaks and dependency cycles. This pass did not establish heap stability or a complete static dependency graph.

## Credential and artifact exclusions

This table records the original review results. Publication added ignore rules for default virtual environments, SQLite files, standard extensionless SSH keys, private directories, and common model artifacts.

| Check | Result |
| --- | --- |
| Real environment files | No root `.env` present. Verified ignore rules cover `.env` and nested `.env.*` samples, with the two public templates explicitly allowed. |
| Dependencies and virtual environments | `node_modules/`, `env/` and `.venv-phase16/` matched ignore rules. Default root and backend `.venv/` did not match. |
| Credentials, local data and caches | `secrets/`, standard key extensions, dumps, `.sqlite3`, `.agentshield/`, and `model_cache/` are covered. The checked `.sqlite`, extensionless key and ad hoc private export paths were uncovered. |
| Tracked and historical secret exposure | A filename and narrow pattern inventory found no real environment file in the surveyed paths. Pattern matches were confined to test files and their bytecode. The absence of Git metadata prevents tracked-file and history confirmation. |
| Screenshots | The screenshots show the compiled dashboard with synthetic workspace and user records. The separate publication walkthrough uses the same test fixture. |

## Third-party licenses and models

- The publication notice reserves rights on original AgentShield materials held by Pranav Dhawale. Third-party licenses and any existing grants retain their own terms. [Project license](../LICENSE)
- The frontend lock records licenses for 434 entries. Inter and JetBrains Mono are OFL-1.1 font packages. The two axe packages are MPL-2.0 development dependencies, and the lock includes a CC-BY-4.0 entry for caniuse-lite. Verify which files travel in the built frontend and preserve applicable text, notices and attribution. [Frontend lockfile](../frontend/package-lock.json)
- Installed package metadata covered 95 of the 98 pinned Linux runtime versions. FastAPI, SQLAlchemy and MCP declare MIT, asyncpg declares Apache-2.0, and the inventory includes MPL-2.0 expressions. Complete the review against Linux SBOMs and the three pins without identical Windows QA installations. PostgreSQL uses the PostgreSQL License and Keycloak declares Apache-2.0. [Python runtime lock](../backend/requirements-runtime.txt) [PostgreSQL license](https://www.postgresql.org/about/licence/) [Keycloak license](https://github.com/keycloak/keycloak/blob/main/LICENSE.txt)
- The selected Redis 7.4 line is dual RSALv2/SSPLv1. Grafana OSS uses AGPL-3.0. Check these choices against the repository's permissive dependency policy and the actual distribution plan. Record a decision for each deployed or redistributed component. [Redis licensing](https://redis.io/legal/licenses/) [Grafana license](https://github.com/grafana/grafana/blob/main/LICENSE)
- Ollama's engine is MIT. Model weights and tokenizer artifacts have their own terms. The ProtectAI classifier card declares Apache-2.0, while the Microsoft DeBERTa base card declares MIT. Before redistribution, identify the exact revision, weight files and tokenizer, verify artifact integrity, and include every required license and notice. Keep local caches and models that have not been approved for distribution outside release artifacts. [Ollama license](https://github.com/ollama/ollama/blob/main/LICENSE) [ProtectAI model card](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) [Microsoft base model card](https://huggingface.co/microsoft/deberta-v3-base)

## GitHub repository metadata

**Description**  
Security gateway and SOC console for AI agents with tenant-scoped policies, human approvals, protected MCP execution, and audit trails.

**Topics**  
`ai-agent-security`, `ai-governance`, `model-context-protocol`, `fastapi`, `react`, `postgresql`, `human-in-the-loop`, `devsecops`, `opentelemetry`, `data-loss-prevention`

## ATS-friendly resume entry

**AgentShield | AI Agent Security Gateway and Operations Console**  
Python, FastAPI, React, TypeScript, SQLAlchemy, MCP, pytest, Vitest, Playwright

- Built a security gateway and operations console for AI agents with tenant-scoped authorization, revocable credentials, DLP, policy enforcement, human approvals, and protected MCP dispatch.
- Validated audit-chain checkpoints, isolated MCP integration, delegated agent credentials, and live security monitoring through local regression suites with 259 passing tests and 86% combined line-and-branch coverage across selected backend security modules.

## Release handoff

Approve the findings before implementation fixes. Use the [release checklist](RELEASE_CHECKLIST.md) to close backend quality, deployment, model, security disclosure and distribution gates. Public deployment and pushing require explicit approval.
