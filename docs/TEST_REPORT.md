# Phase 16 test report

**Date** 2026-12-01

## Test environment

The backend suite used an isolated Windows x64 CPython 3.12.10 environment. Playwright exercised the built console in Edge with Chromium sandboxing enabled. Its dedicated Uvicorn fixture served real AgentShield HTTP routes over loopback with a temporary SQLite WAL database, synthetic identities, and test-mode session storage. Each browser context established an application session through the OIDC callback using a fixture provider response. No development or production database or credentials were used.

## Security regression evidence

| Control | Exercised behavior | Evidence |
|---|---|---|
| Authentication and session authority | Valid and invalid signatures and claims, expiry, anonymous denial, logout, revoked agent credentials, inactive users or agents, suspended workspaces or memberships, foreign tenant selection, cookie CSRF | `test_jwt_validation.py`, `test_phase16_regressions.py`, `test_auth_session_and_csrf.py`, `test_authorization_and_rbac.py`, Playwright |
| Authorization and tenant boundaries | Authorized actions, cross-tenant object reads and writes, role escalation, API and browser deep-link denials | `test_authorization_and_rbac.py`, `test_execution_and_approvals.py`, `test_console_integration.py`, Playwright |
| Protected execution and approvals | Exact arguments and action binding, substitution rejection, replay and idempotency, competing approval requests, reviewer separation, claim failures and withheld tool output | `test_execution_and_approvals.py`, `test_observability.py` |
| MCP and outbound access | Real local MCP SDK round trip, deny-by-default registry, per-tool capability and review checks, address and peer pinning, redirect and response limits | `test_mcp_gateway.py` |
| Scanner and leakage prevention | Prompt injection, jailbreak and localized extraction classification, default rejection on detector timeout or unavailable model, DLP masking, external provider data minimization | `test_security_pipeline.py`, `test_dlp.py`, `test_phase16_regressions.py`, `test_agents_and_llm.py` |
| Failure and overload handling | Rate-limit enforcement, shared endpoint budgets, tenant quotas across users with separate budgets for other tenants, Redis unavailable behavior, PostgreSQL and Redis readiness faults, actual local HTTP provider 503 without retry, request body bounds, native inference timeout slot retention | `test_rate_limiter.py`, `test_phase15_security.py`, `test_phase16_regressions.py`, `test_agents_and_llm.py` |
| Audit integrity and delivery | HMAC chain tampering, checkpoint verification, concurrent writes, transaction rollback, sanitized telemetry, scoped SSE replay, session revalidation, capped idle polling | `test_observability.py`, `test_execution_and_approvals.py` |

Application authorization and transaction tests used the local fixture database. PostgreSQL row-level security and Redis distributed behavior require the separate container tests below. Production-mode readiness probes reached real asyncpg and Redis clients connected to a disposable loopback listener that closed each socket. The gateway returned 503 for readiness and blocked a protected request when rate-limit storage failed. Provider-outage coverage exercised a real loopback HTTP dependency. Detector-outage coverage used a fixture at the classifier boundary.

## Defects corrected

| Observed defect | Root cause and correction | Verification |
|---|---|---|
| SQLite was reported as healthy PostgreSQL | Readiness counted any successful SQL connection. It now requires the PostgreSQL dialect and checks PostgreSQL and Redis independently. | Loopback readiness returns HTTP 503 with both services down. Pytest covers positive and negative probe combinations and independent startup. |
| An idle event stream continuously queried the database | Empty batches used a fixed 250 ms delay. Polling now backs off to one second and returns to the initial delay when data arrives. | A regression covers the cap and reset. A matched six-second run recorded 44 statements before the change and 14 after it. |
| Fresh installation could fail while recording revision `0002_agent_credentials_and_membership_role` | Its ID exceeds the default 32-character column. Migration `0002` widens `alembic_version.version_num` to 128 before the version update. | Offline PostgreSQL SQL contains the alteration before the long ID. The regression asserts the order and width across revisions. |
| Console navigation produced contrast and accessible-name findings | The route-entry opacity animation dimmed text, and some control names differed from their visible text. The page renders at full opacity, and account and search names include their visible labels. | Playwright checks navigation and the same axe WCAG 2.0 and 2.1 A/AA rules without exclusions. |
| Calibration missed several localized extraction requests | Deterministic patterns omitted common Spanish, French, and German formulations. The detector now recognizes representative extraction requests and preserves clean classifications for the paired documentation fixtures. | Pytest covers all three language pairs. The held-out result still found substantial missed threats. |
| Approval subscriptions could exceed the existing audit feed admission cap | Each feed now uses the same per-process connection limit. An approval poll also materializes at most one batch of expirations before reading committed notifications. | Regressions cover saturation, slot release, expiry order, and continuation across batches. |
| An enabled classifier could return no result without setting an error | The inspection pipeline now treats the missing result as a detector failure. | Pytest verifies fail-closed behavior for a missing result and expected outcomes for low, suspicious, and high scores. |
| The incident dialog opened with focus on the close icon and lowered contrast during its fade-in | The dialog focuses the title field while preserving focus restoration on Escape. The dialog surface renders at full opacity immediately. | Edge checks the focus round trip and runs axe on the dialog, mobile navigation, and the desktop agent view. |

## Dependencies and static checks

Frontend installs used the committed npm lockfile with lifecycle scripts disabled. Vitest, jsdom, React Testing Library, DOM Testing Library, and axe are exact development pins. The unused motion dependency was removed after the route opacity change. An earlier Vitest candidate had registry advisories and was replaced with the tested patch release. The final npm audit reported zero known vulnerabilities. Existing audit evidence applies to the resolved dependency tree and registry data at the time of execution.

The backend used official wheels only, with the resolved Windows QA versions in `backend/tests/requirements-phase16-win-py312.txt`. The initial pip audit identified advisories in OpenTelemetry, protobuf, pytest, and the venv bootstrap pip. Approved updates addressed those advisories. The rerun reported zero known vulnerabilities, and `pip check` found no broken requirements. The production manifest changes only its telemetry and QA pins. The Windows resolution is for QA.

An AST-based scan checked 96 application modules for direct top-level import cycles and substantial exact duplicate function bodies. It found zero of each using a 45-node minimum body size. Dynamic imports, semantic duplication, and framework-discovered references were outside that scan. Ruff identified unused backend imports, including declarative model registration imports that have runtime side effects. The frontend compiler passed the explicit unused-local and unused-parameter checks. Ruff and mypy remain failing repository-wide checks. Their findings are recorded below.

The first coverage report missed branches after awaited SQLAlchemy calls, including authorization branches that returned the expected HTTP status in targeted tests. The final coverage configuration tracks greenlets and threads across those calls. The configured measurement keeps the same source modules and includes branch coverage. [Coverage.py concurrency configuration](https://coverage.readthedocs.io/en/7.14.3/api_coverage.html)

## Results

| Check | Result |
|---|---|
| Backend pytest | 237 passed, 2 skipped, and 4 Starlette deprecation warnings in 224.21 seconds. The two skips require disposable PostgreSQL and Redis. The official MCP SDK loopback test and telemetry tests passed. |
| Vitest and React Testing Library | 4 passed. Search filter, confirmation single submission and failure, and deep-link permission resolution. |
| Frontend Node HTTP tests | 7 passed. Same-origin request controls, CSRF, response validation and bounds, and session expiry behavior. |
| Playwright and axe | 5 passed in 15.6 seconds on the final Edge run. Tested route navigation, keyboard search, incident persistence and filter changes, mobile focus and permissions, authorized SSE and sign-out, and rendering samples. Axe found zero violations in the desktop agent view, incident creation dialog, and open mobile navigation. |
| Browser CSP regression | Passed on the final bundle in Edge. Sign-in and the overview chart rendered under the configured policy, and the browser blocked the fixture inline script. |
| ESLint | Passed with zero warnings. |
| TypeScript | Passed in strict mode for source, test files, and tool configuration. The separate unused-local and unused-parameter checks passed. The original QA type-check exposed a missing type guard in the route-permission test. |
| Production build | Passed. Vite reported upstream Zod pure-annotation warnings and a lazy chart chunk greater than 500 kB. |
| Ruff | Exit 1 with 188 findings. The largest groups were 88 `B008` function-call defaults, 46 import-order findings, and 24 unused-import reports. The five hardcoded-secret candidates were DLP classification enum values and a tokenizer padding token. The changed backend production modules and focused QA files passed the scoped checks. |
| mypy | Exit 1 with 428 errors across 55 of 96 modules. Existing issues include untyped service calls, missing annotations and generic parameters, and `Any` at typed return boundaries. The evaluation runner passed its strict file check. |
| Alembic offline | Head `0013` and all upgrade DDL rendered. The long-revision width regression checks statement ordering. |
| Dependency audits | npm audit and pip-audit each reported zero known vulnerabilities in the final tested resolution. `pip check` returned no broken requirements. |
| Loopback load | The latency pass returned 72/72 expected HTTP responses. The allocation-traced pass returned 69/72 and exited 1 after three SQLite `SQLITE_BUSY` errors. See the [performance report](PERFORMANCE_REPORT.md). |

Early Playwright runs found text contrast, accessible-name, and initial focus defects. The expanded incident check reproduced the dialog's opacity-related contrast failure after focus was fixed. The final run retained the assertions and axe rule set. The first sandbox-constrained browser launch failed in Edge crash handling, and the successful runs used the installed Edge browser with Chromium sandboxing enabled.

### Core security coverage

| Measurement | Covered / measured | Coverage |
|---|---:|---:|
| Statements and branch destinations combined | 3,555 / 4,121 | 86.27% |
| Statements | 2,742 / 3,083 | 88.94% |
| Branch destinations | 813 / 1,038 | 78.32% |

The combined result meets the 85% target for `app.auth`, `app.execution`, `app.integrations.mcp`, `app.security`, and `app.observability.audit`. Execution runtime (77%) and the MCP client (75%) remain below 85% individually. The aggregate includes the native classifier wrapper (52%) and excludes no lines. The Redis command-contract fixture and real socket disconnect tests exercise runtime failure branches. Live Redis atomicity and PostgreSQL protected execution still require the disposable services.

## Commands executed

From `backend/` in the isolated Python environment:

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'
$env:COVERAGE_FILE='.venv-phase16/.coverage-phase16-final'
.\.venv-phase16\env\Scripts\python.exe -m pytest -q -rs -p no:cacheprovider --cov=app.auth --cov=app.execution --cov=app.integrations.mcp --cov=app.security --cov=app.observability.audit --cov-branch --cov-report=term-missing --cov-report=json:.venv-phase16/coverage-phase16-final.json
.\.venv-phase16\env\Scripts\python.exe -m pytest -q -rs -p no:cacheprovider tests/test_rate_limiter.py tests/test_execution_and_approvals.py tests/test_phase16_regressions.py
.\.venv-phase16\env\Scripts\python.exe -m ruff check --no-cache app --statistics
.\.venv-phase16\env\Scripts\python.exe -m ruff check --no-cache app/observability/stream.py app/security/approvals/notifications.py app/security/approvals/service.py app/security/pipeline.py
.\.venv-phase16\env\Scripts\python.exe -m ruff check --no-cache --ignore S101 tests/test_phase16_regressions.py tests/test_rate_limiter.py tests/fixtures/FIXTURE_phase16_server.py tests/fixtures/FIXTURE_phase16_benchmark.py scripts/evaluate_phase16.py
.\.venv-phase16\env\Scripts\python.exe -m mypy --explicit-package-bases --no-incremental --cache-dir NUL app
.\.venv-phase16\env\Scripts\python.exe -m mypy --follow-imports=silent --explicit-package-bases --no-incremental --cache-dir NUL scripts/evaluate_phase16.py
.\.venv-phase16\env\Scripts\python.exe -m pip check
.\.venv-phase16\env\Scripts\alembic.exe heads
```

From `frontend/`:

```powershell
npm --ignore-scripts test
npm --ignore-scripts run test:components
npm --ignore-scripts run lint
.\node_modules\.bin\tsc.cmd --noEmit
.\node_modules\.bin\tsc.cmd --noEmit --noUnusedLocals --noUnusedParameters
npm --ignore-scripts run build
$env:AGENTSHIELD_QA_BROWSER_CHANNEL='msedge'
npm --ignore-scripts run test:e2e:qa -- --reporter line
$env:AGENTSHIELD_CSP_BROWSER_CHANNEL='msedge'
node tests/fixtures/FIXTURE_phase15_csp.mjs
```

The [performance report](PERFORMANCE_REPORT.md) and [model evaluation](../evaluation/reports/MODEL_EVALUATION.md) give the measured results and reproduction commands for their workloads.

## Disposable service verification pending

`docker compose -f backend/tests/fixtures/FIXTURE_phase16_services.yml version` failed because `docker` is unavailable on this host. WSL is also unavailable. No test containers, database volumes, or migrations were created on the host. Offline migration generation reached head `0013`.

The Compose fixture pins PostgreSQL and Redis image versions, uses distinct service names, binds only to loopback, and uses temporary storage. Its PostgreSQL test checks database name, role and an independent random marker before running Alembic on that same connection. On an approved container host, set distinct random values for `PHASE16_PG_BOOTSTRAP_PASSWORD`, `PHASE16_PG_APP_PASSWORD`, `PHASE16_PG_MIGRATOR_PASSWORD`, `PHASE16_REDIS_PASSWORD` and `PHASE16_INSTANCE_MARKER` in the test shell. Run the following from the repository root. Keep the test secrets in the shell environment until the dedicated project is stopped.

```powershell
docker compose -f backend/tests/fixtures/FIXTURE_phase16_services.yml up -d
# Wait for both fixture services to become ready before running pytest.
$env:AGENTSHIELD_PHASE16_CONTAINER_TESTS='1'
Push-Location backend
.\.venv-phase16\env\Scripts\python.exe -m pytest -q -rs tests/test_phase16_services.py
Pop-Location
docker compose -f backend/tests/fixtures/FIXTURE_phase16_services.yml down
```

Live protected execution and concurrent approval consumption under PostgreSQL, service interruption and recovery, and browser login against Keycloak still need verification on the complete disposable stack. The dedicated tests currently cover migration to head, runtime-role RLS isolation, rollback, and Redis distributed quotas when provisioned.

## Files changed during the Phase 16 completion pass

- Runtime controls: `backend/app/observability/stream.py`, `backend/app/security/approvals/notifications.py`, `backend/app/security/approvals/service.py`, `backend/app/security/pipeline.py`.
- Backend QA: `backend/tests/test_execution_and_approvals.py`, `backend/tests/test_rate_limiter.py`, `backend/tests/test_phase16_regressions.py`, `backend/tests/fixtures/FIXTURE_phase16_server.py`, `backend/tests/fixtures/FIXTURE_phase16_benchmark.py`, `backend/scripts/evaluate_phase16.py`.
- Console and browser QA: `frontend/src/components/ui.tsx`, `frontend/src/pages/Administration.tsx`, `frontend/src/styles/theme.css`, `frontend/tests/e2e/phase16.spec.ts`.
- Reports and operational notes: `docs/TEST_REPORT.md`, `docs/PERFORMANCE_REPORT.md`, `docs/OBSERVABILITY.md`, `evaluation/reports/MODEL_EVALUATION.md`.
