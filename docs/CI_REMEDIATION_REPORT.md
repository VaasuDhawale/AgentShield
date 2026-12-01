# Phase 19 CI/CD remediation report

**Verified revision `66ed76ecc6bb6ee2fa068c7711539cab4b22d2bd` on `main`.** GitHub Actions finished with **12 passing jobs, zero failures, and two configured skips**. The workspace matched the remote revision before this documentation pass. No application or workflow changes were needed to verify the published fixes. [Verified run](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445)

## Backend quality

The publication run found 181 Ruff diagnostics and 428 mypy errors across 55 files. The errors included implicit API return shapes, untyped async wrappers and SQLAlchemy callbacks, unparameterized generics, unsafely narrowed optional values, unused imports, and import ordering. The remediation typed those boundaries and kept SQLAlchemy model registration, FastAPI dependency declarations, and request defaults intact. All 153 OpenAPI paths and their generated schemas matched the pre-fix contract. Strict mypy remains enabled, and the required Ruff and Bandit checks remain active. [Original job](https://github.com/VaasuDhawale/AgentShield/actions/runs/46655284195/job/142669946599) · [Remediation](https://github.com/VaasuDhawale/AgentShield/commit/903652b) · [Passing job](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/job/142867268437)

| Check | Result |
| --- | --- |
| Ruff 0.3.3 | 0 remaining diagnostics |
| Strict mypy 1.9.0 | 0 remaining errors across 97 files |
| Bandit 1.7.8 | Local and hosted `-ll -ii` checks passed. The local all-severity inventory reported five low-severity pattern matches and zero medium or high findings. |
| Backend pytest | 244 passed, 0 failed, 2 skipped, 86.27% scoped branch coverage |
| PostgreSQL and Redis | Dedicated hosted run passed both storage tests that the default suite skips |

The five low-severity Bandit matches are four DLP enum labels and the classifier's tokenizer padding marker. The all-severity inventory returns exit code 1 when it includes these labels. The configured CI threshold passes with no medium or high findings.

## Docker Compose and Keycloak

- **Keycloak import.** The startup log identified an unrecognized `pkceCodeChallengeMethod` field on a client. The realm now uses `attributes.pkce.code.challenge.method` and retains S256 for both authorization-code clients. Keycloak 26.8.2 still checks readiness on its internal management port 9000. The published development listener remains loopback-only on port 8080. [Import failure](https://github.com/VaasuDhawale/AgentShield/actions/runs/46702008910/job/142837814353) · [Realm correction](https://github.com/VaasuDhawale/AgentShield/commit/8204d61)
- **Worker startup.** Both Compose examples set the worker's PostgreSQL pool to two connections with zero overflow, while settings required at least five. The setting now accepts bounded pools starting at one. A regression test covers the worker's settings and confirms that a zero pool is rejected. [Worker startup log](https://github.com/VaasuDhawale/AgentShield/actions/runs/46704879338/job/142848145289) · [Settings and test fix](https://github.com/VaasuDhawale/AgentShield/commit/903652b)
- **Hosted verification.** GitHub validated the Compose configuration and built the development stack. PostgreSQL, Redis, Keycloak, FastAPI, the protected executor, the worker, and the frontend reached readiness. The connectivity check exercised proxy routing, executor authentication, and Keycloak discovery. The migration and isolated PostgreSQL backup and restore drill passed. [Compose and recovery job](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/job/142867267831)
- **Local verification.** Compose YAML and the realm configuration passed static validation. Alembic reported head `0013` and rendered all 13 revisions as PostgreSQL SQL. The Windows workspace has no Docker engine. The live stack, migrations, health checks, and restore evidence therefore come from the hosted run.

## Container security

The first Trivy run could not create its database cache below `/root/.cache/trivy` with the scanner's restricted capabilities. The scanner now uses the runner's UID and GID and a writable per-job bind mount at `/cache`. The image export remains read-only to the scanner. The workflow preserves `--severity HIGH,CRITICAL --exit-code 1` and uploads the scan and SBOM artifacts. [Original Trivy failure](https://github.com/VaasuDhawale/AgentShield/actions/runs/46655284195/job/142669946821) · [Cache correction](https://github.com/VaasuDhawale/AgentShield/commit/3bd7ba7)

With scanning working, the intermediate reports exposed outdated Alpine libraries in the frontend base and Debian package advisories in the backend images. The frontend now requires patched OpenSSL and libxml2 packages. The backend moved to a digest-pinned glibc-based Wolfi image and pins the Python 3.12 package. The builder and runtime share the same interpreter and ABI. The runtime still runs as numeric user 10001 and verifies native imports. [Intermediate frontend scan](https://github.com/VaasuDhawale/AgentShield/actions/runs/46703155042/job/142842040473) · [Intermediate Debian scan](https://github.com/VaasuDhawale/AgentShield/actions/runs/46704879338/job/142848145161) · [Image configuration](../backend/Dockerfile)

| Historical finding at the release gate | Installed / reported version | Fix |
| --- | --- | --- |
| `CVE-2026-124709` in frontend `libcrypto3` and `libssl3` | `3.5.9-r1` | Require `3.5.9-r2` or newer. The Alpine index reviewed during remediation offered `3.5.10-r0`. |
| `CVE-2026-11979` in frontend `libxml2` | `2.13.9-r3` | Require the patched `2.13.9-r5` or newer. |
| `CVE-2025-47273` in executor, API, and worker Python scan metadata | Trivy reported setuptools `70.3.0` through pip's bundled dependency metadata. The lock installs setuptools `84.2.1`. | The upstream fix begins at `78.1.1`. Install into the runtime environment with a separate builder-only pip and assert that the runtime cannot import pip. [Upstream advisory](https://github.com/pypa/setuptools/security/advisories/GHSA-5rjg-fvgr-3xxf) · [Runtime fix](https://github.com/VaasuDhawale/AgentShield/commit/66ed76e) |

These historical findings came from the HIGH and CRITICAL gate. Exploitability in a deployed AgentShield service was not assessed by reproduction. The latest scanner jobs passed for the frontend, API, worker, and executor without vulnerability suppression. The jobs also produced CycloneDX SBOMs and image checksums. A passing gate describes the scanned images, advisory data, and configured severities. [Published artifacts](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445#artifacts)

Read the vulnerability JSON, CycloneDX 1.6 SBOM, and recorded image SHA-256 from each hosted artifact. The table counts components listed in each SBOM and findings in the HIGH and CRITICAL scan report.

| Image | Runtime base | SBOM components | HIGH or CRITICAL findings |
| --- | --- | ---: | ---: |
| [Frontend](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/artifacts/15522465965) | Alpine | 72 | 0 |
| [API](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/artifacts/15522445726) | Wolfi | 145 | 0 |
| [Worker](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/artifacts/15522005652) | Wolfi | 145 | 0 |
| [Executor](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/artifacts/15522240719) | Wolfi | 145 | 0 |

## Secret scanning

The first Gitleaks run reported five matches. The historical files were reviewed by commit, rule, file, and line. Four findings were from test data and one from a marker the application rejects in production. The review emitted only location, identifier, and scope metadata. The history scan still fetches the complete history and redacts matches. [Fingerprint file](../.gitleaksignore) · [Passing secret scan](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/job/142867268555)

| Publication commit location | Classification |
| --- | --- |
| `backend/tests/conftest.py:29` | Test settings |
| `backend/tests/test_config.py:23` | Negative test for an insecure signing key |
| `backend/app/core/config.py:262` | Placeholder marker rejected by production validation |
| `backend/tests/test_dlp.py:77` | Synthetic PEM fixture |
| `backend/tests/test_dlp.py:84` | Synthetic API-key fixture |

Local Gitleaks 8.30.1 scanned all six commits and reported no leaks after applying the five exact fingerprints.

## GitHub Actions verification

The workflow uses read-only contents permission by default. CodeQL and provenance have job-specific permissions. The nine pinned Action revisions, 21 Bash scripts, runner and working-directory combinations, Docker targets, and artifact steps were verified through the static check and hosted run. Backend installs use hash-locked wheels and the frontend uses the npm lockfile. Trivy's cache is scoped to the runner job. The workflow has no persistent dependency cache configuration. [CI workflow](../.github/workflows/ci.yml)

| Jobs | Result |
| --- | --- |
| Backend quality, backend tests, frontend tests, storage integration, Compose and recovery, secret scan | 6 passed |
| CodeQL Python and JavaScript/TypeScript | 2 passed |
| Container builds, SBOMs, and vulnerability gates | 4 passed |
| Dependency review | Skipped as configured because this run was a push to `main`. |
| Build provenance | Skipped as configured because attestation is opt-in through `AGENTSHIELD_ATTESTATIONS`. |

## Regression evidence

The backend regression suite covers authentication, RBAC, tenant isolation, prompt inspection, DLP, risk and policies, approval replay and concurrent consumption, MCP boundaries, and audit integrity. The separate hosted storage job verified PostgreSQL row-level security and Redis rate limiting. Local dependency audits reported zero known advisories for the pinned Python runtime requirements and zero for the npm lock at the time of verification.

| Local check | Result |
| --- | --- |
| Backend pytest | 244 passed, 0 failed, 2 skipped, 86.27% coverage of selected security modules |
| ESLint, strict TypeScript, production build | Passed |
| Node HTTP tests | 7 passed, 0 failed, 0 skipped |
| Vitest | 4 passed, 0 failed, 0 skipped |
| Playwright in sandboxed Edge | 5 passed, 0 failed, 0 skipped |
| Offline PostgreSQL migrations | Head `0013` and all 13 revisions rendered |

The local suites total **260 passed, zero failed, and two skipped**. The hosted suites ran the two storage tests in their own job and both passed.

### Reproduction commands

Backend commands ran from `backend/` in PowerShell using the retained Python 3.12 environment.

```powershell
.\.venv-phase16\env\Scripts\python.exe -m ruff check --no-cache app
.\.venv-phase16\env\Scripts\python.exe -m mypy --explicit-package-bases --no-incremental --cache-dir NUL app
$env:COVERAGE_FILE='.venv-phase16/.coverage-phase19'
.\.venv-phase16\env\Scripts\python.exe -m pytest -q -rs -p no:cacheprovider --cov=app.auth --cov=app.execution --cov=app.integrations.mcp --cov=app.security --cov=app.observability.audit --cov-branch --cov-report=term --cov-fail-under=85
.\.venv-phase16\env\Scripts\python.exe -m pip_audit --no-deps --disable-pip -r requirements-runtime.txt --progress-spinner off --timeout 10
.\.venv-phase16\env\Scripts\alembic.exe heads
.\.venv-phase16\env\Scripts\alembic.exe upgrade head --sql | Out-File -LiteralPath .venv-phase16/phase19-migrations.sql -Encoding utf8
```

Bandit and stevedore were loaded directly from wheels verified against the hashes in `requirements-ci.txt`.

```powershell
$env:PYTHONPATH=(Get-ChildItem -LiteralPath .venv-phase16/phase19-bandit-wheels -Filter '*.whl' -File).FullName -join ';'
.\.venv-phase16\env\Scripts\python.exe -m bandit -r app -ll -ii
.\.venv-phase16\env\Scripts\python.exe -m bandit -r app -f json -o .venv-phase16/phase19-bandit-inventory.json
```

Frontend commands ran from `frontend/` with the existing locked dependencies.

```powershell
npm --ignore-scripts run lint
.\node_modules\.bin\tsc.cmd --noEmit --noUnusedLocals --noUnusedParameters
npm --ignore-scripts test
npm --ignore-scripts run test:components
npm --ignore-scripts run build
$env:AGENTSHIELD_QA_BROWSER_CHANNEL='msedge'
npm --ignore-scripts run test:e2e:qa -- --reporter line
npm audit --audit-level=high --json --fetch-retries=0 --fetch-timeout=10000
```

From the repository root, the read-only Git check was `git -c safe.directory=P:/AgentShield diff --check 2f580cb..66ed76e`. The secret scan ran with repository-scoped Git trust and the following command.

```powershell
.\backend\.venv-phase16\ci-gitleaks\gitleaks.exe git . --redact=100 --no-banner --gitleaks-ignore-path .gitleaksignore
```

## Remaining limits and handoff

All applicable hosted CI gates passed. The four existing Starlette deprecation warnings and the frontend bundle-size warning remain. Real operator sign-in against a deployed Keycloak realm, native model inference, and production monitoring remain release-candidate checks. Green CI verifies the recorded configuration and test scope.

See the [dependency review](DEPENDENCY_REVIEW.md) for the open PR checks and dependency maintenance decisions following this run.
