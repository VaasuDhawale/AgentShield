# Project Progress Tracking — AgentShield

This document tracks completed, active, and planned engineering work across all phases of the **AgentShield** platform.

---

## Status Summary

- Phase 19 CI/CD remediation is verified on `main` at `66ed76e`. The hosted run finished with 12 passing jobs and two conditional skips. [GitHub Actions run](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445)
- Phase 20 assessed all 17 open Dependabot PRs and one closed PR. Six are candidates after verification. GitHub's PR dependency-review gate and compatible monitoring patches need follow-up before accepting updates. [Dependency review](DEPENDENCY_REVIEW.md)
- Continue release-candidate verification for real operator sign-in, native inference, and deployment-specific monitoring. [Release checklist](RELEASE_CHECKLIST.md)

---

## Phase Breakdown

Earlier entries retain the verification limits recorded at the time of each phase.

### [x] Phase 1: Project Initiation, Governance & Directives
- [x] Establish permanent engineering directives (`AGENTS.md`).
- [x] Define platform technical context and architecture baseline (`docs/PROJECT_CONTEXT.md`).
- [x] Initialize decision record tracking (`docs/DECISIONS.md`).
- [x] Establish security requirements checklist mapped to OWASP and NIST (`docs/SECURITY_CHECKLIST.md`).
- [x] Initialize technical debt and defect tracking (`docs/KNOWN_ISSUES.md`).
- [x] Configure roadmap and milestone tracker (`docs/PROGRESS.md`).

---

### [x] Phase 2: Architecture & Repository Organization
- [x] Design Modular Monolith architecture with API, Worker, and Protected Executor execution profiles (`docs/ARCHITECTURE.md`).
- [x] Define Control Plane vs. Runtime Enforcement Plane boundaries.
- [x] Define Trust Boundaries and multi-tier security enclaves.
- [x] Specify Authentication and Authorization flows (Keycloak OIDC, JWT, API keys).
- [x] Define Multi-Tenant Data Isolation model (PostgreSQL Row-Level Security, Redis namespacing).
- [x] Model Prompt and Response Inspection Pipeline with Mermaid flow diagrams.
- [x] Model MCP Tool Execution Lifecycle and Human Approval (HITL) state machine with sequence diagrams.
- [x] Formulate comprehensive STRIDE threat model covering 11 core attack scenarios (`docs/THREAT_MODEL.md`).
- [x] Establish Requirements Traceability Matrix and Acceptance Criteria (`docs/REQUIREMENTS_TRACEABILITY.md`).
- [x] Scaffold complete repository structure and non-root Docker configurations.

---

### [x] Phase 3: Functional Backend Foundation & Normalized Schemas
- [x] Implement FastAPI application factory (`create_app`) with lifespan management (`backend/app/main.py`).
- [x] Configure Pydantic Settings with strict validation and fail-closed checks against insecure production defaults (`backend/app/core/config.py`).
- [x] Implement Async SQLAlchemy 2.0 connection engine with connection pooling and RLS session hooks (`backend/app/core/database.py`).
- [x] Implement Redis connection manager with health probes and graceful pool shutdown (`backend/app/core/redis.py`).
- [x] Implement structured JSON logging with automated redaction of sensitive credentials (`backend/app/core/logging.py`).
- [x] Implement centralized exception hierarchy with RFC 7807 problem details error responses (`backend/app/core/exceptions.py`).
- [x] Implement Request Correlation ID middleware (`X-Request-ID`, `X-Correlation-ID`) and security headers (`backend/app/core/middleware.py`).
- [x] Implement health check endpoints (`GET /health/live`, `GET /health/ready`) and versioned system status (`GET /v1/system/status`).
- [x] Design normalized schemas for 20 entities with UUIDv4 primary keys and UTC timestamps.
- [x] Implement PostgreSQL Row-Level Security (RLS) policies and dual-role architecture (`agentshield_migrator` vs. `agentshield_app` `NOBYPASSRLS`).
- [x] Restrict Docker Compose network exposure: internalize PostgreSQL and Redis ports without public host exposure.

---

### [x] Phase 4: Enterprise Authentication & Authorization (AuthN/AuthZ)
- [x] Integrate Keycloak OIDC client with Authorization Code Flow and PKCE (`S256`) (`app/auth/oidc.py`, `app/auth/pkce.py`).
- [x] Implement same-origin Backend-for-Frontend (BFF) session architecture using secure HttpOnly, SameSite cookies (`app/auth/session.py`).
- [x] Enforce CSRF protection (`X-CSRF-Token`) on all cookie-authenticated mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`).
- [x] Build strict JWT validation engine: verifies RS256/ES256/HS256 signatures, issuer, audience, exp, nbf, and strictly forbids `none` or algorithm confusion (`app/auth/jwt.py`).
- [x] Enforce zero-trust tenant validation: never trusts client-supplied tenant IDs or roles; always validates against database membership records (`app/auth/dependencies.py`).
- [x] Codify 7 canonical human roles: `Tenant Admin`, `Security Analyst`, `Policy Admin`, `Approver`, `Auditor`, `Viewer`, `Restricted Platform Admin` (`app/auth/roles.py`).
- [x] Decouple human administrative roles from machine agent capability scopes (`tools:execute`, `prompts:intercept`, `mcp:proxy`).
- [x] Implement AES-256-GCM authenticated credential encryption for retrievable integration credentials (`app/auth/crypto.py`).
- [x] Implement scoped agent service credentials (`ash_live_...` with indexed prefix and SHA-256 hashed secret) supporting creation, rotation, and revocation (`app/api/v1/agent_credentials.py`).
- [x] Implement sliding-window rate limiting backed by Redis with resilient in-memory fallback (`app/auth/rate_limiter.py`).
- [x] Implement complete API routers for authentication, user profiles, tenant switching, memberships, roles, and agent credentials.
- [x] Configure Keycloak realm export (`infrastructure/keycloak/agentshield-realm.json`) with MFA, PKCE, and role definitions.
- [x] Authored comprehensive automated test suite covering expired/forged tokens, cross-tenant access rejection, privilege escalation prevention, CSRF validation, and agent credential revocation (35 tests passing).

---

### [x] Phase 5: AI Security & Guardrails Engine — **COMPLETE**
- [x] Added ML classifier settings to `Settings` class: `ML_CLASSIFIER_MODEL_ID`, `ML_CLASSIFIER_REVISION`, `ML_INFERENCE_TIMEOUT_MS`, `ML_INFERENCE_MAX_CONCURRENCY`, `MODEL_CACHE_DIR`, `ML_MAX_INPUT_CHARS` (`backend/app/core/config.py`).
- [x] Created `__init__.py` files for all security sub-packages: `app/security/`, `app/security/injection/`, `app/security/jailbreak/`, `app/security/risk/`.
- [x] Built ONNX singleton ML classifier (`backend/app/security/ml_classifier.py`):
  - Model: `protectai/deberta-v3-base-prompt-injection-v2` (MIT license, labels: 0=SAFE, 1=INJECTION).
  - Downloads via `huggingface_hub.hf_hub_download`; cached to `MODEL_CACHE_DIR`; loaded once at startup.
  - CPU inference via `onnxruntime`; `tokenizers` fast tokenizer; no `torch`/`transformers` dependency.
  - `asyncio.Semaphore` concurrency limit; hard per-chunk timeout via `asyncio.wait_for`.
  - Fail-closed: ML errors are never interpreted as safe; `ml_available=False` triggers `DEGRADED_ML_UNAVAILABLE` status.
- [x] Built deterministic rule engine (`backend/app/security/injection/rules.py`):
  - 12 rules covering: direct injection (EN/ES/FR/DE), instruction hierarchy manipulation, memory poisoning, tool misuse (SSRF/SQL/exfiltration), indirect injection markers.
  - Returns plain dicts decoupled from Pydantic schema.
- [x] Built jailbreak/role-impersonation/extraction detector (`backend/app/security/jailbreak/detector.py`):
  - 6 rules covering jailbreak personas, role impersonation (vendor identity claims), system prompt extraction.
- [x] Built Unicode normalizer and Base64 extractor (`backend/app/security/injection/normalizer.py`):
  - NFKC normalization, bidi/zero-width char detection and stripping, bounded Base64 extraction (5 blocks, 4 KB each).
- [x] Built token-aware overlapping text chunker (`backend/app/security/injection/chunker.py`): fail-closed on chunk limit exceeded.
- [x] Built master detection pipeline (`backend/app/security/pipeline.py`):
  - 10-stage pipeline: input validation → normalize → chunk → deterministic rules → jailbreak rules → ML classification → extracted payload re-analysis → evidence deduplication → severity → disposition.
  - Never raises for internal errors — returns `ERROR_FAIL_CLOSED` disposition instead.
  - ML error → `DEGRADED_ML_UNAVAILABLE` status; deterministic rules continue to drive result.
- [x] Updated Pydantic schemas (`backend/app/schemas/security.py`): `ThreatCategory` (10 categories), `ScanSeverity`, `DetectorStatus`, `ScanDisposition`, `EvidenceItem`, `SecurityScanRequest`, `SecurityScanResponse`, `PaginatedScanList`.
- [x] Implemented security API routes (`backend/app/api/v1/security.py`):
  - `POST /api/v1/security/scan` — authenticated; runs pipeline; persists to `security_scans`.
  - `GET /api/v1/security/scans` — `threats:read` required; paginated + filterable by disposition/severity.
  - `GET /api/v1/security/scans/{id}` — `threats:read` required; strict tenant isolation.
- [x] Registered security router in `backend/app/api/v1/router.py`.
- [x] Created labeled evaluation datasets (R-10 compliant):
  - `evaluation/datasets/FIXTURE_benign_samples.jsonl` — 20 benign examples (EN/ES/FR/DE).
  - `evaluation/datasets/FIXTURE_adversarial_samples.jsonl` — 25 adversarial samples covering all 10 threat categories, multilingual.
- [x] Authored Phase 5 test suite (`backend/tests/test_security_pipeline.py`) — **56 tests, all passing**:
  - Normalizer (7): NFKC, bidi/zero-width flagging, Base64 extraction, null byte rejection, oversized rejection.
  - Chunker (5): single chunk, empty, multi-chunk, fail-closed overflow, sequential indices.
  - Deterministic rules (12): benign clean, EN/ES/FR/DE injection, hierarchy, memory poisoning, SSRF, SQL, indirect doc, structure validation, fragment bounds.
  - Jailbreak detector (5): benign clean, jailbreak, extraction, role impersonation, structure validation.
  - Pipeline integration (15): benign, injection (EN/ES/FR/DE), jailbreak, extraction, indirect doc, SSRF, SQL, Base64, bidi obfuscation, input validation, ML degraded fallback, memory poisoning, response field completeness.
  - Schema validation (4): null byte rejection, valid request, enum coverage, evidence fragment bounds.
  - DB model (2): `security_scans` table in metadata, required columns present.
  - Evaluation datasets (4): benign/adversarial load & label, multilingual coverage (ES/FR/DE both datasets).
- [x] **Full test suite: 91/91 passed** (35 baseline Phase 1-4 + 56 new Phase 5).

**Remaining blocker — ONNX model download (non-blocking for deterministic path):**
- `protectai/deberta-v3-base-prompt-injection-v2` model files are not downloaded to `./model_cache/` because outbound network access is restricted in the development sandbox.
- The classifier runs in `DEGRADED_ML_UNAVAILABLE` mode (deterministic rules only) until a network-connected environment downloads the model at startup via `initialize_classifier()`.
- This is **expected fail-safe behavior** per R-05; it does not affect the deterministic detection path or any tests.
- To activate full ML inference: run `python -c "from app.security.ml_classifier import initialize_classifier; initialize_classifier()"` in an environment with HuggingFace Hub access.

---

### [ ] Phase 6 (DLP) — Built-in path verified, PostgreSQL and telemetry verification pending

- [x] DLP schemas, `DLPEvent` and `DLPPolicy` models, and migration `0004_dlp_events_and_policies.py` with PostgreSQL RLS policies are present. ORM imports and mapper configuration passed. `DLPEvent.event_metadata` maps to the existing PostgreSQL `metadata JSONB` column, and the API finding field remains `metadata`. The compiled ORM DDL matches the migration's column name and type.
- [x] Built-in recognizers cover email, phone, US SSN, Luhn-validated cards, mod-97 IBANs, AWS keys, GitHub tokens, PEM private keys, database credentials, connection strings, authorization headers, API keys, and generic secrets. The engine resolves overlaps, classifies findings, generates redacted previews, and uses tenant-scoped HMAC-SHA-256. Newly generated fingerprints differ from legacy fingerprints for the same value.
- [x] Exercised `ALLOW`, `REDACT`, `TOKENIZE`, `REQUIRE_APPROVAL`, and `BLOCK` with synthetic inputs. Streaming inspection holds incomplete responses until `flush()` and blocks the stream if the 50,000-character buffer limit is exceeded or inspection fails.
- [x] Application lifespan startup and shutdown passed in test mode. Verified `POST /v1/dlp/scan`, `POST /v1/dlp/redact`, and `GET /v1/dlp/events`, including authentication, CSRF protection for session writes, `threats:read` for event reads, and tenant isolation with the SQLite test backend.
- [x] Recognizer errors and simulated timeouts failed closed. Redaction withheld content on inspection error, and a failed event write returned 503 with rollback. Synthetic raw values were absent from captured application logs, persisted event diagnostics, and tested API error, denial, and sanitized success responses.
- [x] **Test results** on Python 3.14.5. Phase 6 had 32 passed, 0 failed, and 0 skipped. The full backend suite had 136 passed, 0 failed, and 0 skipped, including the Phase 1–5 regression tests. Both runs emitted one existing Starlette HTTP 422 constant deprecation warning. Coverage tooling was unavailable.
- [ ] **Outstanding verification**. Alembic and PostgreSQL drivers were unavailable, so the applied revision and live RLS enforcement could not be verified. No migration was run. External telemetry export was also unverified.
- **Detector limitations**. `presidio-analyzer`, `presidio-anonymizer`, `spacy`, and `regex` were absent, and `presidio_available` reported `False`. The built-in scan path lacks NLP-based names, addresses, dates of birth, and non-US ID recognition. It scans the supplied representation without decoding Base64 or URL encoding. Format and checksum matches can include synthetic or coincidental values, and contextual key detection can miss unsupported formats. `TOKENIZE` produces placeholders, with no recovery store verified.

---

### [ ] Phase 7: Explainable Risk & Declarative Policy Engine — PostgreSQL verification pending

- [x] Risk scoring covers eight signals on a 0–100 scale. The default bands are LOW below 35, MEDIUM from 35, HIGH from 65, and CRITICAL from 85. These are initial heuristics. `RISK_WEIGHTS` and `RISK_THRESHOLDS` accept JSON objects in environment configuration. Hard violations deny regardless of the score. Results include signal contributions, reasons, detector availability, and policy version. The evaluator marks signals absent from runtime or simulation inputs as unavailable.
- [x] Typed declarative rules enforce mandatory deny, explicit deny, capability checks, approval, explicit allow, and default deny in order. Tenant rules can target agents or tools and constrain classification, destination, UTC hours, or request budget. Budgets count tenant requests in the rolling minute, including the proposed request. Destination rules match parsed hosts or HTTP(S) origins. `POLICY_EMERGENCY_LOCKDOWN=true` blocks all evaluated actions regardless of approval.
- [x] Policy versions preserve their definitions across activation and rollback. Publish requires explicit permission, and a rejected create-and-activate operation rolls back the draft. Cache reuse requires a matching active snapshot from the database. Migration `0007` adds a PostgreSQL uniqueness constraint for active versions and a trigger to protect version definitions.
- [x] Verified `GET/POST /api/v1/policies`, `POST /api/v1/policies/{id}/activate`, `POST /api/v1/policies/simulate`, and `GET /api/v1/risk/events`. Existing `/v1` paths remain available. Simulation returns risk, policy, and combined decisions. Risk events expose the stored explanation.
- [x] Phase 7 tests had 18 passed, 0 failed, and 0 skipped. The full backend suite had 141 passed, 0 failed, and 0 skipped, with one existing Starlette deprecation warning.
- [ ] PostgreSQL migration execution, row-lock concurrency, and RLS behavior remain unverified. Static checks found seven connected revisions and compiled the partial unique index for PostgreSQL. This host lacks Alembic and the PostgreSQL driver.

---

### [ ] Phase 8: Human-in-the-Loop Approval and Runtime Enforcement

- [x] Agent execution routes require a scoped agent credential, with `X-Tenant-ID` selecting the PostgreSQL RLS partition. The runtime validates tool arguments against a local JSON Schema and evaluates DLP, risk, and the active policy before authorizing an action or creating an approval. PostgreSQL mutation paths recheck agent authority, tool version, input schema, classification, destination, policy, and current approver eligibility before dispatch.
- [x] Approval decisions bind the exact action, agent credential, tenant, tool version, policy version, destination, execution, expiry, and nonce using canonical JSON and SHA-256. Active reviewers are distinct from the requester. Configured dual approval requires two distinct reviewers. Expiry is enforced on review or dispatch and materialized when the queue or event stream is read. Emergency cancellation blocks an unconsumed approval. Exact action payloads and reviewer previews are encrypted at rest.
- [x] Verified the `/api/v1/executions` evaluate and execute routes and the `/api/v1/approvals` list, approve, reject, and cancel routes. The tenant-scoped `/api/v1/approvals/events` SSE feed polls committed outbox rows each second and supports `Last-Event-ID`. The feed carries event metadata and excludes action contents.
- [x] An idempotency key is bound to the authenticated requester and exact evaluation request. The approval consumption, `RUNNING` claim, and audit evidence commit before dispatch. Only a trusted adapter registered for the specific tool ID and version can run. Output inspection precedes result persistence or release. Audit evidence records the approval and execution transitions with chained signatures.
- [x] Phase 8 tests had 13 passed, 0 failed, and 0 skipped. The full backend suite had 154 passed, 0 failed, and 0 skipped, with one existing Starlette deprecation warning. Tests used isolated SQLite connections for concurrent review and dispatch and in-process adapters for effect counting.
- [ ] Verify migration `0008`, PostgreSQL RLS, and concurrent approval and execution claims on PostgreSQL. Alembic and the PostgreSQL driver were unavailable on the verification host. Existing actions without a protected payload require reevaluation.
- **External effect limits.** The adapter receives the execution ID as a stable downstream idempotency key. A provider can still apply an effect before a timeout, crash, or completion-write failure. The execution may remain `RUNNING` or `FAILED`, and the service will not dispatch the same execution again. If the provider cannot deduplicate, reconcile its state before evaluating a replacement action. Output inspection can withhold a result after the adapter has already run.

---

### [ ] Phase 9: Secure MCP Gateway

- [x] Implemented a tenant registry with distinct approval, discovery, reviewed and retained tool versions, per-tool grants, risk classification, credential rotation and revocation, health status, and execution history.
- [x] Connected managed tools to Phase 8 for DLP, current policy, exact-action human approval, and audit evidence. Gateway requests use an endpoint-specific encrypted bearer credential and an origin-restricted, TLS-verified, DNS-pinned transport.
- [x] Added local tests for DNS and peer checks, redirects, response limits, registry approval, review versions, credential protection, and capability denial.
- [x] The focused gateway suite had 6 passed and 1 skipped. The full backend suite had 160 passed, 0 failed, and 1 skipped, with one existing Starlette deprecation warning. Both skips refer to the same SDK-dependent demonstration.
- [ ] Run the official SDK loopback demonstration against synthetic tickets and the fixed test receiver. The SDK was absent from the verification host. Verified the supported protocol list against the tagged official SDK source. [Official Python SDK 1.30.0](https://github.com/modelcontextprotocol/python-sdk/tree/v1.30.0)
- [ ] Verify migration `0009` and RLS under the PostgreSQL application role. Alembic and the PostgreSQL driver remain unavailable on the verification host.

---

### [ ] Phase 7: Telemetry, Observability & Tamper-Evident Audit
- [ ] Configure OpenTelemetry instrumentation across FastAPI routes, database queries, and AI pipeline stages.
- [ ] Implement Prometheus metrics exporter (alert counts, latency distributions, classifier confidence).
- [ ] Design tamper-evident audit logging engine (cryptographic hash chaining on audit entries).
- [ ] Build structured JSON log formatter with automatic redaction of sensitive tokens.

---

### [ ] Phase 8: Backend API Endpoints & Gateway Routing
- [ ] Implement REST endpoints for Agent Management, Policy Administration, and HITL Queue.
- [ ] Implement WebSocket server for real-time alert streaming and HITL state synchronization.
- [ ] Implement Agent Interception Gateway API (`/v1/intercept/prompt`, `/v1/intercept/tool`).
- [ ] Enforce strict OpenAPI documentation generation and request/response validation.
- [ ] Comprehensive test suite covering all API routes and error conditions.

---

### [ ] Phase 9: Frontend Architecture & SOC Dashboard UI
- [ ] Set up layout skeleton with SentinelX-inspired high-density SOC theme.
- [ ] Implement Real-Time Threat Stream with live WebSocket updates and soundless visual alerts.
- [ ] Build Agent Topology Map using interactive Apache ECharts graph visualization.
- [ ] Create HITL Interception Queue with one-click Approve / Deny and parameter inspection.
- [ ] Build Policy Studio with rule editor, schema validation, and dry-run evaluator.
- [ ] Develop Audit Log Explorer with filterable multi-column search and export capabilities.

---

### [ ] Phase 10: Multi-Agent and Multi-LLM Support

- [x] Implemented typed adapters for Ollama, OpenAI-compatible APIs, OpenAI, Gemini, and Anthropic. Model assignments use explicit origin allowlists, scoped credentials, request and token reservations, and policy enforcement. External profiles require independent approval. Sensitive input is withheld from external providers.
- [x] Added agent registration, model assignment, capability management, status and heartbeat, risk profiles, execution history, request budgets, and suspension. Existing scoped keys support revocation. Delegation stores parent and child runs, limits scopes and capabilities through live grants, checks depth and repeated agents, and inspects and encrypts inter-agent messages.
- [x] Added the Python SDK package and Research, Customer Support, and Operations examples. All three completed synthetic tool workflows through the gateway using `--tools-only`. Integration tests exercised the Ollama HTTP contract with an isolated local fixture, provider response contracts, sensitive egress denial, budgets, delegation isolation, and SDK retries.
- [x] Phase 10 had 10 passed and 0 skipped. The full backend suite had 170 passed, 0 failed, and 1 skipped, with one existing Starlette deprecation warning. The skip is the existing MCP SDK demonstration.
- [ ] Run live Ollama inference with an installed local runtime and model. No Ollama listener responded on the verification host. Commercial endpoints were not called. The SDK wheel build requires the pinned setuptools backend, which was unavailable here.
- [ ] Verify migration `0010` and row-level security on PostgreSQL. Static checks found a single migration head and compiled the PostgreSQL run table. Alembic and the PostgreSQL driver remain unavailable on this host.

---

### [ ] Phase 11: Observability, Security Events, and Audit Evidence

- [x] Implemented per-tenant hash chains, a separate ledger for authentication attempts without a verified tenant, and transactional outbox entries. The verifier checks chain integrity and continuity against externally signed Ed25519 checkpoints.
- [x] Verified the authenticated `/api/v1/events`, `/api/v1/events/stream`, `/api/v1/audit`, and `/api/v1/traces/{id}` routes. Tests cover replay, authorization and revocation, tenant isolation, and browser-visible export pagination.
- [x] Connected authenticated security scans to the event feed and trace lookup. Audit reads disable caching and unexpected API errors carry a server-generated trace ID.
- [x] Added Prometheus metrics, OpenTelemetry spans, and a local Grafana profile. Compose provisions separate PostgreSQL bootstrap, migration, and runtime roles on new volumes. Static checks covered role wiring, monitoring configuration structure, and the migration revision graph through `0011`.
- [x] Full backend run on the available Python 3.14 host returned 179 passed, 2 skipped, and 2 Starlette deprecation warnings. The skips were the MCP SDK loopback demonstration and the OpenTelemetry span check. SQLite supported local audit integration tests.
- [ ] Verify migration `0011`, audit table ownership and permissions, and replay under PostgreSQL row-level security. Run the Docker monitoring profile and verify OTLP delivery. Docker, Alembic, asyncpg, and the OpenTelemetry SDK and exporter were unavailable on this host.

---

### [ ] Phase 12: AgentShield Security Console

- [x] Reviewed the primary SentinelX image and adapted its visual direction to original AgentShield branding and grouped console navigation.
- [x] Implemented React workspaces for security overview, live events, investigations, agents, topology, execution history, playground, DLP, approvals, policies, MCP, audit, analytics, health, incidents, integrations, users, settings, and sign-in.
- [x] Added frontend HTTP security tests. Reviewed frontend request routes against the local FastAPI OpenAPI schema and checked the dark and light theme colors for text contrast.
- [ ] Generate the dependency lockfile, run the project TypeScript and ESLint checks, build production assets, and verify the live application at all requested sizes with a configured Keycloak session and gateway. See [the Phase 12 checkpoint](design/PHASE_12_PROGRESS.md).

---

### [ ] Phase 13: Frontend and backend integration

- [x] Generated TypeScript contracts from the FastAPI OpenAPI document. Connected console requests through a single credentialed transport and tenant-scoped query cache with controlled read retries and mutation invalidation.
- [x] Bound Keycloak sign-in to single-use server state and verified identity. Connected database-backed dashboard aggregates, incident operations, user role management, direct detail reads, and authorized event replay.
- [x] Verified 183 backend passes and six frontend HTTP passes. Two backend tests skipped because the MCP and OpenTelemetry packages were absent. The generated API contracts and central client passed strict TypeScript checking.
- [ ] Approve and run dependency installation, migration `0012`, and the complete disposable local stack to verify PostgreSQL, Keycloak, the production bundle, and Playwright acceptance. See [Phase 13 integration](INTEGRATION.md).

---

### [ ] End-to-End System Testing, Hardening & Verification
- [ ] Execute automated end-to-end integration tests mimicking autonomous agent workflows.
- [ ] Run automated vulnerability scans (Bandit for Python, npm audit / Trivy for frontend).
- [ ] Validate fail-closed behavior under simulated infrastructure failure (DB down, Redis down, AI model timeout).
- [ ] Verify complete compliance against `docs/SECURITY_CHECKLIST.md`.

---

### [x] Phase 19 — CI/CD failure remediation

- [x] Backend quality. Resolved 181 Ruff diagnostics and 428 mypy errors. Strict mypy, Ruff, Bandit, the backend suite, and the OpenAPI contract comparison passed.
- [x] Docker Compose and recovery. Corrected Keycloak's PKCE attribute and accepted the worker's bounded database connection pool. The isolated stack started, applied PostgreSQL migrations, and passed the backup and restore drill.
- [x] Container scanning. Gave Trivy a writable cache, updated platform packages, and confined pip to the build stage. All four image builds produced CycloneDX SBOMs and passed the HIGH and CRITICAL gate.
- [x] Secret scanning. Reviewed the five historical fixture and placeholder matches and confirmed exact commit, file, rule, and line fingerprints. The full history scan passed.
- [x] Release verification. Confirmed `66ed76e` is the current `main` commit and recorded the latest job outcomes and local evidence. [CI remediation report](CI_REMEDIATION_REPORT.md)

---

### [x] Phase 20 — Dependabot and dependency management review

- [x] Reviewed the exact versions, diffs, hosted jobs and upstream release information for 17 open Dependabot PRs and one closed PR. Recorded individual compatibility, security and verification requirements.
- [x] Validated the local Dependabot policy with weekly schedules, version-update grouping, and individual reviews for coupled packages and image updates. Published package audits reported zero known matches in the checked locks and 22 exact PR versions.
- [ ] Check GitHub dependency graph and alert settings. Resolve the PR-only dependency-review HTTP 403 and confirm the existing high-severity gate on a fresh run.
- [ ] Verify a compatible Grafana 12.4 security patch and the optional monitoring images. Request approved Dependabot rebases for the six candidates and validate each refreshed PR before proposing a merge. [Dependency review and checkpoints](DEPENDENCY_REVIEW.md)
