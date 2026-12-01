# Known Issues, Technical Debt & Defect Log — AgentShield

This document tracks known issues, technical debt, and unresolved architectural challenges within the **AgentShield** platform.

---

## Issue Registry

| ID | Category | Severity | Description | Mitigation / Next Steps | Status |
|---|---|---|---|---|---|
| **ISS-001** | Architecture | Low | Repository layout and manifests initialized. | Completed in Phase 2. | Closed |
| **ISS-002** | AI / Latency | Medium | Transformer-based prompt injection models (e.g., Prompt Guard) can introduce 100-300ms latency on CPU-only environments. | Plan ONNX runtime optimization, model quantization (INT8), and aggressive caching of common prompt fingerprints in Redis. | Open |
| **ISS-003** | Integration | Medium | Model Context Protocol (MCP) specification is actively evolving. | Abstract MCP transport interactions behind an adapter interface (`integrations/mcp/`) to prevent breaking changes from cascading. | Open |
| **ISS-004** | Security | Low | Application database role requires `init-db.sql` provisioning on fresh PostgreSQL instances. | Script provided in `infrastructure/docker/init-db.sql` mounted automatically in `docker-compose.yml`. | Closed |
| **ISS-005** | DLP coverage | Low | Built-in recognizers were verified for supported structured data. NLP recognizers and broader identifier coverage need separate validation. | Validate the configured recognizer integration and supported languages before making broader coverage claims. | Open |
| **ISS-006** | Frontend verification | Medium | Frontend lockfile and verification previously pending. | Locked npm install, ESLint, strict TypeScript, production build, Node and Vitest suites, and Playwright passed in the hosted Phase 19 run. [Frontend results](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/job/142867268587) | Closed |
| **ISS-007** | Frontend API coverage | Medium | Full topology edges, assessment-to-execution links for historical risk rows, and tenant-visible signed checkpoint status remain unavailable. | Use the recorded association and read limits in the Phase 13 contract notes. | Open |
| **ISS-008** | Local stack verification | Medium | The Windows workspace lacks a Docker engine. Hosted CI verifies database migrations, PostgreSQL and Redis isolation, Keycloak realm readiness, container startup, and recovery. A real operator browser sign-in against the deployed Keycloak instance still needs validation. | Use an approved isolated Docker environment for end-to-end operator sign-in. The browser suite exercises the local identity fixture. [Compose and recovery results](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/job/142867267831) | Open |
| **ISS-009** | Backend CI quality | High | Whole-app quality checks reported 181 Ruff and 428 mypy errors. | Ruff, strict mypy, and Bandit passed on `66ed76e`. [Backend quality results](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/job/142867268437) | Closed |
| **ISS-010** | Compose startup | High | The Keycloak realm used an unsupported PKCE field and the worker's configured pool was below the prior minimum. | Validated S256 realm attributes and the worker pool regression. The isolated stack and restore drill passed. [Compose and recovery results](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/job/142867267831) | Closed |
| **ISS-011** | Container scan | High | Trivy cache permissions blocked scans. Remediation then surfaced base image advisories and build-stage pip metadata. | The runner-owned cache, platform updates, and build-only pip stages passed all four image gates. [CI remediation report](CI_REMEDIATION_REPORT.md#container-security) | Closed |
| **ISS-012** | Secret scan | Medium | Five historical matches came from synthetic fixtures and a rejected placeholder. | Kept history scanning active and allowed only those reviewed fingerprints. [Secret-scan results](https://github.com/VaasuDhawale/AgentShield/actions/runs/46710202445/job/142867268555) | Closed |
| **ISS-013** | Dependency review | High | GitHub's dependency-review action returned HTTP 403 on Dependabot PRs. The passing main run skipped this PR-only job. | Verify the dependency graph, alerts, and security update settings, then confirm a fresh PR passes dependency review with the existing HIGH threshold. [Dependency review evidence](DEPENDENCY_REVIEW.md#ci-evidence) | Open |
| **ISS-014** | Optional monitoring images | Medium | Grafana 12.4.3 and Collector 0.149.0 predate fixes for integrations absent from the checked-in profile. Prometheus 3.5 is past vendor support. | Verify patched Grafana and Collector digests and a supported Prometheus release in isolation. Scan the optional images and verify live monitoring before release. [Advisory evidence](DEPENDENCY_REVIEW.md#advisory-checks) | Open |

---

## Technical Debt Tracker

- [ ] **TD-01**: Benchmark CPU vs. GPU throughput for local Presidio and Prompt Guard execution during Phase 5.
- [ ] **TD-02**: Establish cryptographic hash chaining verification mechanism for PostgreSQL audit log tables during Phase 7.
- [ ] **TD-03**: Create automated synthetic red-team evaluation suite for testing prompt injection bypasses.
