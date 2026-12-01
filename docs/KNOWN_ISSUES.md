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
| **ISS-005** | DLP / Dependencies | Low | The verification host lacks `presidio-analyzer`, `presidio-anonymizer`, `spacy`, and `regex`. The DLP engine exercised here uses built-in recognizers, which omit NLP-based PII and non-US IDs. | Built-in recognizers cover structured PII, financial checksums, and supported secret formats. NLP support requires a configured and verified recognizer integration. | Open |
| **ISS-006** | Frontend verification | Medium | The workspace lacks frontend dependencies and an npm lockfile. Type checking, linting, the production build, and local browser acceptance are pending. | Install the pinned dependencies after R-17 approval and resume the Phase 12 checkpoint. | Open |
| **ISS-007** | Frontend API coverage | Medium | Full topology edges, assessment-to-execution links for historical risk rows, and tenant-visible signed checkpoint status remain unavailable. | Use the recorded association and read limits in the Phase 13 contract notes. | Open |
| **ISS-008** | Local stack verification | Medium | The host has no Docker or PostgreSQL executable and WSL has no installed runtime. Phase 13 PostgreSQL migration, real Keycloak login, and browser acceptance remain unverified. | Use a host with the required services and approved runtime setup. | Open |

---

## Technical Debt Tracker

- [ ] **TD-01**: Benchmark CPU vs. GPU throughput for local Presidio and Prompt Guard execution during Phase 5.
- [ ] **TD-02**: Establish cryptographic hash chaining verification mechanism for PostgreSQL audit log tables during Phase 7.
- [ ] **TD-03**: Create automated synthetic red-team evaluation suite for testing prompt injection bypasses.
