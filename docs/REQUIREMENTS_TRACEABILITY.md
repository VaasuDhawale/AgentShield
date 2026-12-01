# Requirements Traceability Matrix & Acceptance Criteria — AgentShield

This document establishes the functional, security, and operational acceptance criteria for **AgentShield**, linking requirements directly to architectural components and verification methods.

---

## 1. Requirements Traceability Matrix (RTM)

| Req ID | Requirement Description | Architecture Component | Standard / Baseline | Verification Method |
|---|---|---|---|---|
| **REQ-01** | Zero-Trust Modular Monolith Architecture | Core Monolith (API, Worker, Executor) | Clean Architecture, SOLID | Static analysis, code structure review |
| **REQ-02** | Fail-Closed Default on Component Failure | Gateway Interceptors, Policy Engine | OWASP ASVS V1, R-05 | Fault-injection unit & integration tests |
| **REQ-03** | Multi-Tier Prompt Injection Detection | `security/injection/`, Prompt Guard | OWASP LLM01 | Adversarial benchmark test suite |
| **REQ-04** | Real-Time PII & Secret Redaction | `security/dlp/`, Presidio Engine | OWASP LLM02, R-07 | Synthetic PII evaluation datasets |
| **REQ-05** | Strict JSON Schema MCP Parameter Validation | `integrations/mcp/`, `execution/` | OWASP LLM05, API3 | Schema fuzzing and boundary unit tests |
| **REQ-06** | Granular RBAC & ABAC Tool Authorization | `security/policies/`, Policy Engine | OWASP ASVS V4, R-06 | Multi-role authorization test matrix |
| **REQ-07** | Human-in-the-Loop (HITL) Approval Flow | `security/approvals/`, Console UI | R-05, R-06 | Async state machine integration test |
| **REQ-08** | SSRF & Egress Tool Filtering | `security/egress/` | OWASP API6, ASVS V5 | Localhost and private IP egress test |
| **REQ-09** | Multi-Tenant Data Isolation with RLS | `repositories/`, PostgreSQL RLS | OWASP ASVS V4, API1 | Cross-tenant access penetration test |
| **REQ-10** | Cryptographic Tamper-Evident Audit Trail | `monitoring/`, Audit Service | OWASP ASVS V7, NIST SSDF | Hash-chain integrity verification test |
| **REQ-11** | High-Density SOC Dashboard Console | Frontend (React, Radix, ECharts) | SentinelX SOC Aesthetic, WCAG 2.1 AA | UI component testing & accessibility audit |
| **REQ-12** | OpenTelemetry & Prometheus Metrics | `monitoring/`, Prometheus Exporter | Observability Standards | Metric endpoint validation |

---

## 2. Phase 2 Detailed Acceptance Criteria

### AC-01: Modular Monolith Design & Packaging
- **Criteria**: The codebase must be structured into cleanly separated directories (`backend/`, `frontend/`, `sdk/`, `evaluation/`, `examples/`, `infrastructure/`, `scripts/`, `docs/`) without cross-boundary circular imports.
- **Verification**: Directory tree inspection and automated import linters.

### AC-02: Zero-Hardcoded Secrets Standard
- **Criteria**: No passwords, API keys, JWT secrets, or connection strings may exist in configuration files, Dockerfiles, or source code. All secrets must resolve via environment variables.
- **Verification**: Gitleaks / TruffleHog automated secret scanning.

### AC-03: Deterministic & Pinned Dependencies
- **Criteria**: Both `backend/pyproject.toml` and `frontend/package.json` must specify explicit, compatible, pinned dependency versions complying with Rule R-13.
- **Verification**: Dependency manifest verification.

### AC-04: Non-Root Secure Container Configuration
- **Criteria**: Backend and frontend Dockerfiles must implement multi-stage builds, drop privileges to an unprivileged non-root user (`agentshield`), and expose minimal attack surface.
- **Verification**: Dockerfile linter (Hadolint) and image security scan.

### AC-05: STRIDE Threat Model & Residual Risk Coverage
- **Criteria**: Threat model document must cover all 11 mandatory threat scenarios: prompt injection, tool poisoning, data leakage, privilege escalation, SSRF, cross-tenant access, approval replay, credential theft, audit tampering, supply-chain attacks, and service outages, with acknowledged residual risks.
- **Verification**: Peer review against `docs/THREAT_MODEL.md`.
