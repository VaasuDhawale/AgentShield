# Project Context — AgentShield

**AgentShield** is an enterprise-oriented security, monitoring, and governance platform that inspects, authorizes, and governs AI agent interactions, tool calls, and model pipelines in real time.

---

## 1. Executive Summary & Objective

Modern enterprise architectures increasingly deploy autonomous and semi-autonomous AI agents (powered by LLMs, MCP servers, and custom tool integrations). These agents possess agency: the ability to read internal data stores, invoke external APIs, execute shell commands, and generate code.

Without continuous guardrails, AI agents introduce critical attack vectors:
- **Indirect & Direct Prompt Injections**: Adversaries manipulate model execution paths via malicious input data or untrusted retrieval sources.
- **Unauthorized Tool Invocation & Privilege Escalation**: Agents execute dangerous or destructive tools without proper contextual authorization.
- **Sensitive Data & PII Exfiltration**: LLMs inadvertently leak secrets, passwords, or customer PII into prompts or logs.
- **Agent Drift & Unbounded Execution Loops**: Agents enter recursive execution loops or hallucinate tool parameters, exhausting quotas and threatening system integrity.

**AgentShield** acts as a Zero-Trust Security Gateway and Governance Control Plane situated between AI Agents, LLM Providers, and Agent Tool Execution Environments (such as MCP servers and APIs).

---

## 2. Target Technical Stack

| Tier / Domain | Technology Choice | Rationale & Purpose |
|---|---|---|
| **Frontend** | React 18+, TypeScript, Vite | High-performance, strictly-typed modern Single Page Application. |
| **Styling & UI** | Tailwind CSS, Radix UI, Motion, Lucide | Accessible, composable primitives; SOC aesthetic with dark-mode focus. |
| **State & Data** | TanStack Query v5 | Efficient server-state synchronization, caching, polling, and optimistic updates. |
| **Visualizations** | Apache ECharts | High-throughput, interactive real-time telemetry, agent call graphs, and alert charts. |
| **Backend Framework** | Python 3.12, FastAPI, Pydantic v2 | High-throughput async ASGI framework with rigorous schema validation. |
| **ORM & Database** | SQLAlchemy 2.0 (async), PostgreSQL 16+ | Robust transactional storage, tamper-evident audit logs, relational agent topology. |
| **Migrations** | Alembic | Version-controlled, deterministic database schema evolution. |
| **Cache & Bus** | Redis 7+ | Real-time event streaming, token bucket rate limiting, session cache. |
| **AI / ML Guardrails** | PyTorch, Hugging Face Transformers, Prompt Guard, Presidio | Multi-stage prompt injection classifier, local tokenizers, and PII anonymization. |
| **AuthN & AuthZ** | Keycloak, OIDC, JWT, RBAC / ABAC | Enterprise single sign-on, cryptographic token verification, fine-grained access control. |
| **Integration Protocols**| Model Context Protocol (MCP) SDK, Ollama, Provider Adapters | Standardized agent-to-tool proxy, local LLM integration, and commercial LLM relays. |
| **Observability** | OpenTelemetry, Prometheus, Grafana | Vendor-neutral telemetry tracing, standard metric collection, operational dashboards. |
| **DevOps & Security** | Docker (multi-stage), GitHub Actions, Trivy, Bandit | Immutable container builds, automated DevSecOps CI/CD pipelines. |

---

## 3. High-Level Architectural Topology

```
+-----------------------------------------------------------------------------------+
|                                  USER / SOC OPERATOR                              |
|                         +-----------------------------------+                     |
|                         |  AgentShield SOC Console (React)  |                     |
|                         +-----------------+-----------------+                     |
+-------------------------------------------|---------------------------------------+
                                            | HTTPS / WSS / OIDC
                                            v
+-----------------------------------------------------------------------------------+
|                                AGENTSHIELD GATEWAY                                |
|                                                                                   |
|  +-----------------------------------------------------------------------------+  |
|  |                           FastAPI Core Gateway API                          |  |
|  |      - JWT / OIDC Authentication      - RBAC / ABAC Policy Engine           |  |
|  |      - Human-in-the-Loop Interceptor  - Rate Limiting (Redis Token Bucket)  |  |
|  +----------------------+---------------------------------+--------------------+  |
|                         |                                 |                       |
|                         v                                 v                       |
|  +-------------------------------+     +---------------------------------------+  |
|  |      AI Guardrail Pipeline    |     |      MCP & Tool Execution Proxy       |  |
|  |  - Prompt Guard Classifier    |     |  - Tool Request Sanitizer             |  |
|  |  - Presidio PII Masking       |     |  - Fail-Closed Policy Enforcement     |  |
|  |  - Secret / Credential Filter |     |  - Schema & Parameter Validator       |  |
|  +-------------------------------+     +---------------------------------------+  |
|                         |                                 |                       |
+-------------------------|---------------------------------|-----------------------+
                          |                                 |
              +-----------+-----------+                     | (Controlled Execution)
              v                       v                     v
    +-------------------+   +--------------------+  +-------------------------------+
    | LLM Providers     |   | Local LLM (Ollama) |  | Agent Tools / MCP Servers     |
    | (OpenAI/Anthropic)|   | Private Models     |  | (Databases, File I/O, APIs)   |
    +-------------------+   +--------------------+  +-------------------------------+
              |                       |                             |
              +-----------------------+-----------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------------------+
|                        STORAGE, AUDIT & OBSERVABILITY                             |
|                                                                                   |
|   +--------------------+   +--------------------+   +--------------------------+  |
|   | PostgreSQL 16+     |   | Redis 7+           |   | OpenTelemetry /          |  |
|   | Audit Logs, State, |   | Realtime Bus,      |   | Prometheus               |  |
|   | Policies, Agents   |   | Cache, Rate Limits |   | Tracing, Metrics, Spans  |  |
|   +--------------------+   +--------------------+   +--------------------------+  |
+-----------------------------------------------------------------------------------+
```

---

## 4. Key Functional Modules

1. **AI Security Pipeline**:
   - Multi-tier prompt inspection (heuristic patterns, Prompt Guard transformer model, semantic drift).
   - Real-time PII detection and redaction using Presidio Analyzer/Anonymizer with zero leak tolerance.
   - Secret/Credential scrubbing for sensitive strings (API keys, private keys, connection strings).

2. **Policy & Tool Governance Engine**:
   - Declarative RBAC and ABAC policy rules defining allowed tools per agent, per role, and per session.
   - Fail-closed execution gate: if rule verification cannot complete, execution is terminated immediately.
   - Human-in-the-Loop (HITL) authorization queue for privileged or destructive operations.

3. **Model Context Protocol (MCP) Security Gateway**:
   - Proxy intercepting MCP requests and responses between agent hosts and MCP servers.
   - Enforces strict input validation on MCP tool parameters against declared JSON schemas.
   - Filters responses to prevent poisoning of agent context windows.

4. **Real-Time SOC Console**:
   - Live stream of intercepted operations, security alerts, and threat classifications.
   - Active Agent Topology graph showing real-time agent connections, tool bindings, and trust boundaries.
   - HITL Action Queue allowing security officers to approve, deny, or modify pending agent executions.
   - Policy configuration studio with live validation and dry-run testing.

5. **Tamper-Evident Audit & Observability**:
   - Cryptographically linked or immutable audit records for every prompt, tool call, policy evaluation, and manual override.
   - Full OpenTelemetry tracing context propagation across every agent-to-tool hop.
   - Prometheus metrics exposing security indicators (blocked prompt rate, injection confidence distribution, HITL response latency).

---

## 5. Security & Compliance Alignment

- **OWASP Top 10 for LLMs (2025/2026)**:
  - LLM01: Prompt Injection (Prompt Guard & input sanitization)
  - LLM02: Sensitive Information Disclosure (Presidio & token redaction)
  - LLM06: Excessive Agency (Strict tool whitelisting and HITL approval)
  - LLM07: System Prompt Leakage (Output filtering and system prompt protection)
  - LLM08: Vector and Embedding Weaknesses (Secure grounding and sanitization)
- **OWASP API Security Top 10**:
  - API1: Broken Object Level Authorization
  - API2: Broken Authentication
  - API3: Broken Object Property Level Authorization
  - API4: Unrestricted Resource Consumption (Redis token-bucket rate limiting)
- **NIST SSDF (Secure Software Development Framework)**:
  - Secure defaults, automated dependency scanning, supply chain provenance.
