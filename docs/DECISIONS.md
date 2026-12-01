# Architectural Decision Records (ADR) — AgentShield

This document records the architectural, design, and security decisions made during the development of AgentShield, along with their context, rationale, and consequences.

---

## ADR Index

- [ADR-0001: Clean Architecture with Strict Layer Decoupling](#adr-0001-clean-architecture-with-strict-layer-decoupling)
- [ADR-0002: Fail-Closed Security Posture Across All Interceptors](#adr-0002-fail-closed-security-posture-across-all-interceptors)
- [ADR-0003: Hybrid AI Guardrail Engine (Local Models + Presidio + Deterministic Rules)](#adr-0003-hybrid-ai-guardrail-engine-local-models--presidio--deterministic-rules)
- [ADR-0004: Centralized Model Context Protocol (MCP) Security Gateway](#adr-0004-centralized-model-context-protocol-mcp-security-gateway)
- [ADR-0005: High-Density SOC Dashboard UI with SentinelX Operational Aesthetics](#adr-0005-high-density-soc-dashboard-ui-with-sentinelx-operational-aesthetics)
- [ADR-0006: Modular Monolith with Multi-Profile Runtime Packaging](#adr-0006-modular-monolith-with-multi-profile-runtime-packaging)

---

## ADR-0001: Clean Architecture with Strict Layer Decoupling

- **Status**: Accepted
- **Date**: 2026-11-28
- **Context**: AgentShield must handle high-throughput agent traffic, complex security evaluations, and varying integrations (MCP, Ollama, external LLMs) without coupling core domain rules to specific transport protocols or database implementations.
- **Decision**: Adopt Clean Architecture principles. Structure the backend into:
  1. `domain`: Pure business entities, value objects, and repository interfaces. Free of external framework dependencies.
  2. `services` / `use_cases`: Application workflows (e.g., prompt inspection, policy evaluation, HITL approval).
  3. `infrastructure`: Database implementations (SQLAlchemy), cache (Redis), AI model runners (Transformers, Presidio), and telemetry.
  4. `api`: Transport layer (FastAPI routers, WebSocket handlers, Pydantic schemas, middleware).
- **Consequences**:
  - *Positive*: Easy unit testing with pure mocks; independent evolution of database or AI backends.
  - *Negative*: More boilerplate code and mapping layers between domain models and DTOs.

---

## ADR-0002: Fail-Closed Security Posture Across All Interceptors

- **Status**: Accepted
- **Date**: 2026-11-28
- **Context**: In an enterprise AI security gateway, transient infrastructure failures (e.g., database timeout, AI model process hang, Redis disconnection) could occur while an autonomous agent attempts a tool execution.
- **Decision**: Mandate a strict **Fail-Closed** security architecture across all interception and policy evaluation points:
  - If a prompt classifier times out (> 500ms default threshold), the prompt is classified as `BLOCKED_DUE_TO_SCAN_TIMEOUT`.
  - If the policy engine cannot reach the database or cache, tool requests are rejected (`ACCESS_DENIED_SYSTEM_DEGRADED`).
  - If a Human-in-the-Loop approval request exceeds its expiration window (e.g., 5 minutes), the state transitions to `EXPIRED_DENIED`.
- **Consequences**:
  - *Positive*: Zero risk of security bypasses or unauthorized agent actions during system outages.
  - *Negative*: Potential availability impact during backend degradation; requires resilient retry and alerting mechanisms.

---

## ADR-0003: Hybrid AI Guardrail Engine (Local Models + Presidio + Deterministic Rules)

- **Status**: Accepted
- **Date**: 2026-11-28
- **Context**: Protecting against prompt injections and sensitive data leakage requires both high speed (low latency for agent responsiveness) and high accuracy. Relying solely on remote cloud LLMs to evaluate other LLMs introduces latency, excessive cost, and privacy risks (sending internal prompts to third-party APIs).
- **Decision**: Implement a local multi-stage hybrid guardrail pipeline:
  1. *Stage 1 — Heuristic & Pattern Filter*: Sub-millisecond regex scanners for known canary tokens, exploit strings, and system prompt leakage signatures.
  2. *Stage 2 — PII Analyzer & Redactor*: In-memory Microsoft Presidio engine with localized spaCy models for identifying and masking PII.
  3. *Stage 3 — ML Classifier*: Local small-footprint transformer model (e.g., Prompt Guard / DeBERTa) executed via PyTorch/ONNX runtime for prompt injection and jailbreak probability estimation.
- **Consequences**:
  - *Positive*: Complete data sovereignty (sensitive prompts never leave internal network); sub-50ms median inspection overhead; deterministic reproducibility.
  - *Negative*: Requires GPU or adequate CPU memory allocation on the gateway nodes.

---

## ADR-0004: Centralized Model Context Protocol (MCP) Security Gateway

- **Status**: Accepted
- **Date**: 2026-11-28
- **Context**: The Model Context Protocol (MCP) is becoming the standard for connecting AI agents to tool servers and resource providers. Without an intercepting gateway, agents connect directly to MCP servers with uninspected credentials and unvalidated tool arguments.
- **Decision**: AgentShield will act as a transparent MCP Proxy / Gateway:
  - Agent hosts route MCP JSON-RPC messages through AgentShield.
  - AgentShield inspects `tools/call`, `resources/read`, and `prompts/get` requests against the RBAC policy engine and schema validators.
  - Tool results returned by MCP servers are sanitized before being forwarded to the agent to prevent indirect prompt injection in context windows.
- **Consequences**:
  - *Positive*: Centralized governance for all MCP servers without needing to rewrite individual tool servers.
  - *Negative*: Adds one network hop to tool execution; must strictly implement JSON-RPC 2.0 / MCP specification.

---

## ADR-0005: High-Density SOC Dashboard UI with SentinelX Operational Aesthetics

- **Status**: Accepted
- **Date**: 2026-11-28
- **Context**: Security analysts and SOC operators require rapid threat triage, clear visual hierarchy, and actionable insights. Consumer-style AI chat interfaces or flashy SaaS marketing templates with excessive whitespace and animations degrade operational efficacy.
- **Decision**: Construct a professional SOC dashboard inspired by the SentinelX operational design philosophy:
  - Dark mode first (`#0B0F17` / `#111827` foundations) with high-contrast semantic status accents (Emerald for authorized, Crimson for blocked, Amber for pending HITL, Cyan for active agents).
  - High information density with compact typography, collapsible panels, and zero unnecessary visual padding.
  - No generic AI-generated aesthetic tropes (e.g., bloated purple gradients, heavy glassmorphism, floating decorative particles).
  - Full keyboard accessibility and real-time WebSocket state streaming.
- **Consequences**:
  - *Positive*: Enterprise-grade operator experience; minimal cognitive load during critical incident triage.
  - *Negative*: Requires disciplined frontend design system and custom component theming.


## ADR-0006: Modular Monolith with Multi-Profile Runtime Packaging

- **Status**: Accepted
- **Date**: 2026-11-28
- **Context**: Autonomous AI agent operations require microsecond-to-millisecond latency for synchronous inspection (prompts, tool calls). Partitioning the system into dozens of independent microservices would introduce excessive network latency, distributed serialization overhead, and partial failure modes.
- **Decision**: Package AgentShield as a Modular Monolith with three distinct execution profiles:
  1. *Core API*: FastAPI runtime serving REST/WebSockets and synchronous policy checks.
  2. *Worker*: Asynchronous processing for analytics, metric rollout, and audit verification.
  3. *Protected Executor*: Sandboxed proxy for MCP tool calls with dropped OS privileges and restricted network egress.
- **Consequences**:
  - *Positive*: Direct in-process invocation where appropriate; simplified local development and zero distributed transaction overhead; independent container scalability via Docker Compose / Kubernetes.
  - *Negative*: Shared database connection pools must be sized properly to prevent worker contention.


## ADR-0007: Dual-Role PostgreSQL Architecture with Engine-Enforced RLS

- **Status**: Accepted
- **Date**: 2026-11-28
- **Context**: In multi-tenant environments, relying solely on application-level `WHERE tenant_id = :id` filters creates a severe vulnerability if any query omits the clause (OWASP API1 / BOLA). Furthermore, if the application database user owns the tables, PostgreSQL superusers or table owners bypass RLS by default.
- **Decision**: Enforce a strict dual-role database security pattern:
  1. *Migration Role (`agentshield_migrator`)*: Dedicated user that owns all tables, creates schemas, and executes Alembic migrations. Bypasses RLS strictly for maintenance.
  2. *Application Runtime Role (`agentshield_app`)*: Used exclusively by FastAPI application connections. Possesses DML permissions (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) only. Explicitly provisioned with `NOBYPASSRLS`. Tables are marked with `FORCE ROW LEVEL SECURITY`.
  3. Every database session binds tenant scope via `SET LOCAL app.current_tenant_id = :tenant_id`.
- **Consequences**:
  - *Positive*: Database engine guarantees tenant isolation; application-level SQL errors or ORM oversights cannot bleed cross-tenant data.
  - *Negative*: Migration runner must use distinct credentials from the application server.


## ADR-0008: Backend-for-Frontend (BFF) Session Architecture and Decoupled Scoped Agent Credentials

- **Status**: Accepted
- **Date**: 2026-11-28
- **Context**: Storing raw access tokens in browser `localStorage` introduces severe XSS vulnerability risks. Furthermore, granting AI agents user-level JWT tokens violates least-privilege principles and conflates human administrative authority with machine execution capabilities.
- **Decision**: 
  1. *Human Access*: Enforce a Backend-for-Frontend (BFF) session pattern using encrypted, secure HttpOnly SameSite cookies (`ash_session`) with double-submit / header-bound CSRF protection (`X-CSRF-Token`). Raw JWTs are managed on the server side and never exposed to browser client scripts.
  2. *Agent Access*: Implement scoped machine credentials (`ash_live_<prefix>_<secret>`). The secret is displayed once upon creation and stored exclusively as a SHA-256 hash. Capabilities (`tools:execute`, `prompts:intercept`) are strictly segregated from human RBAC permissions.
  3. *Tenant Authority*: The platform never trusts client-supplied tenant IDs or roles; all requests are authenticated and reconciled against verified database memberships and PostgreSQL RLS policies.
- **Consequences**:
  - *Positive*: Complete mitigation of browser token theft; fine-grained machine credential rotation without human session interruption; ironclad tenant boundary enforcement.
  - *Negative*: Requires session state tracking across backend nodes (mitigated via Redis session store with local fallback).
