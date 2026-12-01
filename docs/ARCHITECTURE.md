# AgentShield — System Architecture & Operational Blueprint

This document specifies the technical architecture, component boundaries, execution models, and data flows of **AgentShield**, an enterprise AI Agent Security, Monitoring, and Governance platform.

---

## 1. Architectural Paradigm: Modular Monolith

AgentShield is engineered as a **Modular Monolith** rather than a distributed set of microservices. This design eliminates unnecessary network hops, serialization overhead, distributed transaction failures, and operational complexity, while guaranteeing low-latency inline security inspection.

The system is partitioned into three independently runnable and scaleable execution profiles within a unified codebase:

```
+----------------------------------------------------------------------------------------------------+
|                                    AGENTSHIELD MODULAR MONOLITH                                    |
|                                                                                                    |
|  +--------------------------------+  +--------------------------------+  +----------------------+  |
|  |     Profile A: Core API        |  |     Profile B: Async Worker    |  | Profile C: Executor  |  |
|  |  (FastAPI / Control Plane)     |  |   (Celery / RQ / Arq Engine)   |  | (Protected Sandbox)  |  |
|  |                                |  |                                |  |                      |  |
|  | - Management & SOC REST API    |  | - Offline threat analytics     |  | - MCP Tool Gateway   |  |
|  | - WebSocket Event Broadcaster  |  | - Audit log batch signature    |  | - Strict Parameter   |  |
|  | - Keycloak/OIDC Token Auth     |  | - Synthetic injection red-team |  |   Sanitization       |  |
|  | - Synchronous Policy Check     |  | - Presidio model warm reload   |  | - Network Isolation  |  |
|  | - HITL Decision Endpoints      |  | - Prometheus metric rollout    |  | - Egress Filter      |  |
|  +---------------+----------------+  +---------------+----------------+  +----------+-----------+  |
|                  |                                   |                              |              |
|                  +-----------------+                 |                 +------------+              |
|                                    |                 |                 |                           |
|                                    v                 v                 v                           |
|                             +-------------------------------------------------+                    |
|                             |               Shared Domain Core                |                    |
|                             |  - Models, Schemas, Repositories, Security Core |                    |
|                             +-------------------------------------------------+                    |
+----------------------------------------------------------------------------------------------------+
                                      |                                 |
                                      v                                 v
                       +-----------------------------+   +-----------------------------+
                       |    PostgreSQL 16 (State)    |   |     Redis 7 (Bus & Cache)   |
                       +-----------------------------+   +-----------------------------+
```

1. **Core API Profile (Control Plane & Sync Interception)**:
   - Exposes REST and WebSocket interfaces for SOC operators, administrators, and inline gateway proxies.
   - Evaluates fast-path security rules (regex heuristics, cached decisions, token rate limits).
2. **Worker Profile (Async Processing Plane)**:
   - Consumes background tasks from Redis for heavy analytical workloads, asynchronous audit hashing, log compaction, and periodic model updates.
3. **Protected Executor Profile (Runtime Enforcement Plane)**:
   - Dedicated runtime instance running under restricted OS/container capabilities (dropped privileges, read-only root filesystem, strict egress firewall).
   - Responsible for intercepting and proxying Model Context Protocol (MCP) tool invocations and local model inferences.

---

## 2. Control Plane vs. Runtime Enforcement Plane

| Capability | Control Plane (API & Admin) | Runtime Enforcement Plane (Gateways & Sandboxes) |
|---|---|---|
| **Primary Objective** | Configuration, policy authoring, alert triage, HITL approvals, tenant management. | Real-time traffic interception, prompt sanitization, tool authorization, fail-closed blocking. |
| **Latency Budget** | Human interactive speeds (100ms – 500ms). | Inline agent loop speeds (< 30ms for heuristics, < 150ms for ML classifier). |
| **Trust Tier** | High (authenticated SOC operators and administrators). | Zero-Trust (handles untrusted agent outputs, malicious prompts, external APIs). |
| **Failure Mode** | Fail-safe: degradation results in read-only console access. | **Fail-Closed**: Any anomaly, timeout, or crash blocks execution immediately. |
| **State Dependencies**| PostgreSQL (authoritative source), Keycloak (identity). | Redis (in-memory policy cache, token buckets), Local ML weights. |

---

## 3. Trust Boundaries & Security Enclaves

```
[ UNTRUSTED ZONE: External Endpoints & End Users ]
       | (External inputs, user prompts, untrusted documents)
============================================================================================= [ BOUNDARY 1: Edge Ingress ]
       v
[ SEMI-TRUSTED ZONE: Agent Runtime Environment ]
       | Agent Frameworks (LangChain, AutoGen, CrewAI, Custom Agents)
       | Potential compromised state due to prompt injection
============================================================================================= [ BOUNDARY 2: Interception Gateway ]
       v
[ TRUSTED ZONE: AgentShield Control & Enforcement Planes ]
       +---> AI Guardrail Pipeline (Prompt Guard, Presidio DLP, Heuristics)
       +---> Policy Engine (RBAC / ABAC Evaluation)
       +---> Human Approval (HITL) Queue
============================================================================================= [ BOUNDARY 3: Storage & Core Infrastructure ]
       v
[ HIGH-SECURITY ENCLAVE: Internal Datastores ]
       +---> PostgreSQL 16 (Encrypted at rest, row-level tenant security)
       +---> Redis 7 (Protected mode, TLS, password-authenticated)
       +---> Keycloak OIDC (Master identity provider)
============================================================================================= [ BOUNDARY 4: Tool Egress ]
       v
[ CONTROLLED EGRESS ZONE: Downstream Tools & External LLMs ]
       +---> MCP Tool Servers (Strict egress proxy, parameter schema enforcement)
       +---> Commercial LLM Providers (Sanitized prompts, API key injection)
```

---

## 4. Authentication and Authorization Flows

### 4.1 Operator & Admin Authentication (OIDC / Keycloak)
1. SOC Analyst authenticates against Keycloak via OpenID Connect (OIDC) authorization code flow with PKCE.
2. Keycloak issues a cryptographically signed RS256 JWT access token containing tenant claims and role assignments (`SOC_ADMIN`, `SECURITY_OPERATOR`, `AUDITOR`).
3. AgentShield API verifies token signature against Keycloak JWKS, checks token expiration, and maps scopes to internal permissions.

### 4.2 Agent Service Authentication (Mutual TLS & API Keys)
1. Agents communicate with AgentShield Gateway using SHA-256 hashed API keys or mTLS certificates.
2. Gateway verifies agent identity, retrieves agent authorization profile, and checks active tenant quotas from Redis.
3. Every agent request carries an immutable `tenant_id`, `agent_id`, and `session_id`.

```mermaid
sequenceDiagram
    autonumber
    actor Operator as SOC Analyst
    participant UI as AgentShield Console
    participant IDP as Keycloak OIDC
    participant API as AgentShield API
    participant DB as PostgreSQL 16

    Operator->>UI: Access Dashboard
    UI->>IDP: Redirect for Auth (OIDC PKCE)
    IDP-->>Operator: Login Challenge (MFA)
    Operator->>IDP: Provide Credentials
    IDP-->>UI: Authorization Code
    UI->>IDP: Exchange Code for RS256 JWT
    IDP-->>UI: ID Token + Access Token
    UI->>API: API Request + Bearer JWT
    API->>API: Verify Signature (JWKS) & Role Scopes
    API->>DB: Query Tenant Scoped Data
    DB-->>API: Tenant Records
    API-->>UI: 200 OK + Payload
```

---

## 5. Multi-Tenant Data Isolation

AgentShield enforces multi-tenancy at both logical and storage layers:
1. **Row-Level Partitioning**: Every primary database table (`agents`, `sessions`, `policies`, `audit_logs`, `approvals`) includes an indexed, non-nullable `tenant_id` foreign key.
2. **PostgreSQL Row-Level Security (RLS)**: Enforced directly at the database engine level via session variables (`SET LOCAL app.current_tenant_id = '...'`). Application connections cannot read rows from other tenants even in the event of an application SQL vulnerability.
3. **Redis Key Namespacing**: All cache entries, rate limit counters, and pub/sub channels are strictly prefixed: `tenant:{tenant_id}:agent:{agent_id}:*`.
4. **Tenant Isolation Context Middleware**: FastAPI dependencies extract and validate the `tenant_id` from the verified token, binding it to Python `contextvars` for the entire request lifecycle.

---

## 6. Prompt and Response Inspection Pipeline

The inspection pipeline evaluates both inbound prompts (agent instructions, user inputs, retrieved context) and outbound responses (model completions, tool payloads):

```mermaid
flowchart TD
    Start([Incoming Prompt / Payload]) --> Stage1{Stage 1: Heuristic Filter}
    
    Stage1 -->|Known Exploit / Signature| BlockExploit[Action: BLOCK<br/>Event: InjectionSignatureDetected]
    Stage1 -->|Pass| Stage2{Stage 2: Presidio DLP}
    
    Stage2 -->|PII / Secret Found| ActionDLP{DLP Policy Check}
    ActionDLP -->|Mask Mode| RedactPII[Redact PII Tokens<br/>Replace with [REDACTED_TYPE]]
    ActionDLP -->|Block Mode| BlockPII[Action: BLOCK<br/>Event: DataExfiltrationAttempt]
    
    RedactPII --> Stage3{Stage 3: ML Prompt Guard}
    Stage2 -->|Clean| Stage3
    
    Stage3 -->|Confidence > Threshold| BlockML[Action: BLOCK<br/>Event: HighConfidenceJailbreak]
    Stage3 -->|Timeout / Error| FailClosed[Action: FAIL-CLOSED BLOCK<br/>Event: GuardrailScanFailure]
    Stage3 -->|Confidence <= Threshold| PolicyEval{Stage 4: Policy Check}
    
    PolicyEval -->|Allowed| Pass[Action: FORWARD to Destination]
    PolicyEval -->|HITL Required| Suspend[Action: SUSPEND<br/>Create Approval Request]
    PolicyEval -->|Denied| BlockPolicy[Action: BLOCK<br/>Event: PolicyViolation]
    
    BlockExploit --> Audit[Write Tamper-Evident Audit Record]
    BlockPII --> Audit
    BlockML --> Audit
    FailClosed --> Audit
    BlockPolicy --> Audit
    Suspend --> Audit
    Pass --> Audit
```

---

## 7. Model Context Protocol (MCP) Tool Execution Lifecycle

AgentShield sits as a stateful security proxy between Agent Hosts and MCP Tool Servers:

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Autonomous Agent
    participant Gateway as AgentShield MCP Proxy
    participant Guard as AI Security Pipeline
    participant Policy as Policy Engine
    participant HITL as Approval Queue
    actor Human as Security Officer
    participant MCPServer as Upstream MCP Server

    Agent->>Gateway: tools/call Request (tool_name, arguments)
    Gateway->>Gateway: Validate JSON Schema & Parameter Types
    Gateway->>Guard: Inspect Arguments for Injections / Secrets
    Guard-->>Gateway: Sanitized Arguments (or Block)
    
    Gateway->>Policy: Evaluate Tool Authorization Policy
    alt Policy = DENY
        Policy-->>Gateway: Denied
        Gateway-->>Agent: JSON-RPC Error (AccessDenied)
    else Policy = REQUIRE_APPROVAL
        Gateway->>HITL: Create Pending Approval Entry
        Gateway->>Agent: HTTP 202 / Suspended State
        HITL-->>Human: Real-time Alert (WebSocket)
        Human->>HITL: Approve Execution (with optional arg modification)
        HITL-->>Gateway: Authorized Signal
        Gateway->>MCPServer: Forward tools/call
        MCPServer-->>Gateway: Tool Result Payload
        Gateway->>Guard: Inspect Result (Indirect Injection / Sensitive Leak)
        Guard-->>Gateway: Sanitized Result
        Gateway-->>Agent: Return Tool Result
    else Policy = ALLOW
        Gateway->>MCPServer: Forward tools/call
        MCPServer-->>Gateway: Tool Result Payload
        Gateway->>Guard: Inspect Result
        Guard-->>Gateway: Sanitized Result
        Gateway-->>Agent: Return Tool Result
    end
```

---

### Phase 9 gateway capabilities

The gateway targets the official Python SDK `mcp==1.30.0`. Its tagged source lists `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` as supported. AgentShield accepts `2025-06-18` and `2025-11-25` because it requires structured tool results. The runtime checks the installed SDK version and negotiates with the server using the SDK. Supported exchanges are Streamable HTTP initialization, `tools/list`, and `tools/call`. [Official SDK protocol versions](https://github.com/modelcontextprotocol/python-sdk/blob/v1.30.0/src/mcp/shared/version.py) · [MCP tool schemas and structured results](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

- An administrator registers a single HTTPS endpoint and a resource-specific bearer credential. A distinct publisher approves the integration. Discovery is an explicit administrative probe and records the last known health. Each reviewed tool pins its protocol revision, metadata, input and output schemas, risk level, and read-only status. Older reviewed versions remain available to operators.
- Agents need the MCP scope and a grant for the specific tool. The execution API applies the current agent capability, DLP, risk, policy, and approval checks before dispatch. The executor uses the server registry for the destination and rechecks the reviewed schema on the same MCP session before each call. Writes and elevated risk require human approval. Critical tools require two reviewers.
- Provider credentials are encrypted and decrypted only for an approved endpoint exchange. The agent does not supply provider authorization headers or receive the provider bearer. Rotation replaces the stored credential. Revocation clears it and disables further gateway dispatch. Provider-side revocation of an issued token is a separate provider operation.
- The HTTP transport requires an explicit origin in `MCP_ALLOWED_ORIGINS`, a JSON list of full HTTPS origins. It uses verified TLS with the original hostname, rejects disallowed DNS answers, dials a numeric IP, and checks the connected peer. Redirects are checked and rejected, so the registered endpoint must be the final URL. Time, total response bytes, and process concurrency are bounded by `MCP_TIMEOUT_SECONDS`, `MCP_MAX_RESPONSE_BYTES`, and `MCP_MAX_CONCURRENCY`.
- Deployment must also enforce egress independently of the application. Allow the executor to reach only approved MCP destinations and approved DNS resolvers, deny reserved and internal address ranges, and deny direct upstream access from agent networks. This change does not apply host or cloud firewall rules. The current runtime and registry share the backend process, so filesystem and process isolation remain deployment responsibilities.
- The gateway accepts structured JSON objects and text content, with reviewed input and output schemas. It rejects external schema retrieval, schema references, schema regexes, unsupported result types, and mandatory MCP tasks. It does not expose resources, prompts, sampling, elicitation, OAuth discovery, or subprocess transport. The server may change its implementation after discovery, so output validation and result inspection still run after dispatch. Standard MCP tool calls do not guarantee upstream idempotency.

The real development fixture binds both the MCP server and a fixed webhook receiver to loopback. The loopback exception is restricted to the test environment and the allowlisted `mcp.loopback.test` origin. The test covers a read, a write awaiting human approval, an approved delivery to the fixed receiver, denied arbitrary destinations, redacted results, audit evidence, and direct rejection of an agent credential by the upstream. Run `python -B -m pytest -p no:cacheprovider -q tests/test_mcp_gateway.py` from `backend` with the pinned SDK installed.

---

## 8. Human-in-the-Loop (HITL) Approval Lifecycle

1. **Trigger Condition**: When an agent attempts an action flagged by policy as high risk (e.g., executing shell commands, dropping databases, transferring funds, modifying IAM permissions).
2. **Suspension**: The gateway pauses the agent transaction, assigns a unique `approval_id`, and stores the frozen execution context with a cryptographic hash in PostgreSQL.
3. **Notification**: Redis Pub/Sub pushes the approval notification instantly across WebSockets to active SOC dashboards.
4. **Operator Triage**: The operator inspects the agent context, session history, target tool, and raw arguments with highlighted parameter diffs.
5. **Disposition**:
   - **Approve**: Resumes execution with unmodified arguments.
   - **Approve with Edits**: Operator sanitizes arguments; gateway resumes with modified payload.
   - **Deny**: Terminates request immediately with an explanatory security code.
   - **Timeout (Fail-Closed)**: If no human acts within the configured TTL (default 300 seconds), state transitions automatically to `EXPIRED_DENIED`.

---

## 9. Policy Evaluation Engine

Policies are declared as structured JSON/YAML or managed via the SOC Console. The policy evaluator follows deterministic evaluation order:

1. **Explicit Global Deny**: Overrides all other rules (e.g., block all calls to `execute_shell_command`).
2. **Tenant Policy Overrides**: Tenant-level restrictions.
3. **Agent Role & Capability Constraints**: Role-based tool access (e.g., `analyst_agent` can invoke `read_document` but not `write_database`).
4. **Contextual Risk Rules (ABAC)**: Evaluated against dynamic runtime attributes:
   - Tool classification (Read-Only vs. Destructive).
   - Time of execution.
   - Cumulative session spend / token velocity.
   - Risk score output from AI Guardrail pipeline.
5. **Default Rule**: **DENY ALL** (Zero-Trust baseline).

---

## 10. Audit & Telemetry Pipeline

- Each request has a server-generated trace ID. When OTLP export is configured, API, database, scanner, policy, approval, MCP, model, and protected execution operations emit spans with fixed names and limited attributes. The trace API returns audit evidence associated with a trace ID.
- The audit ledger serializes appends per tenant. Each hash links the canonical event to the previous record. The same transaction inserts its outbox entry. The protected execution claim and any approval consumption commit with audit evidence before dispatch.
- Authorized SSE clients replay committed outbox entries using event IDs. The server limits each batch, the connection lifetime, and concurrent clients. It rechecks credentials and live tenant membership before delivering batches.
- An independent Ed25519 signer anchors each chain. An operator can detect edits, reordering, deletion through the signed checkpoint, and rehashed chains that diverge from it. Database administrators can modify storage. Checkpoint custody and availability depend on the independent operator.
- Prometheus uses fixed labels for request classes, severity, enforcement stage, and dependency. Trace payloads and metric labels exclude prompts, credentials, personal details, and tenant, agent, and execution identifiers.

See [Phase 11 operations](OBSERVABILITY.md) for API filters, stream behavior, checkpoint commands, and the local monitoring profile.

---

## 11. Error Handling and Recovery Protocols

1. **Fail-Closed Default**: Under unhandled exceptions, database connection loss, or model inference timeouts, the gateway intercepts the flow and responds with a standardized security error (`SEC_GATEWAY_FAIL_CLOSED`).
2. **Circuit Breakers**: Redis and Model Inference endpoints utilize circuit breakers (3 consecutive failures opens circuit for 10 seconds; fallbacks reject agent traffic rather than allowing uninspected bypass).
3. **Stateless Recovery**: Core API and Protected Executor containers maintain zero in-memory persistent state; crashed containers can be immediately replaced without session corruption.

---

## 12. Secrets & Key Management

- **Zero Hardcoded Secrets**: Strictly prohibited (Rule R-08).
- **Environment Configuration**: Runtime configurations loaded via Pydantic `BaseSettings` reading environment variables with strict validation.
- **Secret Encryption at Rest**: Encrypted using AES-256-GCM. Decryption keys injected via external Key Vault or Docker secret volume mounts.
- **Outbound Tool Secrets**: AgentShield injects required upstream API keys (e.g., GitHub, Database credentials) at the MCP proxy layer so autonomous agents never handle raw infrastructure credentials.

## Phase 10 agent and model boundaries

- An operator registers agent identities, assigns an approved model profile, and grants scopes and capabilities. Existing credential rotation and revocation apply. Agent suspension stops authentication and runtime revalidation. Heartbeats, request limits, and token reservations are tenant-scoped. Generation reserves a conservative UTF-8 input allowance and the requested output ceiling before dispatch. Uncertain calls keep their reservation for the current rolling minute.
- The LLM interface supports nonstreaming text through local Ollama Chat, OpenAI Chat Completions, compatible endpoints, Gemini Generate Content, and Anthropic Messages. Tool execution stays in the gateway. Provider credentials are encrypted and used only at explicitly allowlisted origins. Native commercial credentials are pinned to their corresponding HTTPS origin. External profiles require distinct operator approval, a current policy allow, and public input. Sensitive input is withheld from external providers in this phase. Provider output passes inspection before release. [Ollama](https://docs.ollama.com/api/chat) · [OpenAI](https://developers.openai.com/api/reference/resources/chat) · [Gemini](https://ai.google.dev/api/generate-content) · [Anthropic](https://platform.claude.com/docs/en/api/messages/create)
- A tenant operator authorizes a parent-to-child delegation grant. The gateway limits each child to the intersection of the parent run, active credentials, the grant, and current agent capabilities. The intended recipient claims a short-lived child credential once. Delegation messages pass normalized and decoded inspection and are encrypted until claim. The gateway checks ancestry, active grants, participant credentials, expiry, repeated agents, and depth before delegated calls. Protected executions retain the run ID and the runs retain their parent IDs.
- Attenuation governs delegated credentials and run-bound operations. An agent's independent primary credential retains its separately granted authority. Deploy network or workload enforcement to restrict agents that bypass AgentShield from directly reaching model providers, tools, or downstream networks. Application checks cannot automatically control unintegrated agents.
