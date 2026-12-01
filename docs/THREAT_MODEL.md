# STRIDE Threat Model & Residual Risk Assessment — AgentShield

This document establishes the comprehensive threat model for **AgentShield** following the Microsoft **STRIDE** methodology, specifically tailored for Autonomous AI Agents, Model Context Protocol (MCP) ecosystems, and LLM-integrated enterprise architectures.

---

## 1. System Scope & Threat Boundaries

The target system comprises:
- **Agent Clients & SDKs**: Applications interacting with LLM agents.
- **AgentShield Core Gateway**: Interception API, AI guardrail engine, and policy enforcement layer.
- **Upstream MCP Servers**: Specialized servers exposing tools and data resources.
- **Underlying Datastores**: PostgreSQL 16 (state & audit logs) and Redis 7 (cache & rate limits).
- **Identity Provider**: Keycloak OIDC.

---

## 2. Comprehensive STRIDE Threat Analysis

| Threat Class (STRIDE) | Attack Vector / Scenario | Specific Risk to AI Agents | Mitigation Strategy in AgentShield | Severity |
|---|---|---|---|---|
| **Spoofing** | **Agent Impersonation & Token Theft** | Malicious agent assumes the identity of a privileged agent by replaying stolen API keys or forging session identifiers. | Authenticated requests validated via Keycloak RS256 JWT or hashed SHA-256 API keys with IP binding and short lifetimes. | High |
| **Tampering** | **Direct & Indirect Prompt Injection** | Adversary embeds adversarial instructions in user input or external web/document retrievals (indirect injection) to subvert agent instructions. | Multi-tier pipeline: Regex heuristic patterns, Prompt Guard transformer classifier, strict delimiter isolation, and canary token validation. | Critical |
| **Tampering** | **Tool Poisoning & Argument Tampering** | Attacker tampers with tool arguments returned by LLM or alters MCP server tool definitions to execute uninspected code. | Strict JSON schema parameter validation, whitelisting of allowable properties, and DLP secret scanning prior to tool forwarding. | Critical |
| **Tampering** | **Audit Log Modification** | Malicious insider or compromised process alters audit entries to conceal unauthorized agent actions. | Cryptographic hash chaining (SHA-256) on sequential audit records; periodic external HMAC signing; write-only database role. | High |
| **Repudiation** | **Approval Replay & Action Denial** | Adversary captures an authorized HITL token and replays it for a subsequent malicious execution, or denies initiating an action. | One-time cryptographic nonce in approval tickets; single-use token invalidation in Redis; full cryptographic audit capture of human approver identity. | High |
| **Information Disclosure** | **PII & Credential Leakage in Prompts** | Agent inadvertently outputs user PII, internal passwords, database connection strings, or cloud keys in prompts or logs. | Microsoft Presidio real-time PII detection, redaction, and regex secret scrubbers operating bidirectionally on both input prompts and outputs. | Critical |
| **Information Disclosure** | **Cross-Tenant Data Leakage** | Tenant A queries agent history or active sessions belonging to Tenant B through API parameter tampering (BOLA). | Strict PostgreSQL Row-Level Security (RLS) enforcement bound to verified JWT tenant context; tenant-prefixed Redis keys. | Critical |
| **Denial of Service** | **Agent Execution Looping & Resource Exhaustion** | Agent enters recursive reasoning loops or an adversary floods the gateway with dense prompts, causing denial of service. | Sliding window token-bucket rate limiters in Redis; execution depth and token quotas per agent session; model inference timeouts. | High |
| **Denial of Service** | **Infrastructure Outage (DB / Redis / AI Crash)** | Underlying service crashes or becomes unreachable, risking insecure open-bypass or platform downtime. | **Fail-Closed Default**: Interception gate rejects tool requests if policy or AI inspection cannot complete. Circuit breakers prevent cascading failures. | High |
| **Elevation of Privilege**| **Excessive Agency & Privilege Escalation** | Agent gains access to destructive tools (e.g., shell command execution, table dropping) without explicit operational clearance. | Least-privilege RBAC tool whitelisting; mandatory Human-in-the-Loop (HITL) approval gates for all destructive or external network operations. | Critical |
| **Elevation of Privilege**| **Server-Side Request Forgery (SSRF)** | Agent asks an HTTP tool to fetch an internal cloud metadata service (`http://169.254.169.254`) or loopback services (`http://127.0.0.1`). | Egress firewall filter; DNS re-binding protection; strict blocking of RFC 1918 private IP ranges and cloud metadata endpoints. | Critical |

---

## 3. Supply Chain Security Analysis

1. **Dependency Compromise**:
   - Risk: Malicious payload injected into transitive Python or npm dependencies.
   - Mitigation: Strict version pinning in lockfiles (`pyproject.toml`, `package.json`), pre-merge vulnerability scans (Bandit, Trivy, Dependabot), and adherence to rule R-13.
2. **Model Poisoning & Adversarial Weights**:
   - Risk: Tampered Hugging Face transformer weights or backdoored classification models.
   - Mitigation: Verify SHA-256 checksums of downloaded model weights; use official models (Meta Prompt Guard, Presidio standard NER models).

---

## 4. Residual Risks & Gateway Bypass Limitations

In accordance with Rule **R-18 (Honest Security Posture)**, AgentShield does not claim absolute protection. The following residual risks and limitations are acknowledged:

1. **Novel Adversarial Jailbreaks**:
   - *Limitation*: Zero-day prompt injection techniques (e.g., multi-lingual obfuscation, ASCII art encoding, semantic steganography) can occasionally bypass statistical ML classifiers.
   - *Residual Risk*: Low-to-Medium. Mitigated by defense-in-depth: even if a prompt injection succeeds in confusing the LLM, the downstream tool policy gate and HITL approval layer prevent unauthorized destructive actions.
2. **Side-Channel Timing Attacks**:
   - *Limitation*: Slight variations in inspection latency could allow an adversary to deduce whether a prompt triggered heuristic detection versus transformer evaluation.
   - *Residual Risk*: Low. Addressed by bounded timeouts and asynchronous logging.
3. **Out-of-Band Agent Operations (Direct Gateway Bypass)**:
   - *Limitation*: If an application developer configures an agent to communicate directly with an LLM provider or tool server without routing through the AgentShield Gateway proxy, AgentShield cannot enforce policies.
   - *Residual Risk*: High if network architecture allows egress. Mitigated by deploying strict network egress security policies (Kubernetes NetworkPolicies or cloud security groups) mandating that only the AgentShield Gateway has outbound access to LLMs and tool servers.
4. **Human Approver Fatigue**:
   - *Limitation*: Operators handling high volumes of HITL requests may experience alert fatigue and rubber-stamp dangerous tool executions.
   - *Residual Risk*: Medium. Mitigated by context-rich diffs, parameter risk scoring, and batch limits.
