# Security Requirements & Verification Checklist — AgentShield

This checklist establishes the mandatory security controls for AgentShield, mapped against **OWASP ASVS v4.0**, **OWASP Top 10 for LLMs (2025/2026)**, **OWASP API Security Top 10**, and the **NIST Secure Software Development Framework (SSDF)**.

---

## 1. OWASP Top 10 for LLM Applications (2025/2026)

| ID | Vulnerability Category | Implemented Control | Status |
|---|---|---|---|
| **LLM01** | **Prompt Injection (Direct & Indirect)** | Multi-tier inspection: regex pattern heuristics, local transformer classification (Prompt Guard), and input token boundary validation. | Planned (Ph 4) |
| **LLM02** | **Sensitive Information Disclosure** | Microsoft Presidio analyzer & anonymizer for PII masking; secret scanner for API tokens, passwords, and private keys. | Planned (Ph 4) |
| **LLM03** | **Supply Chain Vulnerabilities** | Pinned dependencies in lockfiles; automated container and package vulnerability scanning (Trivy, Dependabot). | Planned (Ph 1, 10) |
| **LLM04** | **Data and Model Poisoning** | Validation of external context retrieval and MCP resource payloads before injecting into context windows. | Planned (Ph 5) |
| **LLM05** | **Improper Output Handling** | Strict schema validation of model tool calls; sanitization of outputs before executing downstream actions. | Planned (Ph 5) |
| **LLM06** | **Excessive Agency** | Granular RBAC/ABAC tool whitelisting; fail-closed execution proxy; mandatory Human-in-the-Loop approvals for destructive actions. | Planned (Ph 3, 5) |
| **LLM07** | **System Prompt Leakage** | Bidirectional inspection filtering outbound model responses for system prompt fingerprints and canary strings. | Planned (Ph 4) |
| **LLM08** | **Vector and Embedding Weaknesses** | Sanitization and validation of embedding inputs; strict access control on RAG data stores. | Planned (Ph 5) |
| **LLM09** | **Misinformation & Hallucination** | Tool call parameter schema validation against strictly defined JSON schemas before execution. | Planned (Ph 5) |
| **LLM10** | **Unbounded Consumption** | Redis token-bucket rate limiting per agent, per user, and per session; maximum token and execution depth thresholds. | Planned (Ph 2, 7) |

---

## 2. OWASP API Security Top 10

- [ ] **API1: Broken Object Level Authorization (BOLA)**: Validate that the authenticated subject owns or has explicit permission to view or manipulate agent records, sessions, and policies.
- [ ] **API2: Broken Authentication**: Enforce OIDC/Keycloak token signature verification, strict expiration checks, and secure API key hashing (Argon2 / bcrypt).
- [ ] **API3: Broken Object Property Level Authorization**: Ensure endpoints accept only whitelisted attributes; prevent mass-assignment via strict Pydantic schemas.
- [ ] **API4: Unrestricted Resource Consumption**: Enforce rate limits, request payload size limits (max 10MB), and query pagination defaults.
- [ ] **API5: Broken Function Level Authorization (BFLA)**: Restrict administrative and policy-editing endpoints strictly to `SOC_ADMIN` roles.
- [ ] **API6: Server-Side Request Forgery (SSRF)**: Validate and restrict outbound URLs contacted by adapters; prohibit calls to private RFC 1918 IPs and loopback interfaces unless explicitly authorized.
- [ ] **API7: Security Misconfiguration**: Disable debug modes in production; set security headers (CSP, HSTS, X-Content-Type-Options); strip server banner tokens.
- [ ] **API8: Lack of Protection from Automated Threats**: Rate limit authentication attempts; detect anomalous high-frequency agent tool calling patterns.
- [ ] **API9: Improper Inventory Management**: Expose versioned API routes (`/v1/...`) and keep OpenAPI documentation synchronized.
- [ ] **API10: Unsafe Consumption of APIs**: Validate all third-party provider responses against declared schemas.

---

## 3. OWASP ASVS v4.0 Baseline Controls

### V1: Architecture, Design and Threat Modeling
- [x] Defense-in-depth architecture documented in `docs/PROJECT_CONTEXT.md`.
- [x] Fail-closed posture codified in `AGENTS.md` and `docs/DECISIONS.md`.
- [ ] Threat model completed for Agent-to-MCP-to-LLM trust boundaries.

### V2: Authentication
- [x] Secure OIDC integration with Keycloak (Authorization Code Flow with PKCE `S256`).
- [x] Cryptographic validation of RS256/ES256/HS256 JWT tokens with strict issuer and audience checks.
- [x] API keys generated with 256 bits of entropy and stored exclusively as cryptographic hashes.

### V3: Session Management
- [x] Stateless JWT verification and secure BFF HttpOnly, SameSite cookies (tokens never stored in localStorage).
- [x] Session revocation and token invalidation supported via Redis session store.

### V4: Access Control
- [x] Principle of least privilege enforced: 7 human roles (`Tenant Admin`, `Security Analyst`, etc.) decoupled from agent capabilities.
- [x] Default-deny access control on every endpoint; client-supplied tenant IDs and roles are rejected if not matching database memberships.

### V5: Malicious Input Handling & Validation
- [ ] Strict type checking and Pydantic validation on all incoming JSON payloads.
- [ ] Strict prohibition of arbitrary model code execution (`eval`, `exec`, `shell=True`).

### V7: Error Handling and Logging
- [ ] No stack traces or internal implementation details leaked to API clients.
- [ ] Structured JSON logging with automated redaction of passwords, tokens, and PII.
- [ ] Tamper-evident, append-only audit trail for all governance events.

### V14: Configuration
- [ ] All configuration parameters read from environment variables; zero hardcoded secrets.
- [ ] Safe defaults: system boots into secure/locked mode if required configurations are missing.

---

## 4. NIST SSDF (Secure Software Development Framework) Verification

- [x] **PO.1**: Define security requirements for software development (`AGENTS.md`, `docs/SECURITY_CHECKLIST.md`).
- [ ] **PO.2**: Implement automated dependency vulnerability scanning in CI/CD pipeline.
- [ ] **PS.1**: Protect software from unauthorized tampering using signed commits and branch protection.
- [ ] **PW.1**: Use vetted compiler, interpreter, and toolchain configurations.
- [ ] **PW.4**: Prevent code execution vulnerabilities by mandating safe APIs and static analysis.
- [ ] **RV.1**: Identify and remediate vulnerabilities prior to release.
