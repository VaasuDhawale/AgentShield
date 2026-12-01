# AGENTS.md — Engineering Rules and Operating Guidelines

This document defines the non-negotiable architectural, security, coding, and operational standards for **AgentShield**. All contributors, automated agents, and engineers must strictly adhere to these rules.

---

## 1. Core Principles & Philosophy

1. **Secure SDLC Throughout**: Security is built into every phase of development—design, coding, dependency selection, code review, automated testing, and deployment.
2. **Clean Architecture & SOLID**: Maintain strict separation of concerns, decoupled domain logic, typed interfaces, and dependency inversion.
3. **Defense in Depth & Zero Trust**: Never trust input from external users, internal services, model outputs, or third-party adapters. Every request must be authenticated, authorized, validated, and logged.
4. **Fail-Closed Default**: If an inspection component, policy engine, database connection, or security check fails, times out, or encounters an unexpected condition, the operation must fail closed (block the agent execution or request).
5. **Human-in-the-Loop Supremacy**: High-risk agent operations (e.g., destructive operations, credential access, external network calls, system modifications) mandate explicit human authorization before execution. Policies and approvals must never be bypassed.
6. **No Fake Functionality**: Never mock production implementations with hardcoded fake metrics, dummy endpoints, or simulated security checks unless explicitly placed in an isolated, labeled development test fixture (`tests/fixtures/`).
7. **Absolute Credential Hygiene**: Never hardcode secrets, passwords, API tokens, or encryption keys in the codebase. Never log tokens, raw PII, or authorization credentials.

---

## 2. Mandatory Engineering Rules

| Rule # | Requirement | Directive |
|---|---|---|
| **R-01** | **Secure SDLC** | Apply threat modeling, input sanitization, safe dependency tracking, and security testing at every layer. |
| **R-02** | **SOLID & DRY** | Write single-purpose modules, leverage clean interfaces, avoid duplication, and adhere to clean architecture. |
| **R-03** | **Security Standards Baseline** | Comply with OWASP ASVS v4.0, OWASP API Security Top 10, OWASP Top 10 for LLMs, and NIST SSDF. |
| **R-04** | **Defense in Depth** | Implement multi-layer verification: network, authentication, authorization, schema validation, AI guardrails, and audit logging. |
| **R-05** | **Fail-Closed Policy** | Interceptors, scanners, and policy evaluators must deny access or block execution upon error or timeout. |
| **R-06** | **Uncompromising Authorization** | Never bypass authorization checks or human approval gates under any circumstance. |
| **R-07** | **Zero Data Exposure** | Protect credentials, session identifiers, PII, and sensitive telemetry both at rest and in transit. |
| **R-08** | **Zero Hardcoded Secrets** | Use environment configuration, secret managers, or external key vaults. Defaults must reject empty or placeholder keys in production mode. |
| **R-09** | **Real Implementations Only** | Build functional, verifiable capabilities. No dummy metrics, no stubbed-out pseudo-engines in production paths. |
| **R-10** | **Explicit Fixture Labeling** | All mock data, seed fixtures, and test utilities must reside in designated test directories and be clearly prefixed (e.g., `FIXTURE_`, `MOCK_`). |
| **R-11** | **Strict Typing & Validation** | Validate all payloads with Pydantic v2 (backend) and TypeScript / Zod (frontend). Use structured exception handling. |
| **R-12** | **Open-Source & Maintained** | Rely on established, actively maintained open-source libraries with permissive licenses (MIT, Apache 2.0, BSD). |
| **R-13** | **Deterministic Dependencies** | Pin exact versions in lockfiles (`poetry.lock` / `requirements.txt` / `package-lock.json` / `pnpm-lock.yaml`). Commit lockfiles to version control. |
| **R-14** | **No Arbitrary Code Execution** | Strictly forbid executing arbitrary model-generated shell commands, raw SQL, or un-sandboxed code strings (`eval`, `exec`, `subprocess.run(shell=True)`). |
| **R-15** | **Regression Prevention** | Never delete or weaken existing working functionality or test assertions to resolve an unrelated issue. |
| **R-16** | **Transparent Test Integrity** | Never hide test failures, comment out broken tests, or lower security thresholds to achieve a passing test run. |
| **R-17** | **Approval Required for Destructive Actions** | Seek explicit user confirmation before executing database migrations, destructive terminal commands, dependency installations, git pushes, or external deployments. |
| **R-18** | **Honest Security Posture** | Never claim perfect security, immunity to vulnerabilities, or 100% bypass protection. Security is continuous risk mitigation. |

---

## 3. Design & UI/UX Standards

- **SOC Dashboard Aesthetic**: Premium, functional, high-density cybersecurity operations console inspired by modern SOC designs (e.g., SentinelX philosophy), strictly avoiding proprietary asset copying.
- **Visual Discipline**:
  - Dark-mode first with high-contrast data visualization.
  - Strictly avoid generic AI gimmicks: no gratuitous glowing gradients, no unnecessary glassmorphism, no bloated card padding, and no non-functional decorative animations.
  - Optimize for situational awareness: rapid alert triage, clear visual hierarchy, unambiguous severity indicators (Critical, High, Medium, Low, Informational).
- **Usability & Accessibility**:
  - Full keyboard navigability and WCAG 2.1 AA contrast compliance.
  - Real-time updates with clear connection status indicators.
  - Responsive layouts accommodating multi-monitor SOC setups and laptops alike.

---

## 4. Token & Communication Optimization

To keep agent operations lean, high-performing, and context-efficient:
1. **Targeted Inspection**: Inspect only relevant files; do not run broad repository scans when specific paths are known.
2. **Modular Edits**: Edit only the necessary sections; avoid rewriting entire files when focused modifications suffice.
3. **No Redundant Explanations**: Omit repetitive project background statements in every turn.
4. **In-Workspace Execution**: Implement all code directly in workspace files; do not paste complete multi-hundred-line source files into the chat responses.
5. **Concise Reporting**: Follow the mandatory phase completion format strictly.

---

## 5. Phase Completion Reporting Format

At the conclusion of each phase or task, the report must contain ONLY:
1. **Files created or modified** (with relative paths)
2. **Functionality implemented** (bulleted summary of real capabilities)
3. **Commands and tests actually executed** (exact commands run in terminal)
4. **Test results** (authentic outputs, passes, failures, and coverage)
5. **Remaining issues** (unresolved items, technical debt, or blockers)
6. **Next recommended phase** (immediate next engineering objective)

*Notice: Never report unexecuted tests as passed.*
