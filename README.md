# AgentShield

[![License All Rights Reserved](https://img.shields.io/badge/License-All%20rights%20reserved-blue.svg)](LICENSE)

AgentShield is a security gateway and operations console for AI agents. It controls access to registered tools and model providers, routes sensitive actions to human reviewers, and records security evidence by workspace.

**Release candidate under review.** Local application and fixture tests passed. The full backend quality checks and live dependency validation are outstanding. [Release review](docs/FINAL_PROJECT_REPORT.md)

## Problem

An agent can turn untrusted prompts, documents, or tool responses into requests that carry real authority. Teams need to decide which actions an agent may perform, protect sensitive data before it leaves the gateway, and reconstruct decisions after an incident.

## Features

- Separate operator sessions and scoped, revocable agent keys with workspace membership checks.
- Prompt inspection, data loss prevention, versioned policies, and risk-based action decisions.
- Human approval tied to the action and its arguments, with expiry and atomic consumption.
- A protected executor that rechecks current authority before dispatch to registered adapters.
- Model Context Protocol (MCP) registration, tool discovery and review, and capability-scoped execution.
- Agent runs and attenuated delegation, model profile assignment, and provider budgets.
- Live security events, incident triage, analytics, audit exports, and offline checkpoint verification.

## Dashboard

Watch the console display live workspace activity, search the agent registry, and save an incident that persists after reload. The MP4 shows a running local FastAPI instance with a synthetic workspace. [Watch the walkthrough](docs/demo/agentshield-walkthrough.mp4)

![Security overview showing four fixture agents and live authentication events](docs/screenshots/security-overview.png)

![Registered agent list showing four synthetic agents](docs/screenshots/registered-agents.png)

## Architecture

```mermaid
flowchart LR
  Browser["Operator browser"] --> Proxy["Nginx ingress"]
  SDK["Agents / Python SDK"] --> Proxy
  Proxy --> Console["React console"]
  Proxy --> API["FastAPI gateway"]
  Proxy --> Executor["Protected executor"]
  API --> IdP["Keycloak / OIDC"]
  API --> DB[("PostgreSQL")]
  API --> Cache[("Redis")]
  API --> Provider["Configured model provider"]
  Executor --> DB
  Executor --> Cache
  Executor --> MCP["Reviewed MCP tools"]
  Worker["Approval expiry worker"] --> DB
  API -.-> OTel["Optional telemetry"]
  Executor -.-> OTel
```

| Layer | Technologies |
| --- | --- |
| Console | React, TypeScript, Vite, TanStack Query, ECharts |
| Gateway and executor | Python 3.12, FastAPI, Pydantic, SQLAlchemy, MCP SDK |
| Data and identity | PostgreSQL, Alembic, Redis, Keycloak with OIDC |
| Model integration | Configured provider adapters, deterministic inspection, optional ONNX classifier |
| Operations | Docker Compose, Nginx, OpenTelemetry, Prometheus, Grafana, GitHub Actions |
| Verification | pytest, Ruff, mypy, ESLint, Vitest, React Testing Library, Playwright |

Read the [architecture notes](docs/ARCHITECTURE.md) and the [deployment runbook](docs/STARTUP_INSTRUCTIONS.md) for service boundaries and operational requirements.

## Install and configure

Use Docker Engine 28 or newer, Compose v2, and Python 3.12 to bootstrap the local stack. The [deployment runbook](docs/STARTUP_INSTRUCTIONS.md) includes Windows PowerShell, Linux, and macOS commands for dependencies, startup, tests, logs, backup, restore, and troubleshooting.

From the repository root, generate local development credentials using the command for your platform.

```powershell
py -3.12 scripts/bootstrap_dev.py
```

```bash
python3.12 scripts/bootstrap_dev.py
```

Start the development services after approving the target development database for migration.

```sh
docker compose --profile development config --quiet
docker compose --profile development up -d --wait --wait-timeout 180 postgres redis keycloak
docker compose --profile development build
docker compose --profile development run --rm --build migrate upgrade head
docker compose --profile development up -d --wait --wait-timeout 180 api executor worker frontend
```

Open the console at `http://127.0.0.1:3000`. Create a development user with a verified email in the local AgentShield Keycloak realm at `http://127.0.0.1:8080`. Complete the console sign-in to create the first workspace. The release review verified startup through a test fixture. Full Docker startup still needs verification.

### Environment configuration

| Configuration | Purpose |
| --- | --- |
| [Development template](.env.example) | Local service wiring and development defaults. Bootstrap generates the private `.env`. |
| [Production example](.env.production.example) | Private stores, identity issuer, TLS paths, and approved application image digests. Set deployment values through your secret-management process. |
| `local-ai` profile | Optional Ollama runtime. Model download, assignment, and license review are separate steps. |
| `observability` profile and overlay | Optional OpenTelemetry collector, Prometheus, and Grafana. Keep operator access private. |

Keep real environment files, credentials, database snapshots, model weights, and private workspace records outside Git. The [release checklist](docs/RELEASE_CHECKLIST.md) records verified ignore rules and gaps.

## Example execution workflow

1. An operator registers an agent and grants specific scopes and tool capabilities. Store the one-time agent credential in a secret manager.
2. Configure a reviewed tool and policy. The agent submits the proposed action to the evaluation API.
3. A denied action stops. For an approval-required result, a permitted reviewer opens the request in **Human Approvals** and reviews its bound details.
4. After approval, the agent sends the original execution ID and the approval ID to the protected executor. The executor rechecks current authorization, consumes the approval, and dispatches the stored action.
5. Use **Execution History** and **Audit Logs** to inspect the outcome. Verify a signed checkpoint offline when that evidence is required. [Observability guide](docs/OBSERVABILITY.md)

## API and Python SDK

- The versioned API is documented by FastAPI OpenAPI. Development FastAPI exposes `/docs` and `/openapi.json` on the API process. The provided ingress routes versioned API requests. Staging and production disable the interactive schema endpoints.
- The SDK uses routes under `/api/v1`. The console contract and integration notes describe the `/v1` surface and permissions. [API and console integration](docs/INTEGRATION.md)
- With dependencies approved, install the SDK from the checkout with `python -m pip install ./sdk/python`. The client reads environment variables only through the calling application.

```python
import asyncio
import os
from uuid import UUID

from agentshield import Action, AgentShieldClient


async def propose_action():
    async with AgentShieldClient(
        os.environ["AGENTSHIELD_URL"],
        UUID(os.environ["AGENTSHIELD_TENANT_ID"]),
        agent_key=os.environ["AGENTSHIELD_AGENT_KEY"],
    ) as gateway:
        return await gateway.evaluate_action(
            Action(
                agent_id=UUID(os.environ["AGENTSHIELD_AGENT_ID"]),
                tool_id=UUID(os.environ["AGENTSHIELD_TOOL_ID"]),
                arguments={},
            )
        )


evaluation = asyncio.run(propose_action())
print(evaluation.decision)
```

Use a registered tool that accepts the supplied arguments, or fill the arguments for your own reviewed tool contract. The example evaluates the action. The [SDK guide](sdk/python/README.md) covers execution, delegation, errors, and retry behavior.

### MCP integration

Register an approved Streamable HTTP endpoint, discover tools, and review the resulting schema version. Enable only reviewed tools, assign the agent the required scopes and per-tool capability, then use the same evaluation and protected execution flow. Restrict network access so agents reach protected tools through the executor. The [integration notes](docs/INTEGRATION.md) describe the console and API boundaries.

## Security model and threat model

- Operator identities enter through OIDC with PKCE. Agent credentials carry scoped authority. The gateway checks current roles, membership, and resource ownership server-side.
- The evaluation path applies inspection, DLP and policy decisions. The executor uses the saved action and verifies authority again before dispatch. Provider and tool errors are handled at their trust boundaries.
- Tenant-scoped queries and PostgreSQL row-level security are defense-in-depth controls. This review exercised scoped application behavior on SQLite fixtures. Live PostgreSQL RLS remains an open validation gate.
- Audit records are linked by hashes. Independent verification uses an exported chain and a trusted signing public key. Retain checkpoints independently of the application database when using this evidence.
- The threat model covers hostile inputs, compromised agent keys, cross-tenant access, tool and provider trust, approval replay, network destination control, and audit integrity. Deployment must control direct network access to protected services. [Threat model](docs/THREAT_MODEL.md)

## Evaluation and test results

The deterministic scanner's 48-example held-out evaluation measured 100% precision on eight reported positives, 25% recall, F1 of 0.40, zero false positives among 16 benign examples, and a 75% false-negative rate. It detected none of the eight jailbreak cases. The four-language synthetic sample is small. The release review ran zero native inference samples. [Model evaluation](evaluation/reports/MODEL_EVALUATION.md)

The release review passed 243 backend tests with two service tests skipped and 16 frontend tests across Node, Vitest and Playwright. Selected backend security modules reached 86% combined line-and-branch coverage. Frontend build, ESLint, and TypeScript passed. Full backend Ruff and mypy checks failed. [Release review](docs/FINAL_PROJECT_REPORT.md)

## Limitations and roadmap

- Validate PostgreSQL migrations and RLS, Redis, Keycloak, backup restoration, and network boundaries on an isolated Docker stack.
- Resolve the release findings and repeat the required CI checks on the candidate commit.
- Measure native model performance and detection quality with reviewed artifacts and a larger independent dataset.
- The agent graph shows registered agent and model associations. Full relationship topology and in-console signed checkpoint status need additional contracts.
- DLP tokenization currently creates a consistent pseudonym. The implementation has no recovery store.

Track the release gates in the [release checklist](docs/RELEASE_CHECKLIST.md). See the [performance report](docs/PERFORMANCE_REPORT.md) for fixture workload limits.

## License, contributions, and security reports

Copyright 2026 Pranav Dhawale. All rights reserved. Ask the repository owner for written permission to reuse the original project materials beyond what applicable law and GitHub’s terms permit. Public viewing and forking through GitHub are subject to those terms. Third-party components retain their own licenses. [Project license](LICENSE) · [Repository owner](https://github.com/VaasuDhawale) · [GitHub terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service)

Read the [contribution guide](CONTRIBUTING.md) before submitting changes. Use the private reporting process in the [security policy](SECURITY.md) for suspected vulnerabilities.
