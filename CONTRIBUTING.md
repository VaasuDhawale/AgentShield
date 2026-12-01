# Contributing to AgentShield

Read the [engineering rules](AGENTS.md), [architecture notes](docs/ARCHITECTURE.md), and [threat model](docs/THREAT_MODEL.md). Use the [deployment runbook](docs/STARTUP_INSTRUCTIONS.md) to prepare an isolated development environment on Windows, Linux, or macOS.

## Permission and contributions

AgentShield is distributed under an all-rights-reserved notice. Contact [Pranav Dhawale](https://github.com/VaasuDhawale) for written permission to reuse the project or to agree contribution terms before submitting code. [Project license](LICENSE)

## Development workflow

1. Describe the change and its intended outcome. For security-sensitive paths, state the authorization, failure and data-handling behavior the change preserves.
2. Add focused positive and negative regression cases when changing authentication, authorization, policy, or protected execution. Use synthetic accounts, tools, model inputs, and credentials in designated test fixtures.
3. Run the applicable checks below and report the commands and results, including skipped or failing checks. Use the documented dedicated PostgreSQL and Redis instances for storage integration tests.
4. Document API changes, update generated frontend types where applicable, and record user-visible changes under **Unreleased** in [CHANGELOG.md](CHANGELOG.md).
5. In a pull request, include a description, regression evidence, any schema and deployment implications, and links to related issues. Use synthetic records in screenshots and logs.

Obtain explicit operator approval before installing dependencies, changing a database schema, running destructive operations, deploying externally, or pushing from a shared workspace. Keep lockfiles in sync. Preserve security checks, required human approval, and test assertions when resolving failures.

## Checks

With the approved dependencies active, run these commands from `backend/`.

```sh
python -m ruff check app
python -m mypy --explicit-package-bases app
python -m pytest -q -rs
```

From `frontend/`, run the checks below.

```sh
npm --ignore-scripts run lint
npm --ignore-scripts run build
npm --ignore-scripts test
npm --ignore-scripts run test:components
npm --ignore-scripts run test:e2e:qa -- --reporter line
```

See the [release review](docs/FINAL_PROJECT_REPORT.md) for the current backend quality failures and test scope. Report suspected vulnerabilities privately using [SECURITY.md](SECURITY.md). Verify staging targets and authorization before any security or load testing.
