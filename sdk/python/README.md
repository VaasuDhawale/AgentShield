# AgentShield Python SDK

The SDK is part of AgentShield. See the [project license](../../LICENSE) for permission terms.

Install from the repository with `python -m pip install ./sdk/python`. The package exports `AgentShieldClient` and Pydantic input and output contracts.

- `register_agent()` uses an operator identity with agent and credential management permissions. The response returns the service key once as a `SecretStr`.
- `scan_input()`, `evaluate_action()`, `execute_tool()`, `scan_output()`, and `report_event()` use the registered agent key and explicit tenant ID. The caller must honor inspection and evaluation decisions. A pending approval requires its verified approval ID before `execute_tool()` succeeds.
- `generate()` uses the agent's assigned gateway model profile. `start_run()`, `delegate()`, and `claim()` attach work to a traced run. Claiming with the intended recipient's direct credential returns a separate, attenuated credential for the delegated work.
- Evaluation retries at most twice after the original request and reuses the same idempotency key. Supply an explicit key for caller-managed retry across separate SDK calls. The SDK makes one attempt for execution, registration, scans, reports, and generation. Reconcile an uncertain execution result through the operator execution history before creating a replacement action.

The client verifies HTTPS certificates, rejects redirects, and accepts plain HTTP only for a numeric loopback address. Configure credentials through environment variables or a secret manager. The SDK cannot enforce controls on agents that bypass it. Deploy network or workload enforcement to prevent direct access to protected tools and model providers.
