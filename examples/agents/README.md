# Example AI Agents

The Research, Customer Support, and Operations agents register with a private in-process AgentShield gateway. Each uses one authorized read-only tool and synthetic records. Every tool call passes through the gateway's evaluation and execution endpoints. The gateway uses a temporary in-memory database, with no external accounts or paid APIs.

Run the complete tool workflows from the repository root:

```powershell
python -B examples/agents/local_demo.py --tools-only
```

For inference, start local Ollama on `127.0.0.1:11434` with a model already available, then pass its exact tag:

```powershell
python -B examples/agents/local_demo.py --model YOUR_LOCAL_TAG
```

Append `research`, `support`, or `operations` to exercise one agent. Ollama summarizes the result of the fixed, authorized synthetic action. Model output never selects a command or invokes a tool in these examples. The `--tools-only` mode runs the gateway workflows without generating model text.
