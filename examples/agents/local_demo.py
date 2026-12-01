"""Run the example agents against a private gateway with an optional loopback Ollama."""

import argparse
import asyncio
import json
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

import httpx
from pydantic import SecretStr

from agentshield import Action, AgentRegistration, AgentShieldClient, Chat, Message
from app.auth.roles import HumanRole
from app.auth.session import session_store
from app.core.config import EnvironmentType, settings
from app.core.database import get_engine, get_session_factory
from app.execution.runtime import register_tool_handler
from app.main import create_app
from app.models.agent import Integration, Tool
from app.models.base import Base
from app.models.policy import Policy, PolicyVersion
from app.models.tenant import Membership, Role, Tenant, User

import customer_support_agent
import operations_agent
import research_agent


async def seed(scenarios: list[ModuleType]):
    async with get_engine().begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    async with get_session_factory()() as db:
        tenant = Tenant(name="Synthetic demo", slug="local-demo")
        admin = User(email="demo@example.invalid", full_name="Demo operator")
        role = Role(name=HumanRole.TENANT_ADMIN.value, is_system=True)
        db.add_all([tenant, admin, role])
        await db.flush()
        db.add(Membership(tenant_id=tenant.id, user_id=admin.id, role_id=role.id))
        integration = Integration(tenant_id=tenant.id, name="Local examples", integration_type="LOCAL",
                                  endpoint_url="https://demo.invalid")
        policy = Policy(tenant_id=tenant.id, name="Synthetic demo policy", policy_type="GUARDRAIL", target_type="TENANT")
        db.add_all([integration, policy])
        await db.flush()
        tools = {s.TOOL: Tool(tenant_id=tenant.id, integration_id=integration.id, name=s.TOOL,
                              input_schema={"type": "object", "additionalProperties": False}) for s in scenarios}
        rules = [{"rule_id": "DEMO-" + s.SLUG, "name": s.NAME, "scope": "TOOL", "effect": "ALLOW", "reason": "Synthetic read",
                  "conditions": {"tool_names": [s.TOOL], "required_capabilities": [f"fixture:{s.SLUG}"]}} for s in scenarios]
        rules.append({"rule_id": "DEMO-LOCAL-MODEL", "name": "Local synthetic model", "scope": "TOOL", "effect": "ALLOW",
                      "reason": "Approved loopback inference", "conditions": {"tool_names": ["llm:local-demo"]}})
        db.add_all(tools.values())
        db.add(PolicyVersion(tenant_id=tenant.id, policy_id=policy.id, version_number=1, is_active=True,
                             rule_definition={"rules": rules}))
        await db.commit()
        for scenario in scenarios:
            async def read_fixture(_name, _arguments, _destination, _execution_id, record=scenario.RECORD):
                return dict(record)

            register_tool_handler(tools[scenario.TOOL].id, read_fixture)
    session = await session_store.create_session(str(admin.id), admin.email, str(tenant.id), "synthetic-operator-session")
    return tenant.id, session, tools


async def run(scenarios: list[ModuleType], model: str | None) -> None:
    settings.ENVIRONMENT = EnvironmentType.TEST
    settings.LLM_ALLOWED_ORIGINS = ["http://127.0.0.1:11434"] if model else []
    tenant_id, session, tools = await seed(scenarios)
    app = create_app()
    transport = httpx.ASGITransport(app=app)
    base_url = "http://127.0.0.1"
    profile_id = None
    if model:
        async with httpx.AsyncClient(base_url=base_url, transport=transport, trust_env=False) as admin:
            response = await admin.post("/api/v1/llm/profiles", headers={
                "Cookie": f"ash_session={session.session_id}", "X-CSRF-Token": session.csrf_token,
            }, json={"name": "local-demo", "provider": "ollama", "endpoint": settings.LLM_ALLOWED_ORIGINS[0], "model": model})
            response.raise_for_status()
            profile_id = response.json()["id"]

    async with AgentShieldClient(base_url, tenant_id, operator_session=SecretStr(session.session_id),
                                 csrf_token=SecretStr(session.csrf_token), transport=transport) as operator:
        for scenario in scenarios:
            agent = await operator.register_agent(AgentRegistration(name=scenario.NAME, slug=scenario.SLUG,
                model_profile_id=profile_id, scopes=["prompts:intercept", "tools:execute", "llm:generate", "executions:log"],
                capabilities=[f"fixture:{scenario.SLUG}"]))
            async with AgentShieldClient(base_url, tenant_id, agent_key=agent.api_key, transport=transport) as gateway:
                await gateway.report_event("STARTED")
                prompt = await gateway.scan_input(scenario.QUESTION)
                if prompt.decision != "ALLOW" or prompt.sensitive:
                    raise RuntimeError("Demo prompt withheld by inspection")
                evaluated = await gateway.evaluate_action(Action(agent_id=agent.id, tool_id=tools[scenario.TOOL].id,
                                                                  prompt_text=scenario.QUESTION))
                if evaluated.decision != "ALLOW":
                    raise RuntimeError("Demo tool was not authorized")
                result = await gateway.execute_tool(evaluated.execution_id)
                text = json.dumps(result.result)
                if model:
                    generation = await gateway.generate(Chat(messages=[Message(role="user", content=f"{scenario.QUESTION}\n{text}")]))
                    text = generation.text
                output = await gateway.scan_output(text)
                if output.decision != "ALLOW" or output.sensitive:
                    raise RuntimeError("Demo result withheld by inspection")
                print(f"{scenario.NAME}: {text}")
                await gateway.report_event("COMPLETED")
    await get_engine().dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--model", help="Exact tag of a model already installed in loopback Ollama")
    modes.add_argument("--tools-only", action="store_true", help="Exercise real gateway tool calls without inference")
    parser.add_argument("agent", nargs="?", choices=("research", "support", "operations", "all"), default="all")
    args = parser.parse_args()
    selected = {"research": research_agent, "support": customer_support_agent, "operations": operations_agent}
    asyncio.run(run(list(selected.values()) if args.agent == "all" else [selected[args.agent]], args.model))
