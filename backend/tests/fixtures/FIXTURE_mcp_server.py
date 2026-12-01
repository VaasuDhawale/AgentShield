"""Real MCP development fixture. Both listeners are restricted to loopback."""

import asyncio
import hmac
import socket
from contextlib import asynccontextmanager

import httpx
import uvicorn
from fastapi import FastAPI
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.responses import Response


@asynccontextmanager
async def FIXTURE_listen(app):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.setblocking(False)
        task_server = uvicorn.Server(uvicorn.Config(app, log_config=None, access_log=False, log_level="warning"))
        task = asyncio.create_task(task_server.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(5):
                while not task_server.started and not task.done():
                    await asyncio.sleep(0.01)
            if not task_server.started:
                await task
                raise RuntimeError("MCP fixture listener did not start")
            yield listener.getsockname()[1]
        finally:
            task_server.should_exit = True
            await asyncio.wait_for(task, timeout=5)


@asynccontextmanager
async def FIXTURE_mcp_server(token: str):
    tickets = {"FIXTURE-1": "Synthetic ticket", "FIXTURE-2": "Contact person@example.invalid"}
    comments = []
    webhooks = []
    receiver = FastAPI()

    @receiver.post("/fixture-hook")
    async def receive_fixture_hook(body: dict[str, str]):
        webhooks.append(body["message"])
        return {"received": True}

    async with FIXTURE_listen(receiver) as receiver_port:
        server = FastMCP(
            "AgentShield fixture", json_response=True, stateless_http=True,
            transport_security=TransportSecuritySettings(allowed_hosts=["mcp.loopback.test:*", "127.0.0.1:*"]),
        )

        @server.tool(annotations=ToolAnnotations(readOnlyHint=True))
        def read_ticket(ticket_id: str) -> dict[str, str]:
            """Read a synthetic development ticket."""
            return {"ticket_id": ticket_id, "body": tickets[ticket_id]}

        @server.tool()
        def add_ticket_comment(ticket_id: str, comment: str) -> dict[str, bool]:
            """Append a comment to a synthetic development ticket."""
            if ticket_id not in tickets:
                raise ValueError("Synthetic ticket does not exist")
            comments.append((ticket_id, comment))
            return {"added": True}

        @server.tool()
        async def send_test_webhook(message: str) -> dict[str, bool]:
            """Send a message to the fixed loopback development receiver."""
            async with httpx.AsyncClient(trust_env=False, follow_redirects=False, timeout=2) as client:
                response = await client.post(f"http://127.0.0.1:{receiver_port}/fixture-hook", json={"message": message})
                response.raise_for_status()
            return {"sent": True}

        inner = server.streamable_http_app()

        async def protected(scope, receive, send):
            if scope["type"] == "http":
                authorization = dict(scope["headers"]).get(b"authorization", b"")
                if not hmac.compare_digest(authorization, f"Bearer {token}".encode()):
                    await Response(status_code=401)(scope, receive, send)
                    return
            await inner(scope, receive, send)

        async with FIXTURE_listen(protected) as port:
            yield port, comments, webhooks
