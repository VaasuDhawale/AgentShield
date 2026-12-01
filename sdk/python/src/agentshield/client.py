"""Bounded HTTP client. Only idempotent evaluation is retried automatically."""

import asyncio
import ipaddress
from typing import Literal, TypeVar
from uuid import UUID, uuid4

import httpx
from pydantic import BaseModel, SecretStr, ValidationError

from agentshield.contracts import (Action, AgentRegistration, Chat, ClaimedRun, Evaluation, ExecutionResult,
                                   Generation, Inspection, Receipt, RegisteredAgent, Run, Scope)

_Result = TypeVar("_Result", bound=BaseModel)


class GatewayError(RuntimeError):
    def __init__(self, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(f"Gateway request failed (HTTP {status_code})" if status_code else "Gateway response unavailable")


class AgentShieldClient:
    def __init__(self, base_url: str, tenant_id: UUID, *, agent_key: SecretStr | str | None = None,
                 operator_token: SecretStr | str | None = None, operator_session: SecretStr | None = None,
                 csrf_token: SecretStr | None = None, transport: httpx.AsyncBaseTransport | None = None) -> None:
        url = httpx.URL(base_url)
        if not url.host or url.username or url.password or url.query or url.fragment or url.path not in ("", "/"):
            raise ValueError("The gateway URL must contain an origin only")
        if url.scheme != "https":
            try:
                loopback = ipaddress.ip_address(url.host).is_loopback
            except ValueError:
                loopback = False
            if url.scheme != "http" or not loopback:
                raise ValueError("HTTPS is required outside the local loopback")
        self._client = httpx.AsyncClient(base_url=url, transport=transport, trust_env=False, follow_redirects=False,
                                         timeout=httpx.Timeout(30, connect=3), limits=httpx.Limits(max_connections=8))
        self._tenant = str(tenant_id)
        self._agent_key = SecretStr(agent_key) if isinstance(agent_key, str) else agent_key
        self._operator_token = SecretStr(operator_token) if isinstance(operator_token, str) else operator_token
        self._operator_session = operator_session
        self._csrf = csrf_token

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self._client.aclose()

    def _headers(self, operator: bool) -> dict[str, str]:
        headers = {"X-Tenant-ID": self._tenant, "Accept-Encoding": "identity"}
        if operator and self._operator_session and self._csrf:
            return {**headers, "Cookie": f"ash_session={self._operator_session.get_secret_value()}",
                    "X-CSRF-Token": self._csrf.get_secret_value()}
        key = self._operator_token if operator else self._agent_key
        if not key:
            raise ValueError("The requested gateway identity is not configured")
        return {**headers, "Authorization": f"Bearer {key.get_secret_value()}"}

    async def _request(self, path: str, payload: dict, model: type[_Result], *, operator: bool = False,
                       retry: bool = False) -> _Result:
        headers = self._headers(operator)
        attempts = 3 if retry else 1
        failure = GatewayError()
        for attempt in range(attempts):
            try:
                async with asyncio.timeout(35), self._client.stream("POST", f"/api/v1{path}", json=payload, headers=headers) as response:
                    if response.is_success:
                        data = bytearray()
                        async for chunk in response.aiter_bytes():
                            data.extend(chunk)
                            if len(data) > 1_048_576:
                                raise GatewayError()
                        try:
                            return model.model_validate_json(data)
                        except ValidationError:
                            raise GatewayError() from None
                    failure = GatewayError(response.status_code)
                    if response.status_code not in (502, 503, 504):
                        raise failure
            except (httpx.TransportError, TimeoutError):
                failure = GatewayError()
            if attempt + 1 < attempts:
                await asyncio.sleep(0.1 * 2**attempt)
        raise failure from None

    async def register_agent(self, request: AgentRegistration) -> RegisteredAgent:
        return await self._request("/agents", request.model_dump(mode="json"), RegisteredAgent, operator=True)

    async def scan_input(self, text: str, *, run_id: UUID | None = None) -> Inspection:
        return await self._request("/agents/self/scan-input", {"text": text, "run_id": str(run_id) if run_id else None}, Inspection)

    async def evaluate_action(self, action: Action) -> Evaluation:
        payload = action.model_dump(mode="json")
        payload["idempotency_key"] = action.idempotency_key or str(uuid4())
        return await self._request("/executions/evaluate", payload, Evaluation, retry=True)

    async def execute_tool(self, execution_id: UUID, *, approval_id: UUID | None = None) -> ExecutionResult:
        return await self._request(f"/executions/{execution_id}/execute", {"approval_id": str(approval_id) if approval_id else None}, ExecutionResult)

    async def scan_output(self, text: str, *, run_id: UUID | None = None) -> Inspection:
        return await self._request("/agents/self/scan-output", {"text": text, "run_id": str(run_id) if run_id else None}, Inspection)

    async def report_event(self, kind: Literal["STARTED", "COMPLETED", "FAILED", "CANCELLED"], *, run_id: UUID | None = None) -> Receipt:
        return await self._request("/agents/self/events", {"kind": kind, "run_id": str(run_id) if run_id else None}, Receipt)

    async def generate(self, chat: Chat) -> Generation:
        return await self._request("/agents/self/generate", chat.model_dump(mode="json"), Generation)

    async def start_run(self, seconds: int = 120) -> Run:
        return await self._request("/agents/self/runs", {"seconds": seconds}, Run)

    async def delegate(self, run_id: UUID, child_agent_id: UUID, message: str, *, scopes: list[Scope],
                       capabilities: list[str], seconds: int = 120) -> Run:
        return await self._request(f"/agents/self/runs/{run_id}/delegate",
            {"child_agent_id": str(child_agent_id), "message": message, "scopes": scopes,
             "capabilities": capabilities, "seconds": seconds}, Run)

    async def claim(self, run_id: UUID) -> ClaimedRun:
        return await self._request(f"/agents/self/runs/{run_id}/claim", {}, ClaimedRun)
