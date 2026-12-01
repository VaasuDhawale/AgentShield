"""Provider-independent, bounded text generation over explicitly configured endpoints."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

import httpcore
import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.circuit_breaker import CircuitBreaker, UpstreamUnavailable
from app.core.config import settings
from app.core.destinations import Destination, parse_destination
from app.integrations.mcp.transport import PinnedHTTPTransport
from app.observability.telemetry import observed


class ProviderKind(str, Enum):
    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = "openai_compatible"
    OPENAI = "openai"
    GEMINI = "gemini"
    ANTHROPIC = "anthropic"


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["system", "user", "assistant"]
    content: str = Field(min_length=1, max_length=24_000)


class Generation(BaseModel):
    text: str = Field(min_length=1, max_length=131_072)
    input_tokens: int = Field(ge=0, strict=True)
    output_tokens: int = Field(ge=0, strict=True)


@dataclass(frozen=True)
class ModelConfig:
    provider: ProviderKind
    endpoint: str
    model: str


class GenerationError(RuntimeError):
    pass


class LLMProvider(Protocol):
    async def generate(self, config: ModelConfig, messages: list[Message], max_tokens: int, key: str | None) -> Generation: ...


class ProviderAdapter(Protocol):
    def path(self, model: str) -> str: ...
    def headers(self, key: str | None) -> dict[str, str]: ...
    def body(self, model: str, messages: list[Message], max_tokens: int) -> dict[str, Any]: ...
    def parse(self, body: dict[str, Any]) -> Generation: ...


def _bearer(key: str | None) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"} if key else {}


class OllamaAdapter:
    def path(self, model: str) -> str:
        return "/api/chat"

    def headers(self, key: str | None) -> dict[str, str]:
        return {}

    def body(self, model: str, messages: list[Message], max_tokens: int) -> dict[str, Any]:
        return {"model": model, "messages": [m.model_dump() for m in messages], "stream": False,
                "options": {"num_predict": max_tokens}}

    def parse(self, body: dict[str, Any]) -> Generation:
        if body.get("done") is not True or body["message"].get("tool_calls"):
            raise ValueError("Ollama did not return a final text response")
        return Generation(text=body["message"]["content"], input_tokens=body["prompt_eval_count"],
                          output_tokens=body["eval_count"])


class OpenAICompatibleAdapter:
    budget_field = "max_tokens"

    def path(self, model: str) -> str:
        return "/v1/chat/completions"

    def headers(self, key: str | None) -> dict[str, str]:
        return _bearer(key)

    def body(self, model: str, messages: list[Message], max_tokens: int) -> dict[str, Any]:
        return {"model": model, "messages": [m.model_dump() for m in messages],
                self.budget_field: max_tokens, "stream": False}

    def parse(self, body: dict[str, Any]) -> Generation:
        choice, = body["choices"]
        if choice["message"].get("tool_calls") or choice.get("finish_reason") not in ("stop", "length"):
            raise ValueError("Provider did not return a final text response")
        usage = body["usage"]
        return Generation(text=choice["message"]["content"], input_tokens=usage["prompt_tokens"],
                          output_tokens=usage["completion_tokens"])


class OpenAIAdapter(OpenAICompatibleAdapter):
    budget_field = "max_completion_tokens"


def _system_text(messages: list[Message]) -> str:
    return "\n".join(message.content for message in messages if message.role == "system")


class GeminiAdapter:
    def path(self, model: str) -> str:
        return f"/v1beta/models/{model}:generateContent"

    def headers(self, key: str | None) -> dict[str, str]:
        return {"x-goog-api-key": key} if key else {}

    def body(self, model: str, messages: list[Message], max_tokens: int) -> dict[str, Any]:
        payload = {"contents": [{"role": "model" if m.role == "assistant" else "user",
                                "parts": [{"text": m.content}]} for m in messages if m.role != "system"],
                   "generationConfig": {"maxOutputTokens": max_tokens, "candidateCount": 1}}
        if system := _system_text(messages):
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        return payload

    def parse(self, body: dict[str, Any]) -> Generation:
        candidate, = body["candidates"]
        if candidate.get("finishReason") not in ("STOP", "MAX_TOKENS"):
            raise ValueError("Gemini withheld its text response")
        parts = candidate["content"]["parts"]
        if any("text" not in part for part in parts):
            raise ValueError("Unsupported Gemini content")
        usage = body["usageMetadata"]
        return Generation(text="".join(p["text"] for p in parts if not p.get("thought")),
                          input_tokens=usage["promptTokenCount"],
                          output_tokens=usage["candidatesTokenCount"] + usage.get("thoughtsTokenCount", 0))


class AnthropicAdapter:
    def path(self, model: str) -> str:
        return "/v1/messages"

    def headers(self, key: str | None) -> dict[str, str]:
        return {"anthropic-version": "2023-06-01", **({"x-api-key": key} if key else {})}

    def body(self, model: str, messages: list[Message], max_tokens: int) -> dict[str, Any]:
        payload = {"model": model, "messages": [m.model_dump() for m in messages if m.role != "system"],
                   "max_tokens": max_tokens, "stream": False}
        if system := _system_text(messages):
            payload["system"] = system
        return payload

    def parse(self, body: dict[str, Any]) -> Generation:
        if body.get("stop_reason") not in ("end_turn", "max_tokens", "stop_sequence"):
            raise ValueError("Anthropic did not return a final text response")
        parts = body["content"]
        if any(part.get("type") != "text" for part in parts):
            raise ValueError("Unsupported Anthropic content")
        usage = body["usage"]
        return Generation(text="".join(p["text"] for p in parts), output_tokens=usage["output_tokens"],
                          input_tokens=usage["input_tokens"] + usage.get("cache_read_input_tokens", 0)
                          + usage.get("cache_creation_input_tokens", 0))


_ADAPTERS: dict[ProviderKind, ProviderAdapter] = {
    ProviderKind.OLLAMA: OllamaAdapter(), ProviderKind.OPENAI_COMPATIBLE: OpenAICompatibleAdapter(),
    ProviderKind.OPENAI: OpenAIAdapter(), ProviderKind.GEMINI: GeminiAdapter(), ProviderKind.ANTHROPIC: AnthropicAdapter(),
}
_HOSTS = {ProviderKind.OPENAI: "api.openai.com", ProviderKind.GEMINI: "generativelanguage.googleapis.com",
          ProviderKind.ANTHROPIC: "api.anthropic.com"}
_LIMITER = asyncio.BoundedSemaphore(settings.LLM_MAX_CONCURRENCY)


def provider_origin(endpoint: str, kind: ProviderKind, *, full_url: bool = False) -> Destination:
    origin = parse_destination(endpoint, policy_entry=not full_url)
    url = urlsplit(endpoint)
    allowed = {parse_destination(value, policy_entry=True) for value in settings.LLM_ALLOWED_ORIGINS}
    if origin not in allowed or url.query or url.fragment:
        raise ValueError("LLM origin is outside the deployment allowlist")
    scheme, host, port = origin
    if kind == ProviderKind.OLLAMA:
        if scheme != "http" or host != "127.0.0.1":
            raise ValueError("Ollama requires an explicitly allowed IPv4 loopback origin")
    elif scheme != "https" or (kind in _HOSTS and (host != _HOSTS[kind] or port != 443)):
        raise ValueError("External provider requires its authorized HTTPS origin")
    return origin


class HTTPProvider:
    def __init__(self) -> None:
        self._circuits: defaultdict[Destination, CircuitBreaker] = defaultdict(CircuitBreaker)

    @observed("model.generate", dependency="model")
    async def generate(self, config: ModelConfig, messages: list[Message], max_tokens: int, key: str | None) -> Generation:
        if settings.ENVIRONMENT.value in ("production", "staging") and (
            f"{config.provider.value}:{config.model}" not in settings.LLM_ALLOWED_MODELS
        ):
            raise GenerationError("Model is outside the approved deployment revisions")
        adapter = _ADAPTERS[config.provider]
        endpoint = config.endpoint.rstrip("/") + adapter.path(config.model)
        if config.provider != ProviderKind.OLLAMA and not key:
            raise GenerationError("External model credential is unavailable")
        try:
            origin = provider_origin(endpoint, config.provider, full_url=True)
            deadline = asyncio.get_running_loop().time() + settings.LLM_TIMEOUT_SECONDS
            async with asyncio.timeout_at(deadline):
                await _LIMITER.acquire()
            try:
                with self._circuits[origin].attempt():
                    response = await self._send(config.provider, endpoint, adapter.body(config.model, messages, max_tokens),
                                                adapter.headers(key), deadline=deadline)
            finally:
                _LIMITER.release()
            response.raise_for_status()
            if key and key in response.text:
                raise ValueError("Provider emitted protected credential material")
            return adapter.parse(response.json())
        except (UpstreamUnavailable, httpx.HTTPError, TimeoutError, ValueError, ValidationError, KeyError, TypeError,
                AttributeError, OSError, RecursionError):
            raise GenerationError("Model request failed or returned an unsupported response") from None

    async def _send(self, kind: ProviderKind, endpoint: str, body: dict[str, Any], headers: dict[str, str], *,
                    deadline: float) -> httpx.Response:
        try:
            async with asyncio.timeout_at(deadline):
                transport = PinnedHTTPTransport(
                    endpoint, check=lambda url: provider_origin(url, kind, full_url=True),
                    limit=settings.LLM_MAX_RESPONSE_BYTES, local_loopback=kind == ProviderKind.OLLAMA,
                )
                async with httpx.AsyncClient(transport=transport, trust_env=False, follow_redirects=False,
                                             timeout=httpx.Timeout(settings.LLM_TIMEOUT_SECONDS, connect=3)) as session:
                    response = await session.post(endpoint, json=body, headers={"Accept-Encoding": "identity", **headers})
                    if response.status_code >= 500:
                        raise UpstreamUnavailable
                    return response
        except (httpx.TransportError, httpcore.NetworkError, httpcore.TimeoutException, httpcore.ProtocolError,
                httpcore.ProxyError, httpcore.UnsupportedProtocol, OSError):
            raise UpstreamUnavailable from None
