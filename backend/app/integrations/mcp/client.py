"""Official MCP SDK client for vetted, structured upstream tools."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.metadata import version
from typing import TYPE_CHECKING, Any
from uuid import UUID

import httpx
from jsonschema import Draft202012Validator
from referencing import Registry

from app.core.config import settings
from app.integrations.mcp.transport import MCPTransport
from app.observability.telemetry import observed
from app.schemas.dlp import DLPScanStatus
from app.security.approvals.service import canonicalize_json
from app.security.dlp.engine import run_dlp_scan
from app.security.injection.rules import run_deterministic_rules
from app.security.jailbreak.detector import detect_jailbreak_and_extraction

if TYPE_CHECKING:
    from mcp import ClientSession
    from mcp.types import Tool

SDK_VERSION = "1.30.0"
GATEWAY_PROTOCOLS = frozenset({"2025-06-18", "2025-11-25"})
_TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,120}")
_LIMITER = asyncio.BoundedSemaphore(settings.MCP_MAX_CONCURRENCY)


class MCPGatewayError(RuntimeError):
    """A safe error that never includes upstream content or credentials."""


class SchemaChanged(MCPGatewayError):
    pass


def supported_protocols() -> tuple[str, ...]:
    try:
        from mcp.shared.version import SUPPORTED_PROTOCOL_VERSIONS
        from mcp.types import LATEST_PROTOCOL_VERSION

        if version("mcp") != SDK_VERSION or LATEST_PROTOCOL_VERSION != "2025-11-25":
            raise MCPGatewayError("Unverified MCP SDK release")
        if not GATEWAY_PROTOCOLS.issubset(SUPPORTED_PROTOCOL_VERSIONS):
            raise MCPGatewayError("Required MCP protocol revisions are unavailable")
    except ImportError:
        raise MCPGatewayError("Official MCP SDK is unavailable") from None
    return tuple(SUPPORTED_PROTOCOL_VERSIONS)


def _restricted_schema(node: object, *, depth: int = 0) -> None:
    if depth > 24:
        raise MCPGatewayError("MCP schema nesting exceeds the limit")
    if isinstance(node, dict):
        forbidden = {"$ref", "$dynamicRef", "$recursiveRef", "$id", "$schema", "pattern", "patternProperties"}
        if forbidden.intersection(node):
            raise MCPGatewayError("MCP schema references, dialect switches, and regular expressions are unsupported")
        for value in node.values():
            _restricted_schema(value, depth=depth + 1)
    elif isinstance(node, list):
        for value in node:
            _restricted_schema(value, depth=depth + 1)


def validate_schema_value(schema: dict[str, Any], value: dict[str, Any]) -> None:
    _restricted_schema(schema)
    Draft202012Validator(schema, registry=Registry()).validate(value)


def _inspection(tenant_id: UUID, text: str, *, metadata: bool = False) -> None:
    if run_deterministic_rules(text) or detect_jailbreak_and_extraction(text):
        raise MCPGatewayError("MCP content rejected by prompt-injection inspection")
    if metadata:
        result = run_dlp_scan(text, tenant_id)
        if result.status == DLPScanStatus.ERROR_FAIL_CLOSED or result.findings:
            raise MCPGatewayError("MCP tool metadata rejected by sensitive-data inspection")


def _tool_manifest(tenant_id: UUID, tool: 'Tool', protocol: str) -> dict[str, Any]:
    if not _TOOL_NAME.fullmatch(tool.name) or not isinstance(tool.outputSchema, dict):
        raise MCPGatewayError("MCP tool requires a valid name and a structured output schema")
    manifest = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    if tool.execution is not None and tool.execution.taskSupport == "required":
        raise MCPGatewayError("MCP task execution is unsupported")
    for schema in (tool.inputSchema, tool.outputSchema):
        if not isinstance(schema, dict) or schema.get("type") != "object":
            raise MCPGatewayError("MCP inputs and outputs must be JSON objects")
        _restricted_schema(schema)
        Draft202012Validator.check_schema(schema)
    canonical = canonicalize_json({"protocol": protocol, "tool": manifest})
    _inspection(tenant_id, canonical, metadata=True)
    return {"protocol": protocol, "tool": manifest, "digest": hashlib.sha256(canonical.encode()).hexdigest()}


@asynccontextmanager
async def _session(endpoint: str, token: str) -> AsyncIterator[tuple[ClientSession, str]]:
    supported_protocols()
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    # SDK parse errors and debug messages can contain untrusted tool content.
    sdk_logger = logging.getLogger("mcp")
    sdk_logger.propagate = False
    if not sdk_logger.handlers:
        sdk_logger.addHandler(logging.NullHandler())
    async with asyncio.timeout(settings.MCP_TIMEOUT_SECONDS), _LIMITER:
        async with httpx.AsyncClient(
            transport=MCPTransport(endpoint), trust_env=False, follow_redirects=False,
            timeout=httpx.Timeout(settings.MCP_TIMEOUT_SECONDS),
            headers={"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"},
        ) as http_client:
            async with streamable_http_client(endpoint, http_client=http_client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    handshake = await session.initialize()
                    protocol = handshake.protocolVersion
                    if not isinstance(protocol, str) or protocol not in GATEWAY_PROTOCOLS or handshake.capabilities.tools is None:
                        raise MCPGatewayError("MCP server does not support the required tools protocol")
                    yield session, protocol


async def _catalog(session: 'ClientSession', tenant_id: UUID, protocol: str, token: str) -> dict[str, dict[str, Any]]:
    from mcp.types import PaginatedRequestParams

    found: dict[str, dict[str, Any]] = {}
    cursor = None
    seen = set()
    for _ in range(4):
        page = await session.list_tools(params=PaginatedRequestParams(cursor=cursor) if cursor else None)
        for tool in page.tools:
            if tool.name in found or len(found) >= 32:
                raise MCPGatewayError("Duplicate or excessive MCP tool entries")
            manifest = _tool_manifest(tenant_id, tool, protocol)
            if token in canonicalize_json(manifest):
                raise MCPGatewayError("MCP discovery included protected credential material")
            found[tool.name] = manifest
        cursor = page.nextCursor
        if cursor is None:
            return found
        if cursor in seen:
            break
        seen.add(cursor)
    raise MCPGatewayError("MCP tool pagination exceeded the gateway limit")


@observed("mcp.discovery", dependency="mcp")
async def discover(tenant_id: UUID, endpoint: str, token: str) -> dict[str, dict[str, Any]]:
    try:
        async with _session(endpoint, token) as (session, protocol):
            return await _catalog(session, tenant_id, protocol, token)
    except Exception:
        raise MCPGatewayError("MCP tool discovery failed or was rejected") from None


@observed("mcp.call", dependency="mcp")
async def call(tenant_id: UUID, endpoint: str, token: str, reviewed: dict[str, Any], arguments: dict[str, Any]) -> dict[str, Any]:
    name = reviewed["tool"]["name"]
    try:
        async with _session(endpoint, token) as (session, protocol):
            catalog = await _catalog(session, tenant_id, protocol, token)
            if catalog.get(name, {}).get("digest") != reviewed["digest"]:
                # Raised outside the SDK task group below to preserve the public error.
                result = None
            else:
                validate_schema_value(reviewed["tool"]["inputSchema"], arguments)
                result = await session.call_tool(name, arguments)
                if result.isError or not isinstance(result.structuredContent, dict):
                    raise MCPGatewayError("MCP tool did not return a structured success result")
                if any(item.type != "text" for item in result.content):
                    raise MCPGatewayError("MCP returned an unsupported content type")
                result_text = result.model_dump_json()
                if token in result_text:
                    raise MCPGatewayError("MCP result included protected credential material")
                _inspection(tenant_id, result_text)
                validate_schema_value(reviewed["tool"]["outputSchema"], result.structuredContent)
        if result is None:
            raise SchemaChanged("MCP tool metadata changed and requires review")
        if result.structuredContent is None:
            raise MCPGatewayError("MCP tool returned no structured result")
        return result.structuredContent
    except SchemaChanged:
        raise
    except Exception:
        raise MCPGatewayError("MCP call failed or was rejected") from None
