"""Origin-restricted MCP HTTP transport with DNS pinning and verified TLS."""

import asyncio
import socket
import ssl
from collections.abc import AsyncIterator, Callable, Iterable
from ipaddress import ip_address, ip_network
from typing import Never
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx
from httpcore._backends.base import SOCKET_OPTION as SocketOption

from app.core.config import EnvironmentType, settings
from app.core.destinations import Destination, parse_destination

_TEST_HOST = "mcp.loopback.test"
_IPV6_TRANSLATION_NETWORKS = (ip_network("64:ff9b::/96"), ip_network("64:ff9b:1::/48"))


class MCPEgressDenied(ValueError):
    pass


def _test_loopback(host: str) -> bool:
    return settings.ENVIRONMENT == EnvironmentType.TEST and settings.MCP_TEST_LOOPBACK and host == _TEST_HOST


def checked_endpoint(url: str) -> Destination:
    try:
        origin = parse_destination(url)
        parts = urlsplit(url)
        allowlist = {parse_destination(entry, policy_entry=True) for entry in settings.MCP_ALLOWED_ORIGINS}
    except ValueError:
        raise MCPEgressDenied("Invalid MCP endpoint or origin allowlist") from None
    scheme, host, _ = origin
    if (
        origin not in allowlist or parts.query or parts.fragment or not scheme
        or (scheme != "https" and not _test_loopback(host))
    ):
        raise MCPEgressDenied("MCP destination is outside the approved HTTPS origins")
    if host in {"localhost", "metadata.google.internal"} or host.endswith((".localhost", ".local")):
        raise MCPEgressDenied("MCP destination is prohibited")
    try:
        ip_address(host)
    except ValueError:
        pass
    else:
        _checked_ip(host, test_loopback=False)
    return origin


def _checked_ip(value: str, *, test_loopback: bool) -> str:
    address = ip_address(value)
    if test_loopback and str(address) == "127.0.0.1":
        return str(address)
    if (
        not address.is_global or address.is_multicast or address.is_reserved or getattr(address, "is_site_local", False)
        or getattr(address, "scope_id", None) or getattr(address, "ipv4_mapped", None)
        or getattr(address, "sixtofour", None) or getattr(address, "teredo", None)
        or any(address in network for network in _IPV6_TRANSLATION_NETWORKS)
        or any(address in ip_network(network) for network in settings.EGRESS_BLOCKED_NETWORKS)
    ):
        raise MCPEgressDenied("MCP address violates the network egress policy")
    return str(address)


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, origin: Destination, *, local_loopback: bool | None = None) -> None:
        self.origin = origin
        self.backend = httpcore.AnyIOBackend()
        self.local_loopback = local_loopback

    async def connect_tcp(self, host: str, port: int, timeout: float | None=None, local_address: str | None=None, socket_options: Iterable[SocketOption] | None=None) -> httpcore.AsyncNetworkStream:
        if (host, port) != self.origin[1:]:
            raise MCPEgressDenied("MCP connection origin changed")
        test_loopback = _test_loopback(host) if self.local_loopback is None else self.local_loopback
        async with asyncio.timeout(timeout):
            if test_loopback:
                addresses = ["127.0.0.1"]
            else:
                results = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
                addresses = list(dict.fromkeys(result[4][0] for result in results))
            if not addresses or len(addresses) > 16:
                raise MCPEgressDenied("MCP DNS answers are missing or exceed the limit")
            verified = [_checked_ip(address, test_loopback=test_loopback) for address in addresses]
            # Give the socket a numeric address. TLS still uses the original HTTP origin for SNI.
            stream = await self.backend.connect_tcp(verified[0], port, timeout, None, socket_options)
            try:
                peer = stream.get_extra_info("server_addr")
                if not peer or _checked_ip(peer[0], test_loopback=test_loopback) != verified[0] or peer[1] != port:
                    raise MCPEgressDenied("MCP connection peer differs from the pinned address")
            except BaseException:
                await stream.aclose()
                raise
            return stream

    async def connect_unix_socket(self, *args: object, **kwargs: object) -> Never:
        raise MCPEgressDenied("MCP Unix-socket transport is disabled")

    async def sleep(self, seconds: float) -> None:
        await self.backend.sleep(seconds)


class _BoundedStream(httpx.AsyncByteStream):
    def __init__(self, response: httpcore.Response, transport: "PinnedHTTPTransport") -> None:
        self.response = response
        self.transport = transport

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for chunk in self.response.aiter_stream():
                self.transport.remaining -= len(chunk)
                if self.transport.remaining < 0:
                    raise MCPEgressDenied("MCP response exceeds the exchange size limit")
                yield chunk
        finally:
            await self.aclose()

    async def aclose(self) -> None:
        await self.response.aclose()


class PinnedHTTPTransport(httpx.AsyncBaseTransport):
    def __init__(self, endpoint: str, *, check: Callable[[str], Destination], limit: int,
                 local_loopback: bool | None = None) -> None:
        self.check = check
        self.origin = check(endpoint)
        self.endpoint = httpx.URL(endpoint)
        self.remaining = limit
        self.pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl.create_default_context(), max_connections=2, max_keepalive_connections=0,
            retries=0, network_backend=PinnedNetworkBackend(self.origin, local_loopback=local_loopback),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url != self.endpoint or self.check(str(request.url)) != self.origin:
            raise MCPEgressDenied("MCP request left its registered resource")
        upstream = await self.pool.handle_async_request(httpcore.Request(
            method=request.method, headers=request.headers.raw, content=request.stream,
            url=httpcore.URL(scheme=request.url.raw_scheme, host=request.url.raw_host,
                             port=request.url.port, target=request.url.raw_path),
            extensions=request.extensions,
        ))
        headers = httpx.Headers(upstream.headers)
        try:
            if 300 <= upstream.status < 400:
                if location := headers.get("Location"):
                    self.check(urljoin(str(self.endpoint), location))
                raise MCPEgressDenied("MCP redirects are disabled; register the final endpoint")
            if headers.get("Content-Encoding", "identity").lower() != "identity":
                raise MCPEgressDenied("MCP response compression is disabled")
            if "Content-Length" in headers and int(headers["Content-Length"]) > self.remaining:
                raise MCPEgressDenied("MCP response exceeds the exchange size limit")
        except BaseException:
            await upstream.aclose()
            raise
        return httpx.Response(upstream.status, headers=headers, stream=_BoundedStream(upstream, self),
                              extensions=upstream.extensions)

    async def aclose(self) -> None:
        await self.pool.aclose()


class MCPTransport(PinnedHTTPTransport):
    def __init__(self, endpoint: str) -> None:
        super().__init__(endpoint, check=checked_endpoint, limit=settings.MCP_MAX_RESPONSE_BYTES)
