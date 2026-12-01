"""Deliver minimal reviewed notifications to exact operator-configured endpoints."""

from asyncio import timeout
from ipaddress import ip_address
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from app.core.config import settings
from app.core.destinations import Destination, parse_destination
from app.integrations.mcp.transport import PinnedHTTPTransport
from app.models.intelligence import SecurityAlert


def _checked_endpoint(url: str) -> Destination:
    origin = parse_destination(url)
    parts = urlsplit(url)
    scheme, host, port = origin
    if (len(url) > 512 or scheme != "https" or port != 443 or not parts.path.startswith("/")
            or "?" in url or "#" in url or "." not in host or host.endswith((".local", ".localhost", ".internal"))):
        raise ValueError("Alert webhook requires an approved public HTTPS endpoint")
    try:
        ip_address(host)
    except ValueError:
        return origin
    raise ValueError("Alert webhook requires a DNS hostname")


def approved_endpoint(tenant_id: UUID) -> str | None:
    secret = settings.ALERT_WEBHOOK_ENDPOINTS.get(tenant_id)
    if secret is None:
        return None
    endpoint = secret.get_secret_value()
    try:
        _checked_endpoint(endpoint)
        return str(httpx.URL(endpoint))
    except (ValueError, httpx.InvalidURL):
        return None


async def deliver_alert(endpoint: str, row: SecurityAlert) -> bool:
    payload = {
        "alert_id": str(row.id), "event_type": row.event_type,
        "severity": row.severity, "occurrences": row.count,
    }
    request = httpx.Request(
        "POST", endpoint, json=payload, headers={"Accept-Encoding": "identity", "Idempotency-Key": str(row.id)},
    )
    async with timeout(5), PinnedHTTPTransport(
        endpoint, check=_checked_endpoint, limit=4096, local_loopback=False,
    ) as transport:
        response = await transport.handle_async_request(request)
        try:
            return response.is_success
        finally:
            await response.aclose()
