"""Parse declarative destination targets without contacting the network."""

import re
from ipaddress import ip_address
from urllib.parse import urlsplit

Destination = tuple[str, str, int | None]
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def parse_destination(value: str, *, policy_entry: bool = False) -> Destination:
    if not value or any(ch.isspace() or ord(ch) < 32 for ch in value) or "\\" in value:
        raise ValueError("Invalid destination")
    try:
        return "", str(ip_address(value)), None
    except ValueError:
        pass

    parsed = urlsplit(value if "://" in value else f"//{value}")
    if parsed.scheme not in ("", "http", "https") or not parsed.hostname or "@" in parsed.netloc:
        raise ValueError("Destination must be a host or HTTP(S) URL without user information")
    if (policy_entry or not parsed.scheme) and (
        parsed.path not in ("", "/") or parsed.query or parsed.fragment
    ):
        raise ValueError("Destination policy entries must specify a host or origin")

    host = parsed.hostname.rstrip(".")
    try:
        host = str(ip_address(host))
    except ValueError:
        if len(host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError("Invalid destination hostname") from None

    default_port = {"http": 80, "https": 443}.get(parsed.scheme)
    return parsed.scheme, host, parsed.port if parsed.port is not None else default_port


def destination_matches(target: Destination, entry: Destination) -> bool:
    scheme, host, port = entry
    return host == target[1] and (not scheme or scheme == target[0]) and (port is None or port == target[2])
