"""Check the loopback development stack through its published proxy ports."""

import json
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(url: str, expected: int, *, method: str = "GET") -> bytes:
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(Request(url, method=method), timeout=10) as response:
            status, content = response.status, response.read(262_144)
    except HTTPError as response:
        with response:
            status, content = response.status, response.read(262_144)
    if status != expected:
        raise RuntimeError(f"{url} returned HTTP {status}, expected HTTP {expected}")
    return content


def main() -> None:
    console = "http://127.0.0.1:3000"
    probe(console + "/", 200)
    ready = json.loads(probe(console + "/health/ready", 200))
    if {name for name, result in ready["dependencies"].items() if result["status"] == "UP"} != {
        "postgresql", "redis",
    }:
        raise RuntimeError("PostgreSQL and Redis must both report ready")
    probe(console + "/metrics", 404)
    probe(console + "/api/v1/executions/00000000-0000-4000-8000-000000000001/execute", 401, method="POST")
    metadata = json.loads(probe("http://127.0.0.1:8080/realms/agentshield/.well-known/openid-configuration", 200))
    if not metadata["issuer"].endswith("/realms/agentshield"):
        raise RuntimeError("Unexpected development identity realm")
    print("Verified the console, gateway dependencies, executor authentication, and Keycloak realm")


if __name__ == "__main__":
    main()
