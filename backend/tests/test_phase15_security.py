"""Regression coverage for Phase 15 production boundaries."""

import asyncio
import base64
import hashlib
import importlib
import json
import logging
import threading
import time
import uuid
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr, ValidationError

from app.auth.crypto import decrypt_integration_credential, encrypt_integration_credential
from app.auth.jwt import JWTValidationError, jwt_validator
from app.auth.rate_limiter import SlidingWindowRateLimiter, limit_identity
from app.auth.session import SessionStore
from app.core.config import EnvironmentType, Settings, settings
from app.core.exceptions import AgentShieldError
from app.core.logging import JSONLogFormatter
from app.integrations.mcp.transport import MCPEgressDenied, _checked_ip
from app.security import ml_classifier


@pytest.fixture(scope="module")
def FIXTURE_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def FIXTURE_issuer(monkeypatch, FIXTURE_signing_key):
    key = FIXTURE_signing_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    monkeypatch.setattr(settings, "KEYCLOAK_JWT_PUBLIC_KEYS", {"fixture-key": key})
    monkeypatch.setattr(settings, "KEYCLOAK_PUBLIC_URL", "https://id.example.test")
    return "https://id.example.test/realms/agentshield"


def _FIXTURE_signed_access_token(signing_key, claims):
    def encode(value):
        return base64.urlsafe_b64encode(value).decode().rstrip("=")

    header = encode(json.dumps({"alg": "RS256", "kid": "fixture-key", "typ": "JWT"}).encode())
    payload = encode(json.dumps(claims).encode())
    data = f"{header}.{payload}"
    sig = signing_key.sign(data.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{data}.{encode(sig)}"


def test_pinned_rsa_accepts_only_complete_access_token_claims(FIXTURE_signing_key, FIXTURE_issuer, monkeypatch):
    now = int(time.time())
    claims = {"iss": FIXTURE_issuer, "aud": [settings.KEYCLOAK_CLIENT_ID], "sub": "fixture-sub",
              "exp": now + 120, "iat": now, "typ": "Bearer"}
    token = _FIXTURE_signed_access_token(FIXTURE_signing_key, claims)
    assert jwt_validator.decode_and_verify(token)["sub"] == "fixture-sub"

    for required in ("iss", "aud", "sub", "iat", "exp", "typ"):
        incomplete = {key: value for key, value in claims.items() if key != required}
        with pytest.raises(JWTValidationError):
            jwt_validator.decode_and_verify(_FIXTURE_signed_access_token(FIXTURE_signing_key, incomplete))

    for update in ({"typ": "ID"}, {"exp": float("inf")}, {"nbf": now + 120}, {"aud": 5}):
        with pytest.raises(JWTValidationError):
            jwt_validator.decode_and_verify(_FIXTURE_signed_access_token(FIXTURE_signing_key, {**claims, **update}))

    monkeypatch.setattr(settings, "KEYCLOAK_JWT_PUBLIC_KEYS", {})
    with pytest.raises(JWTValidationError):
        jwt_validator.decode_and_verify(token)


async def test_request_limits_reject_declared_and_chunked_bodies_before_dispatch(app, monkeypatch):
    monkeypatch.setattr(settings, "HTTP_MAX_BODY_BYTES", 1024)
    calls = []

    @app.post("/fixture/body")
    async def FIXTURE_handler():
        calls.append(True)
        return {"accepted": True}

    async def FIXTURE_chunks():
        yield b"a" * 700
        yield b"b" * 400

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        declared = await client.post("/fixture/body", content=b"a" * 1100)
        streamed = await client.post("/fixture/body", content=FIXTURE_chunks())
        encoded = await client.post("/fixture/body", headers={"Content-Encoding": "gzip"}, content=b"fixture")
        for response in (declared, streamed, encoded):
            assert response.headers["Content-Security-Policy"].startswith("default-src 'none'")
            assert response.headers["Cache-Control"] == "no-store"
        assert declared.status_code == streamed.status_code == 413
        assert encoded.status_code == 415
        assert calls == []
        assert (await client.post("/fixture/body", content=b"small")).status_code == 200
        assert calls == [True]


async def test_production_failure_does_not_return_or_log_exception_data(monkeypatch, capsys):
    from app.main import create_app

    monkeypatch.setattr(settings, "ENVIRONMENT", EnvironmentType.PRODUCTION)
    app = create_app()

    @app.get("/fixture/failure")
    async def FIXTURE_handler():
        raise RuntimeError("private-fixture-value")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client:
        response = await client.get("/fixture/failure", headers={"X-Request-ID": "incoming-fixture-id"})
        assert (await client.get("/docs")).status_code == 404
    assert response.status_code == 500
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
    assert response.headers["X-Correlation-ID"] != "incoming-fixture-id"
    assert len(response.headers.get_list("X-Trace-Id")) == 1
    assert "private-fixture-value" not in response.text
    assert "private-fixture-value" not in capsys.readouterr().out


def test_credentials_support_key_overlap_with_context_binding(monkeypatch):
    context = b"fixture-tenant-a"
    legacy = encrypt_integration_credential("fixture-value", associated_data=context)
    monkeypatch.setattr(settings, "CREDENTIAL_KEYS", {
        "old": SecretStr("16" * 32), "next": SecretStr("32" * 32),
    })
    monkeypatch.setattr(settings, "CREDENTIAL_ACTIVE_KEY_ID", "old")
    previous = encrypt_integration_credential("fixture-value", associated_data=context)
    monkeypatch.setattr(settings, "CREDENTIAL_ACTIVE_KEY_ID", "next")
    current = encrypt_integration_credential("fixture-value", associated_data=context)
    assert current.startswith("next.") and previous.startswith("old.")
    for sealed in (legacy, previous, current):
        assert decrypt_integration_credential(sealed, associated_data=context) == "fixture-value"
        with pytest.raises(InvalidTag):
            decrypt_integration_credential(sealed, associated_data=b"fixture-tenant-b")


def test_pinned_transport_rejects_ipv6_translation_ranges():
    for address in ("64:ff9b::1", "64:ff9b:1::1"):
        with pytest.raises(MCPEgressDenied):
            _checked_ip(address, test_loopback=False)


async def test_redis_session_records_hide_tokens_and_cannot_be_replayed(monkeypatch):
    module = importlib.import_module("app.auth.session")
    records = {}

    class FIXTURE_Redis:
        async def setex(self, key, ttl, value):
            records[key] = value

        async def get(self, key):
            return records.get(key)

        async def delete(self, key):
            return records.pop(key, None) is not None

    async def FIXTURE_redis():
        return FIXTURE_Redis()

    monkeypatch.setattr(module, "get_redis_client", FIXTURE_redis)
    store = SessionStore()
    one = await store.create_session("fixture-user", "fixture@example.test", "fixture-tenant", "fixture-token")
    two = await store.create_session("fixture-user", "fixture@example.test", "fixture-tenant", "fixture-token")
    first, second = tuple(records)
    assert one.session_id not in first
    assert "fixture-token" not in records[first]
    assert (await store.get_session(one.session_id, authoritative=True)).access_token == "fixture-token"
    records[second] = records[first]
    assert await store.get_session(two.session_id, authoritative=True) is None
    assert await store.revoke_session(one.session_id)
    assert await store.update_tenant(one.session_id, "other") is None


@pytest.mark.parametrize("alias", ["/v1", "/api"])
async def test_rate_limit_endpoint_aliases_share_budget_and_production_fails_closed(monkeypatch, alias):
    from starlette.requests import Request

    module = importlib.import_module("app.auth.rate_limiter")

    async def FIXTURE_no_redis():
        return None

    monkeypatch.setattr(module, "get_redis_client", FIXTURE_no_redis)
    monkeypatch.setattr(module, "rate_limiter", SlidingWindowRateLimiter())
    monkeypatch.setattr(settings, "API_V1_STR", alias)
    monkeypatch.setattr(settings, "ENDPOINT_REQUESTS_PER_MINUTE", 1)
    tenant = uuid.uuid4()
    regular = Request({"type": "http", "method": "POST", "route": SimpleNamespace(path=f"{alias}/example/{{resource}}")})
    canonical = Request({"type": "http", "method": "POST", "route": SimpleNamespace(path="/api/v1/example/{resource}")})
    await limit_identity(regular, tenant, "fixture-user")
    with pytest.raises(AgentShieldError) as limited:
        await limit_identity(canonical, tenant, "fixture-user")
    assert limited.value.status_code == 429
    await limit_identity(canonical, tenant, "other-fixture-user")
    monkeypatch.setattr(settings, "ENVIRONMENT", EnvironmentType.PRODUCTION)
    with pytest.raises(AgentShieldError) as unavailable:
        await limit_identity(canonical, tenant, "fixture-user")
    assert unavailable.value.status_code == 503


def test_production_tls_and_mounted_credentials(tmp_path):
    passwords = {"SECRET_KEY": "48" * 32, "POSTGRES_PASSWORD": "test-fixture-Db-@:/#?",
                 "REDIS_PASSWORD": "test-fixture-Redis-@:/#?", "KEYCLOAK_CLIENT_SECRET": "identity-fixture-secret"}
    for name, value in passwords.items():
        (tmp_path / name).write_text(value, encoding="utf-8")
    (tmp_path / "CREDENTIAL_KEYS").write_text(json.dumps({"active": "52" * 32}), encoding="utf-8")
    options = {
        "ENVIRONMENT": EnvironmentType.PRODUCTION, "SECRETS_DIRECTORY": tmp_path,
        "POSTGRES_USE_SSL": True, "REDIS_SSL": True, "CREDENTIAL_ACTIVE_KEY_ID": "active",
        "KEYCLOAK_SERVER_URL": "https://id.example.test", "CORS_ORIGINS": ["https://console.example.test"],
        "OIDC_REDIRECT_URIS": ["https://console.example.test/auth/callback"],
    }
    production = Settings(**options)
    assert "ssl=verify-full" in production.async_database_url
    assert "@" not in production.async_database_url.split("@", 1)[0]
    assert "%40%3A%2F%23%3F" in production.redis_url
    assert production.CREDENTIAL_KEYS["active"].get_secret_value() == "52" * 32
    with pytest.raises(ValidationError, match="require database and Redis TLS"):
        Settings(**{**options, "REDIS_SSL": False})


def test_recursive_log_redaction_and_classifier_hash(tmp_path):
    record = logging.LogRecord("fixture", logging.WARNING, __file__, 1,
                               "Bearer fixture-token for fixture@example.test", (), None)
    record.extra_fields = {"nested": [{"authorization": "fixture-authorization", "safe": "audit-event"}]}
    output = JSONLogFormatter().format(record)
    assert all(value not in output for value in ("fixture-token", "fixture@example.test", "fixture-authorization"))
    assert "audit-event" in output

    artifact = tmp_path / "model.onnx"
    artifact.write_bytes(b"fixture-model")
    approved = hashlib.sha256(b"fixture-model").hexdigest()
    assert ml_classifier._verified_artifact(artifact, approved, 32) == b"fixture-model"
    with pytest.raises(ValueError):
        ml_classifier._verified_artifact(artifact, approved, 8)
    artifact.write_bytes(b"changed-model")
    with pytest.raises(ValueError):
        ml_classifier._verified_artifact(artifact, approved, 32)


async def test_oidc_circuit_stops_failed_upstream_calls_until_probe(monkeypatch):
    import httpx

    from app.auth import oidc

    now = 100.0
    status = 503
    attempts = []
    client_class = httpx.AsyncClient

    async def FIXTURE_provider(request):
        attempts.append(request.url)
        return httpx.Response(status, stream=httpx.ByteStream(b"{}"))

    def FIXTURE_client(**options):
        return client_class(transport=httpx.MockTransport(FIXTURE_provider), **options)

    monkeypatch.setattr(oidc, "monotonic", lambda: now)
    monkeypatch.setattr(oidc.httpx, "AsyncClient", FIXTURE_client)
    client = oidc.KeycloakOIDCClient()
    for _ in range(6):
        with pytest.raises(oidc.OIDCError):
            await client._request("GET", client.userinfo_endpoint)
    assert len(attempts) == 5
    now = 116.0
    status = 200
    assert (await client._request("GET", client.userinfo_endpoint)).status_code == 200
    assert len(attempts) == 6


async def test_oidc_late_success_cannot_clear_open_circuit_and_probe_is_exclusive(monkeypatch):
    import httpx

    from app.auth import oidc

    now = 100.0
    calls = 0
    started = asyncio.Event()
    release = asyncio.Event()
    probing = asyncio.Event()
    client_class = httpx.AsyncClient

    async def FIXTURE_provider(_request):
        nonlocal calls
        calls += 1
        if calls == 1:
            started.set()
            await release.wait()
            status = 200
        elif calls == 7:
            probing.set()
            await asyncio.Future()
        else:
            status = 503 if calls <= 6 else 200
        return httpx.Response(status, stream=httpx.ByteStream(b"{}"))

    def FIXTURE_client(**options):
        return client_class(transport=httpx.MockTransport(FIXTURE_provider), **options)

    monkeypatch.setattr(oidc, "monotonic", lambda: now)
    monkeypatch.setattr(oidc.httpx, "AsyncClient", FIXTURE_client)
    client = oidc.KeycloakOIDCClient()
    async with asyncio.timeout(3):
        late = asyncio.create_task(client._request("GET", client.userinfo_endpoint))
        try:
            await started.wait()
            for _ in range(5):
                with pytest.raises(oidc.OIDCError):
                    await client._request("GET", client.userinfo_endpoint)
        finally:
            release.set()
            assert (await late).status_code == 200
        with pytest.raises(oidc.OIDCError):
            await client._request("GET", client.userinfo_endpoint)
        assert calls == 6

        now += 16
        probe = asyncio.create_task(client._request("GET", client.userinfo_endpoint))
        try:
            await probing.wait()
            now += 16
            with pytest.raises(oidc.OIDCError):
                await client._request("GET", client.userinfo_endpoint)
            assert calls == 7
        finally:
            probe.cancel()
            with pytest.raises(asyncio.CancelledError):
                await probe
        with pytest.raises(oidc.OIDCError):
            await client._request("GET", client.userinfo_endpoint)
        now += 16
        assert (await client._request("GET", client.userinfo_endpoint)).status_code == 200
        assert calls == 8


async def test_model_circuit_counts_transport_failures_and_isolates_approved_origins(monkeypatch):
    import httpcore
    import httpx

    from app.core.circuit_breaker import CircuitBreaker
    from app.llm import providers

    now = 100.0
    failed_port = 43101
    healthy_port = 43102
    calls = []
    response_status = 429
    monkeypatch.setattr(settings, "LLM_ALLOWED_ORIGINS", [f"http://127.0.0.1:{port}" for port in (failed_port, healthy_port)])
    monkeypatch.setattr(providers, "CircuitBreaker", lambda: CircuitBreaker(clock=lambda: now))

    async def FIXTURE_model(request):
        calls.append(request.url.port)
        if request.url.port == failed_port:
            if response_status == 503:
                raise httpcore.ConnectError("Fixture transport unavailable")
            if response_status != 200:
                return httpx.Response(response_status)
        return httpx.Response(200, json={"done": True, "message": {"content": "Fixture summary"},
                                         "prompt_eval_count": 2, "eval_count": 1})

    def FIXTURE_transport(*_args, **_kwargs):
        return httpx.MockTransport(FIXTURE_model)

    monkeypatch.setattr(providers, "PinnedHTTPTransport", FIXTURE_transport)
    provider = providers.HTTPProvider()
    failed = providers.ModelConfig(providers.ProviderKind.OLLAMA, f"http://127.0.0.1:{failed_port}", "fixture-model")
    healthy = providers.ModelConfig(providers.ProviderKind.OLLAMA, f"http://127.0.0.1:{healthy_port}", "fixture-model")
    messages = [providers.Message(role="user", content="Summarize the fixture note")]

    for _ in range(6):
        with pytest.raises(providers.GenerationError):
            await provider.generate(failed, messages, 8, None)
    assert calls == [failed_port] * 6

    response_status = 503
    for _ in range(6):
        with pytest.raises(providers.GenerationError):
            await provider.generate(failed, messages, 8, None)
    assert calls == [failed_port] * 11
    assert (await provider.generate(healthy, messages, 8, None)).text == "Fixture summary"
    assert calls[-1] == healthy_port

    now += 16
    response_status = 200
    for _ in range(2):
        assert (await provider.generate(failed, messages, 8, None)).text == "Fixture summary"
    assert calls[-2:] == [failed_port, failed_port]


async def test_timed_out_native_inference_keeps_its_concurrency_slot(monkeypatch):
    started = threading.Event()
    released = threading.Event()
    calls = []

    def FIXTURE_inference(text):
        calls.append(text)
        started.set()
        released.wait(2)

    slots = asyncio.BoundedSemaphore(1)
    monkeypatch.setattr(ml_classifier, "_state", ml_classifier.ClassifierState(ml_available=True, slots=slots))
    monkeypatch.setattr(ml_classifier, "_run_inference", FIXTURE_inference)
    try:
        with pytest.raises(TimeoutError):
            await ml_classifier.classify_chunk("first", timeout_ms=100)
        assert started.is_set() and slots.locked()
        with pytest.raises(TimeoutError):
            await ml_classifier.classify_chunk("second", timeout_ms=20)
        assert calls == ["first"]
    finally:
        released.set()
        async with asyncio.timeout(2):
            await slots.acquire()
        slots.release()
