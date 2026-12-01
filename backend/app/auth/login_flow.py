"""Short-lived, single-use OIDC flows bound to an HttpOnly browser cookie."""

from time import monotonic

from pydantic import BaseModel

from app.auth.crypto import (
    decrypt_integration_credential,
    encrypt_integration_credential,
    generate_secure_token,
)
from app.core.config import settings
from app.core.exceptions import AgentShieldError
from app.core.redis import get_redis_client

FLOW_TTL = 300
FLOW_COOKIE = "ash_oidc"
_local_flows: dict[str, tuple[float, str]] = {}


class LoginFlow(BaseModel):
    state: str
    verifier: str
    redirect_uri: str


async def store_flow(flow: LoginFlow) -> str:
    identifier = generate_secure_token(32)
    try:
        redis = await get_redis_client()
        if redis is not None:
            key = f"oidc:v2:{identifier}"
            await redis.setex(key, FLOW_TTL, encrypt_integration_credential(flow.model_dump_json(), associated_data=key.encode()))
        elif settings.ENVIRONMENT.value in {"development", "test"}:
            now = monotonic()
            for key in tuple(_local_flows):
                if _local_flows[key][0] <= now:
                    _local_flows.pop(key)
            if len(_local_flows) >= 1024:
                raise RuntimeError("Local login flow limit reached")
            _local_flows[identifier] = (now + FLOW_TTL, flow.model_dump_json())
        else:
            raise RuntimeError("Redis is required for OIDC state")
    except Exception:
        raise AgentShieldError("Sign-in is temporarily unavailable", "AUTH_STATE_UNAVAILABLE", 503) from None
    return identifier


async def consume_flow(identifier: str | None) -> LoginFlow | None:
    if not identifier or len(identifier) > 128 or not identifier.replace("-", "").replace("_", "").isalnum():
        return None
    try:
        redis = await get_redis_client()
        if redis is not None:
            key = f"oidc:v2:{identifier}"
            sealed = await redis.getdel(key)
            encoded = decrypt_integration_credential(sealed, associated_data=key.encode()) if sealed else None
        elif settings.ENVIRONMENT.value in {"development", "test"}:
            entry = _local_flows.pop(identifier, None)
            encoded = entry[1] if entry and entry[0] > monotonic() else None
        else:
            raise RuntimeError("Redis is required for OIDC state")
        return LoginFlow.model_validate_json(encoded) if encoded else None
    except Exception:
        raise AgentShieldError("Sign-in is temporarily unavailable", "AUTH_STATE_UNAVAILABLE", 503) from None
