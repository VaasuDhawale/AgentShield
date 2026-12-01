"""Backend-for-Frontend (BFF) Session Management.

Implements secure session storage, rotation, and revocation:
- Secure HttpOnly, SameSite cookies (tokens are never exposed to browser localStorage)
- CSRF token binding per session
- Tenant switching within active sessions
- Redis-backed storage with resilient in-memory fallback
"""

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional

from app.auth.crypto import (
    decrypt_integration_credential,
    encrypt_integration_credential,
    generate_secure_token,
)
from app.core.config import settings
from app.core.exceptions import AgentShieldError
from app.core.logging import logger
from app.core.redis import get_redis_client


@dataclass
class SessionData:
    session_id: str
    user_id: str
    email: str
    active_tenant_id: str
    access_token: str
    refresh_token: Optional[str]
    csrf_token: str
    created_at: float
    expires_at: float


class SessionStore:
    """Session management with Redis backend and in-memory fallback."""

    def __init__(self, default_ttl_seconds: int = 1800) -> None:
        self.default_ttl_seconds = default_ttl_seconds
        # In-memory dictionary for fallback / unit tests
        self._memory_store: Dict[str, Dict[str, Any]] = {}

    def _redis_key(self, session_id: str) -> str:
        digest = hashlib.sha256(session_id.encode("ascii")).hexdigest()
        return f"session:v2:{digest}"

    def _seal(self, session_id: str, data: dict[str, Any]) -> str:
        return encrypt_integration_credential(json.dumps(data), associated_data=self._redis_key(session_id).encode())

    async def create_session(
        self,
        user_id: str,
        email: str,
        active_tenant_id: str,
        access_token: str,
        refresh_token: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
    ) -> SessionData:
        """Creates a new session with an attached CSRF token."""
        session_id = generate_secure_token(32)
        csrf_token = generate_secure_token(32)
        now = time.time()
        ttl = ttl_seconds or self.default_ttl_seconds
        expires_at = now + ttl

        session_data = SessionData(
            session_id=session_id,
            user_id=user_id,
            email=email,
            active_tenant_id=active_tenant_id,
            access_token=access_token,
            refresh_token=refresh_token,
            csrf_token=csrf_token,
            created_at=now,
            expires_at=expires_at,
        )

        data_dict = asdict(session_data)

        try:
            redis = await get_redis_client()
            if redis is not None:
                await redis.setex(
                    self._redis_key(session_id),
                    ttl,
                    self._seal(session_id, data_dict),
                )
                return session_data
            if settings.ENVIRONMENT.value not in ("development", "test"):
                raise RuntimeError("Redis is required for sessions")
        except Exception as exc:
            logger.warning("Redis session write failed (%s)", type(exc).__name__)
            raise AgentShieldError("Session storage is unavailable", "SESSION_STORAGE_UNAVAILABLE", 503) from None

        if len(self._memory_store) >= 4096:
            self._memory_store = {key: entry for key, entry in self._memory_store.items() if entry["expires_at"] > now}
            if len(self._memory_store) >= 4096:
                raise AgentShieldError("Session storage is at capacity", "SESSION_STORAGE_UNAVAILABLE", 503)
        self._memory_store[session_id] = data_dict
        return session_data

    async def get_session(self, session_id: str, *, authoritative: bool = False) -> Optional[SessionData]:
        """Retrieves and validates active session."""
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", session_id):
            return None

        data_dict: Optional[Dict[str, Any]] = None

        # Check Redis first
        try:
            redis = await get_redis_client()
            if redis is not None:
                val = await redis.get(self._redis_key(session_id))
                if val:
                    data_dict = json.loads(decrypt_integration_credential(
                        val, associated_data=self._redis_key(session_id).encode(),
                    ))
                    if not isinstance(data_dict, dict) or data_dict.get("session_id") != session_id:
                        return None
                elif authoritative:
                    return None
            elif settings.ENVIRONMENT.value in ("staging", "production"):
                raise RuntimeError("Redis is required for sessions")
        except Exception:
            logger.warning("Redis session read failed")
            if settings.ENVIRONMENT.value in ("staging", "production"):
                raise AgentShieldError("Session storage is unavailable", "SESSION_STORAGE_UNAVAILABLE", 503) from None
            if authoritative:
                return None

        # Check in-memory fallback
        if not data_dict and session_id in self._memory_store:
            data_dict = self._memory_store[session_id]

        if not data_dict:
            return None

        # Check expiration
        now = time.time()
        if now > data_dict.get("expires_at", 0):
            await self.revoke_session(session_id)
            return None

        return SessionData(**data_dict)

    async def update_tenant(self, session_id: str, new_tenant_id: str) -> Optional[SessionData]:
        """Switches the active tenant within the session."""
        session = await self.get_session(session_id, authoritative=True)
        if not session:
            return None

        session.active_tenant_id = new_tenant_id
        data_dict = asdict(session)
        try:
            redis = await get_redis_client()
            if redis is not None:
                updated = await redis.set(self._redis_key(session_id), self._seal(session_id, data_dict), xx=True, keepttl=True)
                return session if updated else None
            if settings.ENVIRONMENT.value not in ("development", "test"):
                return None
        except Exception:
            raise AgentShieldError("Session storage is unavailable", "SESSION_STORAGE_UNAVAILABLE", 503) from None

        if session_id not in self._memory_store:
            return None
        self._memory_store[session_id] = data_dict
        return session

    async def revoke_session(self, session_id: str) -> bool:
        """Revokes and invalidates session."""
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", session_id):
            return False
        revoked = False
        try:
            redis = await get_redis_client()
            if redis is not None:
                res = await redis.delete(self._redis_key(session_id))
                revoked = bool(res)
            elif settings.ENVIRONMENT.value in ("staging", "production"):
                raise RuntimeError("Redis is required for session revocation")
        except Exception:
            raise AgentShieldError("Session storage is unavailable", "SESSION_STORAGE_UNAVAILABLE", 503) from None

        if session_id in self._memory_store:
            del self._memory_store[session_id]
            revoked = True

        return revoked


# Global session store instance
session_store = SessionStore()
