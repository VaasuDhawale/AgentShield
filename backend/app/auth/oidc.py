"""Keycloak OpenID Connect (OIDC) client.

Handles:
- Authorization Code Flow with PKCE (`S256`)
- Token exchange and userinfo fetching
- Session termination / logout
"""

import asyncio
from ssl import create_default_context
from time import monotonic
from typing import Any, Dict
from urllib.parse import urlencode

import httpx
from pydantic import BaseModel, Field, ValidationError

from app.core.circuit_breaker import CircuitBreaker, UpstreamUnavailable
from app.core.config import settings
from app.core.exceptions import AgentShieldError
from app.core.logging import logger


class OIDCError(AgentShieldError):
    """Raised when OIDC provider returns an error."""
    def __init__(self, message: str, code: str = "OIDC_PROVIDER_ERROR") -> None:
        super().__init__(message=message, code=code, status_code=502)


class VerifiedIdentity(BaseModel):
    sub: str = Field(min_length=1, max_length=255)
    email: str = Field(min_length=3, max_length=255, pattern=r"^[^\s@]+@[^\s@]+$")
    email_verified: bool = Field(strict=True)
    name: str | None = Field(default=None, max_length=255)


class ExchangedTokens(BaseModel):
    access_token: str = Field(min_length=1, max_length=32768)
    refresh_token: str | None = Field(default=None, max_length=32768)
    expires_in: int = Field(gt=0)


class KeycloakOIDCClient:
    """Client for Keycloak OpenID Connect flows."""

    def __init__(self) -> None:
        self.server_url = settings.KEYCLOAK_SERVER_URL.rstrip("/")
        self.realm = settings.KEYCLOAK_REALM
        self.client_id = settings.KEYCLOAK_CLIENT_ID
        self.client_secret = settings.KEYCLOAK_CLIENT_SECRET
        self._circuit = CircuitBreaker(clock=monotonic)

    async def _request(self, method: str, url: str, *, data: dict[str, str] | None = None,
                       token: str | None = None) -> httpx.Response:
        headers = {"Accept-Encoding": "identity"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            with self._circuit.attempt():
                return await self._fetch(method, url, data=data, headers=headers)
        except UpstreamUnavailable:
            raise OIDCError("Identity provider is temporarily unavailable") from None

    async def _fetch(
        self, method: str, url: str, *, data: dict[str, str] | None, headers: dict[str, str],
    ) -> httpx.Response:
        try:
            async with asyncio.timeout(5), httpx.AsyncClient(
                timeout=httpx.Timeout(5, connect=2), trust_env=False, follow_redirects=False,
                verify=create_default_context(cafile=settings.KEYCLOAK_CA_CERT) if settings.KEYCLOAK_CA_CERT else True,
            ) as client, client.stream(method, url, data=data, headers=headers) as upstream:
                if upstream.status_code >= 500 or upstream.is_redirect:
                    raise UpstreamUnavailable
                content = bytearray()
                if upstream.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise UpstreamUnavailable
                async for chunk in upstream.aiter_raw():
                    if len(chunk) > 131_072 - len(content):
                        raise UpstreamUnavailable
                    content.extend(chunk)
                return httpx.Response(upstream.status_code, content=bytes(content), request=upstream.request)
        except (httpx.HTTPError, OSError):
            raise UpstreamUnavailable from None

    @property
    def realm_url(self) -> str:
        return f"{self.server_url}/realms/{self.realm}"

    @property
    def auth_endpoint(self) -> str:
        public_url = (settings.KEYCLOAK_PUBLIC_URL or self.server_url).rstrip("/")
        return f"{public_url}/realms/{self.realm}/protocol/openid-connect/auth"

    @property
    def token_endpoint(self) -> str:
        return f"{self.realm_url}/protocol/openid-connect/token"

    @property
    def userinfo_endpoint(self) -> str:
        return f"{self.realm_url}/protocol/openid-connect/userinfo"

    @property
    def logout_endpoint(self) -> str:
        return f"{self.realm_url}/protocol/openid-connect/logout"

    @property
    def jwks_endpoint(self) -> str:
        return f"{self.realm_url}/protocol/openid-connect/certs"

    def get_authorization_url(
        self,
        redirect_uri: str,
        state: str,
        code_challenge: str,
        scope: str = "openid profile email",
    ) -> str:
        """Constructs Keycloak authorization URL with PKCE parameters."""
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "scope": scope,
            "redirect_uri": redirect_uri,
            "state": state,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        return f"{self.auth_endpoint}?{urlencode(params)}"

    async def exchange_code_for_tokens(
        self,
        code: str,
        redirect_uri: str,
        code_verifier: str,
    ) -> ExchangedTokens:
        """Exchanges authorization code and PKCE code_verifier for access and refresh tokens."""
        data = {
            "grant_type": "authorization_code",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        }
        try:
            response = await self._request("POST", self.token_endpoint, data=data)
            if response.status_code != 200:
                logger.warning("OIDC token exchange rejected (HTTP %d)", response.status_code)
                raise OIDCError("Identity provider rejected the authorization code")
            return ExchangedTokens.model_validate_json(response.content)
        except ValidationError:
            raise OIDCError("Invalid identity provider token response") from None

    async def get_verified_identity(self, access_token: str) -> VerifiedIdentity:
        try:
            response = await self._request("GET", self.userinfo_endpoint, token=access_token)
            response.raise_for_status()
            identity = VerifiedIdentity.model_validate_json(response.content)
        except (httpx.HTTPError, ValidationError):
            raise OIDCError("Identity provider could not verify this account") from None
        if not identity.email_verified:
            raise OIDCError("A verified identity provider email is required")
        return identity

    async def refresh_tokens(self, refresh_token: str) -> Dict[str, Any]:
        """Rotates refresh token and obtains fresh access token."""
        data = {
            "grant_type": "refresh_token",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "refresh_token": refresh_token,
        }
        try:
            response = await self._request("POST", self.token_endpoint, data=data)
            if response.status_code != 200:
                raise OIDCError("Refresh token expired or invalid")
            return ExchangedTokens.model_validate_json(response.content).model_dump()
        except ValidationError:
            raise OIDCError("Invalid identity provider token response") from None

    async def logout(self, refresh_token: str) -> bool:
        """Revokes session at Keycloak end_session_endpoint."""
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "refresh_token": refresh_token,
        }
        try:
            response = await self._request("POST", self.logout_endpoint, data=data)
            return response.status_code in (200, 204)
        except OIDCError:
            return False


oidc_client = KeycloakOIDCClient()
