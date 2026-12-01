"""Verify OIDC bearer access tokens against operator-provisioned RSA signing keys."""

import base64
import binascii
import hmac
import json
import math
import re
import time
from functools import lru_cache
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from app.core.config import settings
from app.core.exceptions import AgentShieldError

_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")
_MAX_TOKEN_LENGTH = 16384


class JWTValidationError(AgentShieldError):
    def __init__(self, message: str, code: str = "JWT_VALIDATION_FAILED") -> None:
        super().__init__(message=message, code=code, status_code=401)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError("Duplicate JWT member")
        obj[name] = value
    return obj


def _object(segment: str) -> dict[str, Any]:
    obj = json.loads(_decode(segment).decode("utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(obj, dict):
        raise ValueError("JWT component is not an object")
    return obj


def _decode(segment: str) -> bytes:
    if not _SEGMENT.fullmatch(segment):
        raise ValueError("Invalid JWT encoding")
    return base64.b64decode(segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True)


@lru_cache(maxsize=16)
def _rsa_key(pem: str) -> rsa.RSAPublicKey:
    key = load_pem_public_key(pem.encode("ascii"))
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Invalid RSA verification key")
    return key


def _numeric_date(claims: dict[str, Any], name: str) -> float:
    value = claims.get(name)
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        raise JWTValidationError(f"Missing or invalid '{name}' timestamp")
    return float(value)


class JWTValidator:
    def __init__(
        self,
        expected_issuer: str | None = None,
        expected_audience: str | None = None,
        public_key_pem: str | None = None,
        secret_key: str | None = None,
        clock_skew_seconds: int = 30,
    ) -> None:
        self.expected_issuer = expected_issuer
        self.expected_audience = expected_audience
        self.public_key_pem = public_key_pem
        self.secret_key = secret_key
        self.clock_skew_seconds = clock_skew_seconds

    def decode_and_verify(self, token: str) -> dict[str, Any]:
        if not isinstance(token, str) or not 0 < len(token) <= _MAX_TOKEN_LENGTH:
            raise JWTValidationError("Missing or invalid token format")
        try:
            raw_header, raw_payload, raw_signature = token.split(".")
            header = _object(raw_header)
            permitted = "HS256" if self.secret_key is not None else "RS256"
            if header.get("alg") != permitted or any(name in header for name in (
                "crit", "b64", "jku", "jwk", "x5u", "x5c",
            )):
                raise JWTValidationError("Token algorithm or header is not permitted")
            signed = f"{raw_header}.{raw_payload}".encode("ascii")
            signature = _decode(raw_signature)
            if self.secret_key is not None:
                expected = hmac.digest(self.secret_key.encode("utf-8"), signed, "sha256")
                if not hmac.compare_digest(expected, signature):
                    raise InvalidSignature
            else:
                kid = header.get("kid")
                pem = self.public_key_pem
                if pem is None and isinstance(kid, str) and 0 < len(kid) <= 128:
                    pem = settings.KEYCLOAK_JWT_PUBLIC_KEYS.get(kid)
                if not pem:
                    raise JWTValidationError("RS256 public verification key not configured")
                _rsa_key(pem).verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
            claims = _object(raw_payload)
            self._verify_claims(claims)
            return claims
        except InvalidSignature:
            raise JWTValidationError("Invalid token signature") from None
        except (ValueError, OverflowError, RecursionError, UnsupportedAlgorithm, binascii.Error):
            raise JWTValidationError("Malformed token or verification key") from None

    def _verify_claims(self, claims: dict[str, Any]) -> None:
        now = time.time()
        skew = self.clock_skew_seconds
        expires = _numeric_date(claims, "exp")
        if now >= expires + skew:
            raise JWTValidationError("Token has expired")
        issued = _numeric_date(claims, "iat")
        if issued > now + skew or expires <= issued:
            raise JWTValidationError("Invalid token issuance time")
        if "nbf" in claims:
            not_before = _numeric_date(claims, "nbf")
            if not_before > now + skew or not_before >= expires:
                raise JWTValidationError("Token not valid yet or invalid activation time")

        base = (settings.KEYCLOAK_PUBLIC_URL or settings.KEYCLOAK_SERVER_URL).rstrip("/")
        issuer = self.expected_issuer or f"{base}/realms/{settings.KEYCLOAK_REALM}"
        if claims.get("iss") != issuer:
            raise JWTValidationError("Issuer mismatch")
        audience = self.expected_audience or settings.KEYCLOAK_CLIENT_ID
        aud = claims.get("aud")
        audiences = [aud] if isinstance(aud, str) else aud
        if not isinstance(audiences, list) or not all(isinstance(item, str) for item in audiences) or audience not in audiences:
            raise JWTValidationError("Audience mismatch")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not 0 < len(subject) <= 255 or not subject.strip():
            raise JWTValidationError("Missing or invalid subject claim")
        if self.secret_key is None and (
            claims.get("typ") != "Bearer" or expires - issued > settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
        ):
            raise JWTValidationError("An access token with a permitted lifetime is required")


jwt_validator = JWTValidator()
