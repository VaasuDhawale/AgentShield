"""Tests for strict JWT validation (expiration, forgery, algorithm restrictions)."""

import time
import pytest
from app.auth.jwt import (
    JWTValidationError,
    JWTValidator,
)
from fixtures.FIXTURE_jwt import create_hs256_token


@pytest.fixture
def test_secret():
    return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"


@pytest.fixture
def validator(test_secret):
    return JWTValidator(
        expected_issuer="https://auth.agentshield.internal/realms/agentshield",
        expected_audience="agentshield-api",
        secret_key=test_secret,
    )


def test_valid_token_decodes_successfully(validator, test_secret):
    """Verifies valid token within temporal and cryptographic constraints."""
    token = create_hs256_token(
        payload={
            "sub": "user-uuid-1234",
            "email": "analyst@agentshield.internal",
            "iss": "https://auth.agentshield.internal/realms/agentshield",
            "aud": "agentshield-api",
        },
        secret_key=test_secret,
        expires_in_seconds=300,
    )
    claims = validator.decode_and_verify(token)
    assert claims["sub"] == "user-uuid-1234"
    assert claims["email"] == "analyst@agentshield.internal"


def test_expired_token_is_rejected(validator, test_secret):
    """Verifies that expired tokens are strictly rejected."""
    token = create_hs256_token(
        payload={
            "sub": "user-uuid-1234",
            "iss": "https://auth.agentshield.internal/realms/agentshield",
            "aud": "agentshield-api",
        },
        secret_key=test_secret,
        expires_in_seconds=-100,  # Expired in past
    )
    with pytest.raises(JWTValidationError) as exc:
        validator.decode_and_verify(token)
    assert "expired" in exc.value.message.lower()


def test_forged_signature_is_rejected(validator, test_secret):
    """Verifies that forged or tampered signatures are rejected."""
    wrong_key = "wrong-secret-key-that-does-not-match-at-all-1234567890"
    token = create_hs256_token(
        payload={
            "sub": "user-uuid-1234",
            "iss": "https://auth.agentshield.internal/realms/agentshield",
            "aud": "agentshield-api",
        },
        secret_key=wrong_key,
        expires_in_seconds=300,
    )
    with pytest.raises(JWTValidationError) as exc:
        validator.decode_and_verify(token)
    assert "signature" in exc.value.message.lower()


def test_tampered_payload_is_rejected(validator, test_secret):
    """Verifies that altering the payload after signing invalidates verification."""
    token = create_hs256_token(
        payload={
            "sub": "user-uuid-1234",
            "role": "Viewer",
            "iss": "https://auth.agentshield.internal/realms/agentshield",
            "aud": "agentshield-api",
        },
        secret_key=test_secret,
    )
    parts = token.split(".")
    # Tamper with payload segment
    import base64, json
    tampered_payload = {"sub": "user-uuid-1234", "role": "Tenant Admin", "exp": int(time.time() + 300)}
    b64_tampered = base64.urlsafe_b64encode(json.dumps(tampered_payload).encode()).decode().rstrip("=")
    tampered_token = f"{parts[0]}.{b64_tampered}.{parts[2]}"

    with pytest.raises(JWTValidationError):
        validator.decode_and_verify(tampered_token)


def test_disallowed_algorithm_none_rejected(validator):
    """Verifies that 'none' algorithm is strictly prohibited."""
    import base64, json
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"sub": "user", "exp": int(time.time() + 300)}).encode()).decode().rstrip("=")
    token = f"{header}.{payload}."

    with pytest.raises(JWTValidationError) as exc:
        validator.decode_and_verify(token)
    assert "not permitted" in exc.value.message.lower()


def test_issuer_and_audience_mismatch_rejected(validator, test_secret):
    """Verifies that mismatch in issuer or audience fails closed."""
    # Wrong issuer
    bad_iss_token = create_hs256_token(
        payload={"sub": "user", "iss": "https://malicious.internal", "aud": "agentshield-api"},
        secret_key=test_secret,
    )
    with pytest.raises(JWTValidationError) as exc:
        validator.decode_and_verify(bad_iss_token)
    assert "issuer mismatch" in exc.value.message.lower()

    # Wrong audience
    bad_aud_token = create_hs256_token(
        payload={"sub": "user", "iss": "https://auth.agentshield.internal/realms/agentshield", "aud": "other-app"},
        secret_key=test_secret,
    )
    with pytest.raises(JWTValidationError) as exc:
        validator.decode_and_verify(bad_aud_token)
    assert "audience mismatch" in exc.value.message.lower()
