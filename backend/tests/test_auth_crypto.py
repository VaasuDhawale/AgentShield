"""Tests for cryptographic utilities, credential encryption, and PKCE."""

import pytest
from app.auth.crypto import (
    decrypt_integration_credential,
    encrypt_integration_credential,
    generate_agent_key_pair,
    generate_secure_token,
    hash_agent_secret,
    verify_agent_secret,
)
from app.auth.pkce import generate_pkce_pair, verify_pkce


def test_aes_gcm_credential_encryption_and_decryption():
    """Verifies that AES-256-GCM encrypts and correctly decrypts retrievable integration credentials."""
    secret = "sk-live-anthropic-or-openai-sample-key-12345"
    ciphertext_b64 = encrypt_integration_credential(secret)
    assert ciphertext_b64 != secret

    decrypted = decrypt_integration_credential(ciphertext_b64)
    assert decrypted == secret


def test_aes_gcm_tampered_ciphertext_fails_closed():
    """Verifies that tampering with ciphertext triggers authentication tag failure."""
    secret = "database-connection-password-secret"
    ciphertext_b64 = encrypt_integration_credential(secret)

    # Tamper with the base64 payload
    import base64
    raw = bytearray(base64.b64decode(ciphertext_b64))
    raw[-1] ^= 0xFF  # Flip bit in auth tag
    tampered_b64 = base64.b64encode(raw).decode("utf-8")

    with pytest.raises(Exception):
        decrypt_integration_credential(tampered_b64)


def test_agent_key_generation_and_verification():
    """Verifies agent API key formatting and hash verification."""
    full_key, prefix, key_hash = generate_agent_key_pair()
    assert full_key.startswith("ash_live_")
    assert prefix.startswith("ash_live_")
    assert prefix in full_key

    # Extract secret part
    parts = full_key.split("_", 3)
    secret = parts[3]

    assert verify_agent_secret(secret, key_hash) is True
    assert verify_agent_secret("wrong-secret", key_hash) is False


def test_pkce_generation_and_verification():
    """Verifies RFC 7636 PKCE S256 verifier and challenge flow."""
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43
    assert len(challenge) > 20

    # Verification passes with correct verifier
    assert verify_pkce(verifier, challenge) is True

    # Verification fails with tampered verifier
    assert verify_pkce(verifier + "tampered", challenge) is False
    assert verify_pkce("", challenge) is False
