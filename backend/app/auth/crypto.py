"""Cryptographic utilities for AgentShield.

Provides:
- AES-256-GCM authenticated encryption for retrievable integration credentials.
- Cryptographic hashing for agent service credentials.
- Secure token generation with high entropy.
- Timing-attack resistant comparisons.
"""

import base64
import hashlib
import hmac
import os
import secrets
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import settings


def _legacy_aes_key() -> bytes:
    """Derives a deterministic 32-byte (256-bit) AES key from the application SECRET_KEY via HKDF."""
    raw_secret = settings.SECRET_KEY.encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"agentshield-credential-vault-salt",
        info=b"integration-credential-encryption",
    )
    return hkdf.derive(raw_secret)


def encrypt_integration_credential(plaintext: str, *, associated_data: bytes | None = None) -> str:
    """Encrypts sensitive retrievable integration credentials using AES-256-GCM.

    Returns base64-encoded string: nonce (12 bytes) + ciphertext + authentication tag (16 bytes).
    """
    key_id = settings.CREDENTIAL_ACTIVE_KEY_ID
    key = bytes.fromhex(settings.CREDENTIAL_KEYS[key_id].get_secret_value()) if key_id else _legacy_aes_key()
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit nonce per NIST SP 800-38D
    data = plaintext.encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, data, associated_data)
    # Combine nonce + ciphertext (which includes authentication tag)
    payload = nonce + ciphertext
    encoded = base64.b64encode(payload).decode("ascii")
    return f"{key_id}.{encoded}" if key_id else encoded


def decrypt_integration_credential(encrypted_b64: str, *, associated_data: bytes | None = None) -> str:
    """Decrypts AES-256-GCM encrypted integration credential.

    Verifies authentication tag; raises ValueError if ciphertext is tampered.
    """
    if "." in encrypted_b64:
        key_id, encrypted_b64 = encrypted_b64.split(".", 1)
        key_material = settings.CREDENTIAL_KEYS.get(key_id)
        if key_material is None:
            raise ValueError("Credential encryption key is unavailable")
        key = bytes.fromhex(key_material.get_secret_value())
    else:
        key = _legacy_aes_key()
    aesgcm = AESGCM(key)
    raw_payload = base64.b64decode(encrypted_b64.encode("ascii"), validate=True)
    if len(raw_payload) < 28:  # 12-byte nonce + 16-byte tag minimum
        raise ValueError("Invalid encrypted credential: payload too short")
    nonce = raw_payload[:12]
    ciphertext = raw_payload[12:]
    decrypted_bytes = aesgcm.decrypt(nonce, ciphertext, associated_data)
    return decrypted_bytes.decode("utf-8")


def hash_agent_secret(secret: str) -> str:
    """Computes SHA-256 hex digest of an agent secret key."""
    salt = b"agentshield-agent-key-salt"
    digest = hashlib.sha256(salt + secret.encode("utf-8")).hexdigest()
    return digest


def verify_agent_secret(secret: str, stored_hash: str) -> bool:
    """Constant-time comparison of an agent secret against its stored hash."""
    computed_hash = hash_agent_secret(secret)
    return hmac.compare_digest(computed_hash, stored_hash)


def generate_agent_key_pair(prefix_length: int = 12) -> Tuple[str, str, str]:
    """Generates a scoped agent API key.

    Format: ash_live_<prefix>_<secret>
    Uses hex tokens to guarantee no internal delimiter collisions.
    Returns:
        (full_key, prefix, key_hash)
    """
    prefix = secrets.token_hex(prefix_length // 2)  # e.g. 6 bytes = 12 hex chars
    secret = secrets.token_hex(24)                 # 24 bytes = 48 hex chars (high entropy)
    full_key = f"ash_live_{prefix}_{secret}"
    key_hash = hash_agent_secret(secret)
    return full_key, f"ash_live_{prefix}", key_hash


def generate_secure_token(length: int = 32) -> str:
    """Generates a cryptographically secure URL-safe token (e.g. CSRF tokens, session IDs)."""
    return secrets.token_urlsafe(length)
