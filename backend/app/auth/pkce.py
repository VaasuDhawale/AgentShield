"""Proof Key for Code Exchange (PKCE) per RFC 7636.

Enforces S256 code challenge method for secure browser authorization code flows.
"""

import base64
import hashlib
import secrets
from typing import Tuple


def generate_pkce_pair() -> Tuple[str, str]:
    """Generates cryptographically secure (code_verifier, code_challenge) tuple.

    Per RFC 7636 Section 4:
    - code_verifier: 43 to 128 characters using unreserved URL characters.
    - code_challenge: BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) with padding removed.
    """
    # 64 bytes of randomness results in ~86 URL-safe characters
    code_verifier = secrets.token_urlsafe(64)
    # Ensure between 43 and 128 characters
    code_verifier = code_verifier[:96]

    # Compute SHA-256 digest
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()

    # Base64-URL encode without padding
    code_challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")

    return code_verifier, code_challenge


def verify_pkce(code_verifier: str, code_challenge: str) -> bool:
    """Verifies that a code_verifier hashes to the stored code_challenge."""
    if not code_verifier or not code_challenge:
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    computed_challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    import hmac
    return hmac.compare_digest(computed_challenge, code_challenge)
