"""Test token signing helper."""

import base64
import hmac
import json
import time


def create_hs256_token(payload, secret_key, expires_in_seconds=900):
    def encode(data):
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    now = int(time.time())
    header = encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    claims = encode(json.dumps({**payload, "iat": now, "nbf": now, "exp": now + expires_in_seconds}).encode())
    signed = f"{header}.{claims}"
    return f"{signed}.{encode(hmac.digest(secret_key.encode(), signed.encode(), 'sha256'))}"
