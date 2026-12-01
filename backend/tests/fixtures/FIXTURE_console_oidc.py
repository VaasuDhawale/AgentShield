"""Synthetic identity provider responses for isolated console integration tests."""

from app.auth.oidc import ExchangedTokens, VerifiedIdentity

FIXTURE_EMAIL = "console-owner@example.invalid"


async def FIXTURE_exchange(code: str, redirect_uri: str, verifier: str) -> ExchangedTokens:
    assert code == "fixture-authorization-code"
    assert redirect_uri == "http://127.0.0.1:3000/auth/callback"
    assert len(verifier) >= 43
    return ExchangedTokens(access_token="fixture-access-token", expires_in=180)


async def FIXTURE_identity(access_token: str) -> VerifiedIdentity:
    assert access_token == "fixture-access-token"
    return VerifiedIdentity(sub="fixture-console-subject", email=FIXTURE_EMAIL, email_verified=True, name="Console Fixture")
