"""Phase 6 tests: Data Loss Prevention (DLP) recognizers, engine, actions, policies,
streaming buffer, secret-leakage prevention, and API integration.

All test data is synthetic (prefixed with FIXTURE_ per AGENTS.md R-10).
Never uses real credentials or personal information.
Tests the built-in bounded recognizer path (Presidio/spaCy/regex are optional).
"""

from __future__ import annotations

import base64
import hmac
import logging
import uuid
from unittest.mock import patch

import pytest
from sqlalchemy import func, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.schema import CreateTable

from app.auth.roles import HumanRole
from app.auth.session import session_store
from app.core.config import settings
from app.core.database import get_session_factory
from app.models.base import Base
from app.models.dlp import DLPEvent, DLPPolicy
from app.models.tenant import Membership, Role, Tenant, User
from app.schemas.dlp import (
    DataClassification,
    DLPAction,
    DLPEntityType,
    DLPFinding,
    DLPPolicyConfig,
    DLPPolicyRule,
    DLPScanRequest,
    DLPScanStatus,
    ScanTargetType,
)
from app.security.dlp.actions import apply_redaction, redact_text
from app.security.dlp.engine import (
    classify_entity,
    resolve_overlapping_spans,
    run_dlp_scan,
    scan_text,
)
from app.security.dlp.policies import evaluate_policy, get_default_policy_rules
from app.security.dlp.recognizers import (
    DETECTOR_LIMITATIONS,
    RawFinding,
    fingerprint_value,
    redacted_preview,
)
from app.security.dlp.streaming import MAX_BUFFER_SIZE, StreamingDLPBuffer


# ---------------------------------------------------------------------------
# Synthetic Test Fixtures (R-10 compliant)
# ---------------------------------------------------------------------------

FIXTURE_EMAIL = "synthetic.user+test@example.invalid"
FIXTURE_PHONE_US = "(555) 234-5678"
FIXTURE_PHONE_INTL = "+44 20 7946 0958"
FIXTURE_SSN_VALID = "123-45-6789"
FIXTURE_SSN_INVALID_AREA_000 = "000-12-3456"
FIXTURE_SSN_INVALID_AREA_666 = "666-12-3456"
FIXTURE_SSN_INVALID_AREA_900 = "912-12-3456"
FIXTURE_CARD_LUHN_VALID = "4111-1111-1111-1111"
FIXTURE_CARD_LUHN_INVALID = "4111-1111-1111-1112"
FIXTURE_IBAN_VALID = "DE89 3704 0044 0532 0130 00"
FIXTURE_IBAN_INVALID = "DE00 3704 0044 0532 0130 00"
FIXTURE_AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
FIXTURE_AWS_SECRET_KEY = "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
FIXTURE_GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
FIXTURE_PEM_PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n"
    "-----END RSA PRIVATE KEY-----"
)
FIXTURE_DB_CREDENTIAL = "POSTGRES_PASSWORD=SyntheticTestPassword123!"
FIXTURE_CONN_STRING = "postgresql+asyncpg://svc_user:SyntheticPass99@db.internal:5432/appdb"
FIXTURE_AUTH_HEADER = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.synthetic_payload"
FIXTURE_API_KEY = "api_key=sk_synthetic_99887766554433221100aabbccddeeff"
FIXTURE_GENERIC_SECRET = "secret=MySyntheticHighEntropyValue98765!"


# ===========================================================================
# 1. Built-in Recognizer Unit Tests
# ===========================================================================


class TestDLPRecognizers:
    def test_email_detection(self):
        findings, _ = scan_text(f"Contact me at {FIXTURE_EMAIL}.", uuid.uuid4())
        types = {f.entity_type for f in findings}
        assert DLPEntityType.EMAIL_ADDRESS in types

    def test_phone_number_detection(self):
        findings_us, _ = scan_text(f"Call {FIXTURE_PHONE_US} today.", uuid.uuid4())
        findings_intl, _ = scan_text(f"Office: {FIXTURE_PHONE_INTL}.", uuid.uuid4())
        assert DLPEntityType.PHONE_NUMBER in {f.entity_type for f in findings_us}
        assert DLPEntityType.PHONE_NUMBER in {f.entity_type for f in findings_intl}

    def test_us_ssn_detection_and_malformed_rejection(self):
        findings, _ = scan_text(f"SSN: {FIXTURE_SSN_VALID}", uuid.uuid4())
        assert DLPEntityType.US_SSN in {f.entity_type for f in findings}

        # Malformed / SSA-disallowed area numbers must not match
        for bad_ssn in (
            FIXTURE_SSN_INVALID_AREA_000,
            FIXTURE_SSN_INVALID_AREA_666,
            FIXTURE_SSN_INVALID_AREA_900,
        ):
            bad_findings, _ = scan_text(f"ID: {bad_ssn}", uuid.uuid4())
            assert DLPEntityType.US_SSN not in {f.entity_type for f in bad_findings}

    def test_credit_card_luhn_validation(self):
        valid_findings, _ = scan_text(f"Card: {FIXTURE_CARD_LUHN_VALID}", uuid.uuid4())
        assert DLPEntityType.CREDIT_CARD in {f.entity_type for f in valid_findings}

        invalid_findings, _ = scan_text(f"Card: {FIXTURE_CARD_LUHN_INVALID}", uuid.uuid4())
        assert DLPEntityType.CREDIT_CARD not in {f.entity_type for f in invalid_findings}

    def test_iban_mod97_validation(self):
        valid_findings, _ = scan_text(f"IBAN: {FIXTURE_IBAN_VALID}", uuid.uuid4())
        assert DLPEntityType.IBAN in {f.entity_type for f in valid_findings}

        invalid_findings, _ = scan_text(f"IBAN: {FIXTURE_IBAN_INVALID}", uuid.uuid4())
        assert DLPEntityType.IBAN not in {f.entity_type for f in invalid_findings}

    def test_aws_key_detection(self):
        text = f"Key={FIXTURE_AWS_ACCESS_KEY} and {FIXTURE_AWS_SECRET_KEY}"
        findings, _ = scan_text(text, uuid.uuid4())
        types = {f.entity_type for f in findings}
        assert DLPEntityType.AWS_ACCESS_KEY in types
        assert DLPEntityType.AWS_SECRET_KEY in types

    def test_github_token_detection(self):
        findings, _ = scan_text(f"Token: {FIXTURE_GITHUB_TOKEN}", uuid.uuid4())
        assert DLPEntityType.GITHUB_TOKEN in {f.entity_type for f in findings}

    def test_pem_private_key_detection(self):
        findings, _ = scan_text(FIXTURE_PEM_PRIVATE_KEY, uuid.uuid4())
        assert DLPEntityType.PRIVATE_KEY in {f.entity_type for f in findings}

    def test_database_credential_detection(self):
        findings, _ = scan_text(FIXTURE_DB_CREDENTIAL, uuid.uuid4())
        assert DLPEntityType.DATABASE_CREDENTIAL in {f.entity_type for f in findings}

    def test_connection_string_detection(self):
        findings, _ = scan_text(f"DSN={FIXTURE_CONN_STRING}", uuid.uuid4())
        assert DLPEntityType.CONNECTION_STRING in {f.entity_type for f in findings}

    def test_authorization_header_detection(self):
        findings, _ = scan_text(FIXTURE_AUTH_HEADER, uuid.uuid4())
        assert DLPEntityType.AUTHORIZATION_HEADER in {f.entity_type for f in findings}

    def test_api_key_and_generic_secret_detection(self):
        api_findings, _ = scan_text(FIXTURE_API_KEY, uuid.uuid4())
        assert DLPEntityType.API_KEY in {f.entity_type for f in api_findings}

        sec_findings, _ = scan_text(FIXTURE_GENERIC_SECRET, uuid.uuid4())
        assert DLPEntityType.GENERIC_SECRET in {f.entity_type for f in sec_findings}

    def test_encoded_and_obfuscated_content(self):
        # Base64-encoded secret is documented as not auto-decoded by DLP alone;
        # raw base64 string without secret context should not crash and remains bounded.
        encoded = base64.b64encode(FIXTURE_GITHUB_TOKEN.encode("utf-8")).decode("ascii")
        res = run_dlp_scan(f"Payload: {encoded}", uuid.uuid4())
        assert res.status in (DLPScanStatus.CLEAN, DLPScanStatus.FINDINGS_DETECTED)
        assert DLPEntityType.GITHUB_TOKEN not in {finding.entity_type for finding in res.findings}
        assert "not automatically decoded" in DETECTOR_LIMITATIONS.lower() or "base64" in DETECTOR_LIMITATIONS.lower()

        # Obfuscated/spaced credit card with valid Luhn still detected when using spaces
        spaced_card = "4111 1111 1111 1111"
        findings, _ = scan_text(f"Card {spaced_card}", uuid.uuid4())
        assert DLPEntityType.CREDIT_CARD in {f.entity_type for f in findings}

    def test_false_positive_handling(self):
        # Benign prose, version numbers, low-entropy placeholders, dates
        benign = (
            "Release v2.14.0 deployed on 2026-11-28. "
            "Latency was 12.4ms across 4 nodes. "
            "api_key=aaaaaaaaaaaaaaaaaaaa"  # low entropy -> below 3.5 threshold
        )
        findings, _ = scan_text(benign, uuid.uuid4())
        assert findings == []


# ===========================================================================
# 2. Overlapping Spans, Fingerprinting, Previews & Classification
# ===========================================================================


class TestSpanResolutionAndSanitization:
    def test_overlapping_entity_spans_longest_and_highest_score_win(self):
        raw = [
            RawFinding("GENERIC_SECRET", 0, 20, 0.70, "x" * 20, "REC_A"),
            RawFinding("CONNECTION_STRING", 0, 40, 0.90, "x" * 40, "REC_B"),
            RawFinding("API_KEY", 5, 18, 0.80, "x" * 13, "REC_C"),
        ]
        resolved = resolve_overlapping_spans(raw)
        assert len(resolved) == 1
        assert resolved[0].entity_type == "CONNECTION_STRING"
        assert resolved[0].end == 40

        # Equal length tiebreak -> highest score wins
        tie = [
            RawFinding("GENERIC_SECRET", 10, 30, 0.70, "y" * 20, "REC_LOW"),
            RawFinding("DATABASE_CREDENTIAL", 10, 30, 0.90, "y" * 20, "REC_HIGH"),
        ]
        resolved_tie = resolve_overlapping_spans(tie)
        assert len(resolved_tie) == 1
        assert resolved_tie[0].entity_type == "DATABASE_CREDENTIAL"

    def test_keyed_fingerprinting_tenant_isolated_and_non_reversible(self):
        fp1 = fingerprint_value(FIXTURE_GITHUB_TOKEN, tenant_salt="tenant-1")
        fp2 = fingerprint_value(FIXTURE_GITHUB_TOKEN, tenant_salt="tenant-2")
        assert len(fp1) == 64
        assert fp1 == hmac.digest(
            settings.SECRET_KEY.encode(),
            f"agentshield-dlp:tenant-1:{FIXTURE_GITHUB_TOKEN}".encode(),
            "sha256",
        ).hex()
        assert fp1 != fp2
        assert FIXTURE_GITHUB_TOKEN not in fp1

    def test_redacted_previews_mask_raw_secrets(self):
        email_prev = redacted_preview(FIXTURE_EMAIL, "EMAIL_ADDRESS")
        assert email_prev == "s***@example.invalid"
        assert "synthetic.user" not in email_prev

        card_prev = redacted_preview(FIXTURE_CARD_LUHN_VALID, "CREDIT_CARD")
        assert card_prev == "****-****-****-1111"

        key_prev = redacted_preview(FIXTURE_GITHUB_TOKEN, "GITHUB_TOKEN")
        assert "****" in key_prev
        assert FIXTURE_GITHUB_TOKEN not in key_prev

        pem_prev = redacted_preview(FIXTURE_PEM_PRIVATE_KEY, "PRIVATE_KEY")
        assert "MIIEow" not in pem_prev

    def test_data_classification_levels(self):
        assert classify_entity("PRIVATE_KEY") == DataClassification.SECRET
        assert classify_entity("AWS_ACCESS_KEY") == DataClassification.RESTRICTED
        assert classify_entity("CREDIT_CARD") == DataClassification.CONFIDENTIAL
        assert classify_entity("EMAIL_ADDRESS") == DataClassification.INTERNAL
        assert DataClassification.PUBLIC.value == "PUBLIC"


# ===========================================================================
# 3. Policies, Actions & Fail-Closed Engine
# ===========================================================================


class TestPoliciesAndActions:
    def _make_finding(
        self,
        entity_type: DLPEntityType,
        classification: DataClassification,
        start: int,
        end: int,
        score: float = 0.9,
    ) -> DLPFinding:
        return DLPFinding(
            entity_type=entity_type,
            start=start,
            end=end,
            score=score,
            classification=classification,
            fingerprint="a" * 64,
            redacted_preview="***",
            recognizer_id="TEST",
        )

    def test_policy_matching_all_actions(self):
        rules = [
            {"entity_types": ["EMAIL_ADDRESS"], "min_classification": "INTERNAL", "action": "ALLOW", "score_threshold": 0.5},
            {"entity_types": ["CREDIT_CARD"], "min_classification": "CONFIDENTIAL", "action": "REDACT", "score_threshold": 0.5},
            {"entity_types": ["US_SSN"], "min_classification": "CONFIDENTIAL", "action": "TOKENIZE", "score_threshold": 0.5},
            {"entity_types": ["API_KEY"], "min_classification": "RESTRICTED", "action": "REQUIRE_APPROVAL", "score_threshold": 0.5},
            {"entity_types": ["PRIVATE_KEY"], "min_classification": "SECRET", "action": "BLOCK", "score_threshold": 0.5},
        ]
        findings = [
            self._make_finding(DLPEntityType.EMAIL_ADDRESS, DataClassification.INTERNAL, 0, 10),
            self._make_finding(DLPEntityType.CREDIT_CARD, DataClassification.CONFIDENTIAL, 12, 31),
            self._make_finding(DLPEntityType.US_SSN, DataClassification.CONFIDENTIAL, 33, 44),
            self._make_finding(DLPEntityType.API_KEY, DataClassification.RESTRICTED, 46, 70),
            self._make_finding(DLPEntityType.PRIVATE_KEY, DataClassification.SECRET, 72, 110),
        ]
        evaluated = evaluate_policy(findings, rules=rules, target_type=ScanTargetType.USER_PROMPT)
        assert [f.action_taken for f in evaluated] == [
            DLPAction.ALLOW,
            DLPAction.REDACT,
            DLPAction.TOKENIZE,
            DLPAction.REQUIRE_APPROVAL,
            DLPAction.BLOCK,
        ]

    def test_text_transformations_for_all_actions(self):
        base = "email=a@b.co card=4111111111111111 ssn=123-45-6789 key=AKIAIOSFODNN7EXAMPLE"
        # Build explicit findings matching exact offsets
        f_allow = self._make_finding(DLPEntityType.EMAIL_ADDRESS, DataClassification.INTERNAL, 6, 12)
        f_allow.action_taken = DLPAction.ALLOW

        f_redact = self._make_finding(DLPEntityType.CREDIT_CARD, DataClassification.CONFIDENTIAL, 18, 34)
        f_redact.action_taken = DLPAction.REDACT

        f_tok = self._make_finding(DLPEntityType.US_SSN, DataClassification.CONFIDENTIAL, 39, 50)
        f_tok.action_taken = DLPAction.TOKENIZE

        f_block = self._make_finding(DLPEntityType.AWS_ACCESS_KEY, DataClassification.RESTRICTED, 55, 75)
        f_block.action_taken = DLPAction.BLOCK

        transformed, _ = apply_redaction(base, [f_allow, f_redact, f_tok, f_block])
        assert "a@b.co" in transformed  # ALLOW preserved
        assert "4111111111111111" not in transformed  # REDACT masked
        assert "[CREDIT_CARD" in transformed
        assert "123-45-6789" not in transformed  # TOKENIZE replaced
        assert "<<DLP:US_SSN:" in transformed
        assert FIXTURE_AWS_ACCESS_KEY not in transformed  # BLOCK replaced
        assert "[BLOCKED:AWS_ACCESS_KEY]" in transformed

        # REQUIRE_APPROVAL also blocks inline release
        f_req = self._make_finding(DLPEntityType.API_KEY, DataClassification.RESTRICTED, 55, 75)
        f_req.action_taken = DLPAction.REQUIRE_APPROVAL
        req_text = redact_text(base, [f_req])
        assert "[BLOCKED:API_KEY]" in req_text

    def test_fail_closed_on_engine_error(self):
        with patch("app.security.dlp.engine.scan_text", side_effect=RuntimeError("boom")):
            res = run_dlp_scan("hello", uuid.uuid4())
        assert res.status == DLPScanStatus.ERROR_FAIL_CLOSED
        assert res.action_taken == DLPAction.BLOCK
        assert res.findings == []

    @pytest.mark.parametrize("error_type", [RuntimeError, TimeoutError])
    def test_recognizer_failure_blocks_without_logging_input(self, error_type, caplog):
        with patch(
            "app.security.dlp.recognizers.GitHubTokenRecognizer.analyze",
            side_effect=error_type(FIXTURE_GITHUB_TOKEN),
        ):
            result = run_dlp_scan(FIXTURE_GITHUB_TOKEN, uuid.uuid4())

        assert result.status == DLPScanStatus.ERROR_FAIL_CLOSED
        assert result.action_taken == DLPAction.BLOCK
        assert result.findings == []
        assert caplog.records
        assert FIXTURE_GITHUB_TOKEN not in caplog.text


# ===========================================================================
# 4. Streaming Buffer Protection & Secret Leakage Prevention
# ===========================================================================


class TestStreamingAndLeakage:
    def test_streaming_holds_partial_secret_across_scan_window(self):
        buf = StreamingDLPBuffer(buffer_window=24)
        first = "Example credential: " + FIXTURE_GITHUB_TOKEN[:10]

        assert buf.add_chunk(first) == ("", False)
        assert buf.add_chunk(FIXTURE_GITHUB_TOKEN[10:]) == ("", False)
        output, blocked = buf.flush()

        assert not blocked
        assert output.startswith("Example credential: [GITHUB_TOKEN]")
        assert FIXTURE_GITHUB_TOKEN not in output

    def test_streaming_limit_fails_closed_for_remainder_of_stream(self):
        buf = StreamingDLPBuffer()

        assert buf.add_chunk("x" * (MAX_BUFFER_SIZE + 1)) == ("", True)
        assert buf.add_chunk("safe text") == ("", True)
        assert buf.flush() == ("", True)
        assert buf.total_released == 0

    def test_streaming_buffer_holds_and_redacts_split_sensitive_value(self):
        # Split a credit card across multiple small chunks (< buffer_window)
        buf = StreamingDLPBuffer(
            tenant_id=uuid.uuid4(),
            target_type=ScanTargetType.LLM_RESPONSE,
            buffer_window=50,
        )
        chunks = [
            "Here is the card ",
            "number you asked for: 4111-",
            "1111-1111-1111 ",
            "for testing.",
        ]
        released_parts = []
        for ch in chunks:
            released, blocked = buf.add_chunk(ch)
            assert not blocked
            if released:
                released_parts.append(released)

        final, blocked = buf.flush()
        assert not blocked
        if final:
            released_parts.append(final)

        full_output = "".join(released_parts)
        assert FIXTURE_CARD_LUHN_VALID not in full_output
        assert "[CREDIT_CARD" in full_output

    def test_streaming_buffer_blocks_pem_private_key(self):
        buf = StreamingDLPBuffer(
            tenant_id=uuid.uuid4(),
            target_type=ScanTargetType.LLM_RESPONSE,
            buffer_window=200,
        )
        # Split PEM key across chunks; flush must block
        mid = len(FIXTURE_PEM_PRIVATE_KEY) // 2
        r1, b1 = buf.add_chunk(FIXTURE_PEM_PRIVATE_KEY[:mid])
        assert not b1
        r2, b2 = buf.add_chunk(FIXTURE_PEM_PRIVATE_KEY[mid:])
        if not b2:
            r3, b3 = buf.flush()
            assert b3 is True
            assert r3 == ""
        else:
            assert r2 == ""

    def test_no_raw_secret_leakage_in_logs_or_scan_response(self, caplog):
        caplog.set_level(logging.DEBUG)
        secret_payload = f"Token={FIXTURE_GITHUB_TOKEN} Key={FIXTURE_PEM_PRIVATE_KEY}"
        res = run_dlp_scan(
            secret_payload,
            uuid.uuid4(),
            target_type=ScanTargetType.LLM_RESPONSE,
            policy_rules=get_default_policy_rules(),
        )
        # Check serialized scan response contains no raw secrets
        serialized = res.model_dump_json()
        assert FIXTURE_GITHUB_TOKEN not in serialized
        assert "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn" not in serialized

        # Check logs contain no raw secrets
        for record in caplog.records:
            msg = record.getMessage()
            assert FIXTURE_GITHUB_TOKEN not in msg
            assert "MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn" not in msg


# ===========================================================================
# 5. ORM Metadata, Migration Compatibility & API Integration Tests
# ===========================================================================


class TestDLPModelAndAPI:
    def test_dlp_tables_in_metadata_and_migration_compatible(self):
        table_names = {t.name for t in Base.metadata.tables.values()}
        assert "dlp_events" in table_names
        assert "dlp_policies" in table_names

        # Verify column mapping preserves DB column name "metadata" while ORM uses "event_metadata"
        assert "event_metadata" in DLPEvent.__mapper__.attrs
        assert "metadata" in DLPEvent.__table__.columns
        ddl = str(CreateTable(DLPEvent.__table__).compile(dialect=postgresql.dialect()))
        assert "metadata JSONB NOT NULL" in ddl
        assert "event_metadata" not in ddl

    @pytest.mark.asyncio
    async def test_dlp_routes_registered_during_application_lifespan(self, app, async_client):
        async with app.router.lifespan_context(app):
            document = await async_client.get("/openapi.json")

        assert document.status_code == 200
        paths = document.json()["paths"]
        assert "post" in paths["/v1/dlp/scan"]
        assert "post" in paths["/v1/dlp/redact"]
        assert "get" in paths["/v1/dlp/events"]

    @pytest.mark.asyncio
    async def test_dlp_endpoints_require_authentication(self, async_client):
        r_scan = await async_client.post("/v1/dlp/scan", json={"content": "hello"})
        r_redact = await async_client.post("/v1/dlp/redact", json={"content": "hello"})
        r_events = await async_client.get("/v1/dlp/events")
        assert r_scan.status_code == 401
        assert r_redact.status_code == 401
        assert r_events.status_code == 401

    @pytest.mark.asyncio
    async def test_dlp_scan_redact_events_and_tenant_isolation(self, async_client, caplog):
        session_factory = get_session_factory()
        async with session_factory() as db:
            tenant_a = Tenant(name="DLP Tenant A", slug=f"dlp-a-{uuid.uuid4().hex[:6]}", status="ACTIVE")
            tenant_b = Tenant(name="DLP Tenant B", slug=f"dlp-b-{uuid.uuid4().hex[:6]}", status="ACTIVE")
            db.add_all([tenant_a, tenant_b])
            await db.flush()

            admin_role = Role(name=HumanRole.TENANT_ADMIN.value, description="Admin", is_system=True)
            viewer_role = Role(name=HumanRole.VIEWER.value, description="Viewer", is_system=True)
            db.add_all([admin_role, viewer_role])
            await db.flush()

            user_a = User(email=f"dlp-a-{uuid.uuid4().hex[:6]}@internal", full_name="DLP A", is_active=True)
            user_b = User(email=f"dlp-b-{uuid.uuid4().hex[:6]}@internal", full_name="DLP B", is_active=True)
            user_viewer = User(email=f"dlp-v-{uuid.uuid4().hex[:6]}@internal", full_name="DLP Viewer", is_active=True)
            db.add_all([user_a, user_b, user_viewer])
            await db.flush()

            db.add_all([
                Membership(tenant_id=tenant_a.id, user_id=user_a.id, role_id=admin_role.id, status="ACTIVE"),
                Membership(tenant_id=tenant_b.id, user_id=user_b.id, role_id=admin_role.id, status="ACTIVE"),
                Membership(tenant_id=tenant_a.id, user_id=user_viewer.id, role_id=viewer_role.id, status="ACTIVE"),
            ])
            await db.commit()

            ua_id, ta_id = str(user_a.id), str(tenant_a.id)
            ub_id, tb_id = str(user_b.id), str(tenant_b.id)
            uv_id = str(user_viewer.id)

        # Create session for Tenant A admin
        sess_a = await session_store.create_session(
            user_id=ua_id, email="a@internal", active_tenant_id=ta_id, access_token="tok-a"
        )
        headers_a = {"X-CSRF-Token": sess_a.csrf_token}
        async_client.cookies.set("ash_session", sess_a.session_id)

        for route in ("scan", "redact"):
            denied = await async_client.post(
                f"/v1/dlp/{route}", json={"content": FIXTURE_GITHUB_TOKEN}
            )
            assert denied.status_code == 403
            assert FIXTURE_GITHUB_TOKEN not in denied.text

        # 1. Request validation: null byte rejected (422)
        r_null = await async_client.post(
            "/v1/dlp/scan",
            json={"content": f"{FIXTURE_GITHUB_TOKEN}\x00"},
            headers=headers_a,
        )
        assert r_null.status_code == 422
        assert FIXTURE_GITHUB_TOKEN not in r_null.text

        invalid_filter = await async_client.get(
            "/v1/dlp/events", params={"entity_type": FIXTURE_GITHUB_TOKEN}
        )
        assert invalid_filter.status_code == 422
        assert FIXTURE_GITHUB_TOKEN not in invalid_filter.text

        # 2. POST /v1/dlp/scan with synthetic GitHub token
        r_scan = await async_client.post(
            "/v1/dlp/scan",
            json={
                "content": f"Synthetic token {FIXTURE_GITHUB_TOKEN} in prompt",
                "target_type": "USER_PROMPT",
            },
            headers=headers_a,
        )
        assert r_scan.status_code == 200
        scan_body = r_scan.json()
        assert scan_body["status"] == "FINDINGS_DETECTED"
        assert scan_body["finding_count"] >= 1
        assert FIXTURE_GITHUB_TOKEN not in r_scan.text  # Never leak raw token

        # 3. POST /v1/dlp/redact with TOKENIZE strategy
        r_redact = await async_client.post(
            "/v1/dlp/redact",
            json={
                "content": f"Card {FIXTURE_CARD_LUHN_VALID}",
                "target_type": "LLM_RESPONSE",
                "replacement_strategy": "TOKENIZE",
            },
            headers=headers_a,
        )
        assert r_redact.status_code == 200
        redact_body = r_redact.json()
        assert FIXTURE_CARD_LUHN_VALID not in redact_body["redacted_content"]
        assert "<<DLP:CREDIT_CARD:" in redact_body["redacted_content"]

        protected = await async_client.post(
            "/v1/dlp/redact",
            json={
                "content": FIXTURE_PEM_PRIVATE_KEY,
                "entity_types": ["EMAIL_ADDRESS"],
                "replacement_strategy": "TOKENIZE",
            },
            headers=headers_a,
        )
        assert protected.status_code == 200
        assert protected.json()["redacted_content"] == "[BLOCKED:PRIVATE_KEY]"

        invalid_action = await async_client.post(
            "/v1/dlp/redact",
            json={"content": FIXTURE_GITHUB_TOKEN, "replacement_strategy": "ALLOW"},
            headers=headers_a,
        )
        assert invalid_action.status_code == 422
        assert FIXTURE_GITHUB_TOKEN not in invalid_action.text

        with patch(
            "app.security.dlp.recognizers.GitHubTokenRecognizer.analyze",
            side_effect=RuntimeError(FIXTURE_GITHUB_TOKEN),
        ):
            failed = await async_client.post(
                "/v1/dlp/redact", json={"content": FIXTURE_GITHUB_TOKEN}, headers=headers_a
            )
        assert failed.status_code == 503
        assert FIXTURE_GITHUB_TOKEN not in failed.text

        async with session_factory() as db:
            event_count = await db.scalar(select(func.count()).select_from(DLPEvent))
        with patch.object(AsyncSession, "commit", side_effect=RuntimeError(FIXTURE_GITHUB_TOKEN)):
            failed = await async_client.post(
                "/v1/dlp/scan", json={"content": FIXTURE_GITHUB_TOKEN}, headers=headers_a
            )
        assert failed.status_code == 503
        assert FIXTURE_GITHUB_TOKEN not in failed.text

        # 4. GET /v1/dlp/events returns Tenant A's events (no raw secret)
        r_events_a = await async_client.get("/v1/dlp/events")
        assert r_events_a.status_code == 200
        events_a = r_events_a.json()
        assert events_a["total"] >= 2
        assert events_a["total"] == event_count
        assert FIXTURE_GITHUB_TOKEN not in r_events_a.text
        assert FIXTURE_CARD_LUHN_VALID not in r_events_a.text
        async with session_factory() as db:
            stored = (await db.scalars(select(DLPEvent).where(DLPEvent.tenant_id == tenant_a.id))).all()
            card_event = next(event for event in stored if event.entity_type == "CREDIT_CARD")
            assert card_event.event_metadata == {"luhn_valid": True, "card_length": 16}
            for event in stored:
                event_fields = (event.fingerprint, event.redacted_preview, event.event_metadata)
                assert FIXTURE_GITHUB_TOKEN not in repr(event_fields)
                assert FIXTURE_CARD_LUHN_VALID not in repr(event_fields)
        assert FIXTURE_GITHUB_TOKEN not in caplog.text
        assert FIXTURE_CARD_LUHN_VALID not in caplog.text

        # 5. Tenant isolation: Tenant B admin sees 0 of Tenant A's events
        sess_b = await session_store.create_session(
            user_id=ub_id, email="b@internal", active_tenant_id=tb_id, access_token="tok-b"
        )
        async_client.cookies.set("ash_session", sess_b.session_id)
        r_events_b = await async_client.get("/v1/dlp/events")
        assert r_events_b.status_code == 200
        assert r_events_b.json()["total"] == 0
        denied = await async_client.get("/v1/dlp/events", headers={"X-Tenant-ID": ta_id})
        assert denied.status_code == 403
        assert FIXTURE_GITHUB_TOKEN not in denied.text

        # 6. A viewer in the active tenant lacks threats:read.
        sess_v = await session_store.create_session(
            user_id=uv_id, email="v@internal", active_tenant_id=ta_id, access_token="tok-v"
        )
        async_client.cookies.set("ash_session", sess_v.session_id)
        r_events_v = await async_client.get("/v1/dlp/events")
        assert r_events_v.status_code == 403
        assert FIXTURE_GITHUB_TOKEN not in r_events_v.text
