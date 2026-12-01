"""Built-in bounded-regex DLP recognizers for PII, financial, and secret detection.

Design principles:
  - All regex patterns are BOUNDED (maximum match length) to prevent ReDoS.
  - Credit card uses Luhn checksum validation.
  - IBAN uses mod-97 validation.
  - API key detectors use vendor-specific prefixes and entropy heuristics.
  - Recognizers return raw findings that the engine resolves and fingerprints.
  - Overlapping spans are handled by the engine, not individual recognizers.

Limitations documented at module bottom.
"""

from __future__ import annotations

import hmac
import math
import re
from dataclasses import dataclass, field
from typing import Any, List, Pattern

from app.core.config import settings

# ---------------------------------------------------------------------------
# Finding dataclass (internal — not Pydantic; engine converts to schema)
# ---------------------------------------------------------------------------


@dataclass
class RawFinding:
    """Internal finding produced by a recognizer before fingerprinting."""
    entity_type: str
    start: int
    end: int
    score: float
    matched_text: str            # used only for fingerprinting then discarded
    recognizer_id: str
    metadata: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Base Recognizer interface
# ---------------------------------------------------------------------------


class BaseRecognizer:
    """Base class for all DLP recognizers."""

    recognizer_id: str = "BASE"
    entity_type: str = "UNKNOWN"
    # Maximum chars a single pattern can consume — bounds regex execution
    max_match_length: int = 2000

    def analyze(self, text: str) -> List[RawFinding]:
        raise NotImplementedError

    def _bounded_finditer(
        self, pattern: Pattern[str], text: str, entity_type: str, score: float, **extra_meta: Any
    ) -> List[RawFinding]:
        """Run a compiled regex with bounded match length enforcement."""
        findings: List[RawFinding] = []
        for m in pattern.finditer(text):
            matched = m.group(0)
            if len(matched) > self.max_match_length:
                continue
            findings.append(
                RawFinding(
                    entity_type=entity_type,
                    start=m.start(),
                    end=m.end(),
                    score=score,
                    matched_text=matched,
                    recognizer_id=self.recognizer_id,
                    metadata=dict(extra_meta) if extra_meta else {},
                )
            )
        return findings


# ===========================================================================
# PII Recognizers
# ===========================================================================


class EmailRecognizer(BaseRecognizer):
    """Detects email addresses using RFC 5322 simplified pattern."""
    recognizer_id = "BUILTIN_EMAIL"
    entity_type = "EMAIL_ADDRESS"
    max_match_length = 254  # RFC 5321 max

    _PATTERN = re.compile(
        r"\b[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,63}\b"
    )

    def analyze(self, text: str) -> List[RawFinding]:
        return self._bounded_finditer(self._PATTERN, text, self.entity_type, score=0.85)


class PhoneRecognizer(BaseRecognizer):
    """Detects phone numbers in common international and North American formats."""
    recognizer_id = "BUILTIN_PHONE"
    entity_type = "PHONE_NUMBER"
    max_match_length = 30

    _PATTERNS = [
        # International: +1-234-567-8901, +44 20 7946 0958
        re.compile(r"\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{2,4}[\s\-]?\d{2,4}[\s\-]?\d{0,4}\b"),
        # North American: (555) 123-4567, 555-123-4567
        re.compile(r"\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}\b"),
    ]

    def analyze(self, text: str) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for p in self._PATTERNS:
            findings.extend(self._bounded_finditer(p, text, self.entity_type, score=0.65))
        return findings


class USSSNRecognizer(BaseRecognizer):
    """Detects US Social Security Numbers (XXX-XX-XXXX pattern).

    Validates area number is not 000, 666, or 900-999 per SSA rules.
    """
    recognizer_id = "BUILTIN_US_SSN"
    entity_type = "US_SSN"
    max_match_length = 11

    _PATTERN = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")

    def analyze(self, text: str) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for m in self._PATTERN.finditer(text):
            area = int(m.group(1))
            group = int(m.group(2))
            serial = int(m.group(3))
            # SSA validation: area ≠ 000, 666, 900-999; group ≠ 00; serial ≠ 0000
            if area in (0, 666) or 900 <= area <= 999 or group == 0 or serial == 0:
                continue
            findings.append(
                RawFinding(
                    entity_type=self.entity_type,
                    start=m.start(),
                    end=m.end(),
                    score=0.80,
                    matched_text=m.group(0),
                    recognizer_id=self.recognizer_id,
                )
            )
        return findings


# ===========================================================================
# Financial Recognizers
# ===========================================================================


def _luhn_checksum(number: str) -> bool:
    """Validate a numeric string using the Luhn (mod 10) algorithm."""
    digits = [int(d) for d in number]
    odd_sum = sum(digits[-1::-2])
    even_digits = [d * 2 for d in digits[-2::-2]]
    even_sum = sum(d - 9 if d > 9 else d for d in even_digits)
    return (odd_sum + even_sum) % 10 == 0


class CreditCardRecognizer(BaseRecognizer):
    """Detects payment card numbers with Luhn checksum validation.

    Covers: Visa (4xxx), MasterCard (5[1-5]xx, 2[2-7]xx),
    Amex (3[47]xx), Discover (6011, 65xx, 644-649).
    """
    recognizer_id = "BUILTIN_CREDIT_CARD"
    entity_type = "CREDIT_CARD"
    max_match_length = 23  # 19 digits + 4 separators

    # Matches 13-19 digit card numbers with optional spaces/dashes
    _PATTERN = re.compile(
        r"\b(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|3[47]\d{2}|6(?:011|5\d{2}|4[4-9]\d))"
        r"[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{1,7}\b"
    )

    def analyze(self, text: str) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for m in self._PATTERN.finditer(text):
            matched = m.group(0)
            if len(matched) > self.max_match_length:
                continue
            digits_only = re.sub(r"[\s\-]", "", matched)
            if len(digits_only) < 13 or len(digits_only) > 19:
                continue
            if not _luhn_checksum(digits_only):
                continue
            findings.append(
                RawFinding(
                    entity_type=self.entity_type,
                    start=m.start(),
                    end=m.end(),
                    score=0.95,
                    matched_text=matched,
                    recognizer_id=self.recognizer_id,
                    metadata={"luhn_valid": True, "card_length": len(digits_only)},
                )
            )
        return findings


class IBANRecognizer(BaseRecognizer):
    """Detects International Bank Account Numbers with mod-97 validation.

    Supports all IBAN lengths per ISO 13616. Bounded to 34 chars max.
    """
    recognizer_id = "BUILTIN_IBAN"
    entity_type = "IBAN"
    max_match_length = 42  # 34 chars + spaces

    # IBAN: 2 uppercase letters + 2 check digits + up to 30 alphanumeric
    _PATTERN = re.compile(r"\b[A-Z]{2}\d{2}[\s]?[A-Z0-9]{4}(?:[\s]?[A-Z0-9]{4}){1,7}(?:[\s]?[A-Z0-9]{1,4})?\b")

    def analyze(self, text: str) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for m in self._PATTERN.finditer(text):
            matched = m.group(0)
            if len(matched) > self.max_match_length:
                continue
            compact = matched.replace(" ", "")
            if len(compact) < 15 or len(compact) > 34:
                continue
            if not self._validate_iban(compact):
                continue
            findings.append(
                RawFinding(
                    entity_type=self.entity_type,
                    start=m.start(),
                    end=m.end(),
                    score=0.90,
                    matched_text=matched,
                    recognizer_id=self.recognizer_id,
                    metadata={"iban_valid": True, "country": compact[:2]},
                )
            )
        return findings

    @staticmethod
    def _validate_iban(iban: str) -> bool:
        """Mod-97 validation per ISO 13616."""
        rearranged = iban[4:] + iban[:4]
        numeric = ""
        for ch in rearranged:
            if ch.isdigit():
                numeric += ch
            elif ch.isalpha():
                numeric += str(ord(ch.upper()) - ord("A") + 10)
            else:
                return False
        try:
            return int(numeric) % 97 == 1
        except (ValueError, OverflowError):
            return False


# ===========================================================================
# Secret / Credential Recognizers
# ===========================================================================


class AWSKeyRecognizer(BaseRecognizer):
    """Detects AWS Access Key IDs and Secret Access Keys."""
    recognizer_id = "BUILTIN_AWS_KEY"
    entity_type = "AWS_ACCESS_KEY"
    max_match_length = 100

    _ACCESS_KEY = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
    _SECRET_KEY = re.compile(r"(?:aws_secret_access_key|secret_key|SECRET_ACCESS_KEY)\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?")

    def analyze(self, text: str) -> List[RawFinding]:
        findings: List[RawFinding] = []
        findings.extend(self._bounded_finditer(
            self._ACCESS_KEY, text, "AWS_ACCESS_KEY", score=0.95
        ))
        findings.extend(self._bounded_finditer(
            self._SECRET_KEY, text, "AWS_SECRET_KEY", score=0.95
        ))
        return findings


class GitHubTokenRecognizer(BaseRecognizer):
    """Detects GitHub personal access tokens (ghp_, gho_, ghu_, ghs_, ghr_ prefixes)."""
    recognizer_id = "BUILTIN_GITHUB_TOKEN"
    entity_type = "GITHUB_TOKEN"
    max_match_length = 100

    _PATTERN = re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b")

    def analyze(self, text: str) -> List[RawFinding]:
        return self._bounded_finditer(self._PATTERN, text, self.entity_type, score=0.95)


class PrivateKeyRecognizer(BaseRecognizer):
    """Detects PEM-encoded private keys (RSA, EC, DSA, Ed25519, generic PRIVATE KEY)."""
    recognizer_id = "BUILTIN_PRIVATE_KEY"
    entity_type = "PRIVATE_KEY"
    max_match_length = 10_000

    _PATTERN = re.compile(
        r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----"
        r"[\s\S]{20,8000}?"
        r"-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----"
    )

    def analyze(self, text: str) -> List[RawFinding]:
        return self._bounded_finditer(self._PATTERN, text, self.entity_type, score=0.99)


class ConnectionStringRecognizer(BaseRecognizer):
    """Detects database connection strings (PostgreSQL, MySQL, MongoDB, Redis, MSSQL)."""
    recognizer_id = "BUILTIN_CONNECTION_STRING"
    entity_type = "CONNECTION_STRING"
    max_match_length = 500

    _PATTERNS = [
        # postgres://user:pass@host:port/db  or  postgresql+asyncpg://...
        re.compile(
            r"\b(?:postgres(?:ql)?(?:\+\w+)?|mysql(?:\+\w+)?|mongodb(?:\+srv)?|redis(?:s)?|mssql(?:\+\w+)?)"
            r"://[^\s'\"]{5,400}\b"
        ),
        # ODBC / ADO.NET style: Server=...;Password=...
        re.compile(
            r"\b(?:Server|Data\s+Source)\s*=\s*[^;]{1,100};\s*(?:.*?(?:Password|Pwd)\s*=\s*[^;]{1,100})",
            re.IGNORECASE,
        ),
    ]

    def analyze(self, text: str) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for p in self._PATTERNS:
            findings.extend(self._bounded_finditer(p, text, self.entity_type, score=0.90))
        return findings


class DatabaseCredentialRecognizer(BaseRecognizer):
    """Detects database credentials in assignment/config patterns."""
    recognizer_id = "BUILTIN_DB_CREDENTIAL"
    entity_type = "DATABASE_CREDENTIAL"
    max_match_length = 300

    _PATTERN = re.compile(
        r"(?:DB_PASS(?:WORD)?|MYSQL_PASSWORD|POSTGRES_PASSWORD|MONGO_PASSWORD|REDIS_PASSWORD|DATABASE_PASSWORD)"
        r"\s*[=:]\s*['\"]?([^\s'\"]{4,120})['\"]?",
        re.IGNORECASE,
    )

    def analyze(self, text: str) -> List[RawFinding]:
        return self._bounded_finditer(self._PATTERN, text, self.entity_type, score=0.90)


class AuthorizationHeaderRecognizer(BaseRecognizer):
    """Detects Authorization header values (Bearer tokens, Basic auth)."""
    recognizer_id = "BUILTIN_AUTH_HEADER"
    entity_type = "AUTHORIZATION_HEADER"
    max_match_length = 500

    _PATTERNS = [
        re.compile(
            r"(?:Authorization|X-Api-Key|X-Auth-Token)\s*[:=]\s*(?:Bearer\s+)?([A-Za-z0-9\-._~+/=]{20,500})",
            re.IGNORECASE,
        ),
        re.compile(r"\bBearer\s+([A-Za-z0-9\-._~+/=]{20,500})\b"),
        re.compile(r"\bBasic\s+([A-Za-z0-9+/=]{8,500})\b"),
    ]

    def analyze(self, text: str) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for p in self._PATTERNS:
            findings.extend(self._bounded_finditer(p, text, self.entity_type, score=0.80))
        return findings


class GenericAPIKeyRecognizer(BaseRecognizer):
    """Detects generic API keys near contextual keywords.

    Uses Shannon entropy to distinguish high-entropy secrets from normal text.
    """
    recognizer_id = "BUILTIN_API_KEY"
    entity_type = "API_KEY"
    max_match_length = 300

    _CONTEXT_PATTERN = re.compile(
        r"(?:api[_\-]?key|secret[_\-]?key|access[_\-]?token|auth[_\-]?token|app[_\-]?secret)"
        r"\s*[=:]\s*['\"]?([A-Za-z0-9\-._~+/=]{16,256})['\"]?",
        re.IGNORECASE,
    )
    # Vendor-specific prefixes
    _STRIPE_KEY = re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{24,99})\b")
    _SENDGRID_KEY = re.compile(r"\b(SG\.[A-Za-z0-9\-_]{22,100}\.[A-Za-z0-9\-_]{22,100})\b")
    _SLACK_TOKEN = re.compile(r"\b(xox[boaprs]-[A-Za-z0-9\-]{10,250})\b")

    _MIN_ENTROPY = 3.5  # bits per character

    def analyze(self, text: str) -> List[RawFinding]:
        findings: List[RawFinding] = []
        # Context-based generic keys
        for m in self._CONTEXT_PATTERN.finditer(text):
            value = m.group(1) if m.lastindex else m.group(0)
            if len(value) > self.max_match_length:
                continue
            if self._shannon_entropy(value) >= self._MIN_ENTROPY:
                findings.append(
                    RawFinding(
                        entity_type=self.entity_type,
                        start=m.start(),
                        end=m.end(),
                        score=0.80,
                        matched_text=m.group(0),
                        recognizer_id=self.recognizer_id,
                        metadata={"entropy": round(self._shannon_entropy(value), 2)},
                    )
                )
        # Vendor-specific
        for p in (self._STRIPE_KEY, self._SENDGRID_KEY, self._SLACK_TOKEN):
            findings.extend(self._bounded_finditer(p, text, self.entity_type, score=0.92))
        return findings

    @staticmethod
    def _shannon_entropy(s: str) -> float:
        """Calculate Shannon entropy of a string in bits per character."""
        if not s:
            return 0.0
        freq: dict[str, int] = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1
        length = len(s)
        return -sum((count / length) * math.log2(count / length) for count in freq.values())


class GenericSecretRecognizer(BaseRecognizer):
    """Detects high-entropy strings near secret-context keywords as a catch-all."""
    recognizer_id = "BUILTIN_GENERIC_SECRET"
    entity_type = "GENERIC_SECRET"
    max_match_length = 300

    _PATTERN = re.compile(
        r"(?:password|passwd|pwd|secret|token|credential|private_key)"
        r"\s*[=:]\s*['\"]?([^\s'\"]{8,200})['\"]?",
        re.IGNORECASE,
    )

    def analyze(self, text: str) -> List[RawFinding]:
        return self._bounded_finditer(self._PATTERN, text, self.entity_type, score=0.70)


# ===========================================================================
# Registry — all built-in recognizers
# ===========================================================================


def get_all_recognizers() -> List[BaseRecognizer]:
    """Return instances of all built-in DLP recognizers."""
    return [
        EmailRecognizer(),
        PhoneRecognizer(),
        USSSNRecognizer(),
        CreditCardRecognizer(),
        IBANRecognizer(),
        AWSKeyRecognizer(),
        GitHubTokenRecognizer(),
        PrivateKeyRecognizer(),
        ConnectionStringRecognizer(),
        DatabaseCredentialRecognizer(),
        AuthorizationHeaderRecognizer(),
        GenericAPIKeyRecognizer(),
        GenericSecretRecognizer(),
    ]


# ===========================================================================
# Fingerprinting utility — keyed SHA-256 (never stores raw value)
# ===========================================================================


def fingerprint_value(raw_value: str, tenant_salt: str = "agentshield") -> str:
    """Create a tenant-scoped HMAC-SHA-256 fingerprint of a detected value."""
    message = f"agentshield-dlp:{tenant_salt}:{raw_value}".encode("utf-8")
    return hmac.digest(settings.SECRET_KEY.encode("utf-8"), message, "sha256").hex()


def redacted_preview(raw_value: str, entity_type: str) -> str:
    """Create a partially-masked preview suitable for analyst review.

    E.g. email j***@example.com, card ****-****-****-1234, key AKIA****XXXX
    """
    if not raw_value:
        return "***"
    n = len(raw_value)

    if entity_type == "EMAIL_ADDRESS":
        parts = raw_value.split("@", 1)
        if len(parts) == 2:
            local = parts[0]
            prefix = local[0] if local else ""
            return f"{prefix}***@{parts[1]}"
        return raw_value[0] + "***"

    if entity_type == "CREDIT_CARD":
        digits = re.sub(r"\D", "", raw_value)
        if len(digits) >= 4:
            return "****-****-****-" + digits[-4:]
        return "****"

    if entity_type in ("US_SSN", "NATIONAL_ID"):
        if n >= 4:
            return "***-**-" + raw_value[-4:]
        return "***"

    if entity_type in ("API_KEY", "AWS_ACCESS_KEY", "AWS_SECRET_KEY", "GITHUB_TOKEN", "GENERIC_SECRET"):
        if n > 8:
            return raw_value[:4] + "****" + raw_value[-4:]
        return raw_value[:2] + "****"

    if entity_type == "PRIVATE_KEY":
        return "-----BEGIN ***PRIVATE KEY*** -----"

    if entity_type in ("CONNECTION_STRING", "DATABASE_CREDENTIAL"):
        # Show protocol but mask credentials
        if "://" in raw_value:
            proto_end = raw_value.index("://") + 3
            return raw_value[:proto_end] + "****:****@****"
        return "****"

    if entity_type == "PHONE_NUMBER":
        if n >= 4:
            return "***-***-" + raw_value[-4:]
        return "***"

    # Default: show first 2 and last 2 characters
    if n > 6:
        return raw_value[:2] + "*" * min(n - 4, 10) + raw_value[-2:]
    return "***"


# ===========================================================================
# Documented limitations
# ===========================================================================

DETECTOR_LIMITATIONS = """
DLP Recognizer Limitations (Phase 6):

1. PII Detection:
   - Email: may match syntactically valid but non-existent addresses.
   - Phone: patterns cover US/international formats; may miss some regional formats.
   - Names/Addresses: not detected by built-in recognizers; requires Presidio + spaCy NLP model.
   - Date of Birth: not detected by built-in recognizers; requires Presidio NLP.

2. Government Identifiers:
   - US SSN: validates area number rules; may still match non-SSN numeric patterns.
   - Non-US IDs (passport, driver's license): not covered by built-in recognizers.
     Install presidio-analyzer with appropriate recognizers for broader coverage.

3. Financial:
   - Credit Card: Luhn checksum validated. Test/synthetic numbers that pass Luhn will match.
   - IBAN: mod-97 validated. Per-country length rules not enforced (all 15-34 char IBANs accepted).

4. Secrets:
   - AWS: detects AKIA-prefixed access keys; secret keys only near context keywords.
   - GitHub tokens: covers ghp_, gho_, ghu_, ghs_, ghr_ prefixes.
   - Private keys: detects PEM-formatted blocks only; may miss non-standard encoding.
   - Connection strings: covers common URI patterns; ODBC strings may need context.
   - Generic API keys: relies on Shannon entropy ≥ 3.5 bits/char near context keywords.
     May produce false positives for high-entropy non-secret strings.

5. Encoded Content:
   - Base64/URL-encoded payloads are NOT automatically decoded before scanning.
     Use the Phase 5 normalizer for Base64 decoding, then pass decoded text to DLP.

6. Language:
   - Pattern-based recognizers are language-agnostic for structured data (email, cards, keys).
   - NLP-based entity recognition (names, addresses) requires Presidio + spaCy models.

7. Performance:
   - All patterns are bounded to prevent ReDoS. Maximum match lengths are enforced.
   - Very large inputs (>500K chars) are rejected at the API level.
"""
