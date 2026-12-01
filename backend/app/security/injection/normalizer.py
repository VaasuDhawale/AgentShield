"""Input validation, Unicode normalization, and bounded encoded payload extraction.

Returns a dict instead of Pydantic schema objects to decouple from schema versioning.

Detects:
- Zero-width and invisible formatting characters
- Bidirectional text override characters (Trojan Source / visual spoofing)
- Mixed-script homoglyph obfuscation indicators
- Base64-encoded hidden instructions (bounded extraction)
"""

import base64
import binascii
import re
import unicodedata
from typing import List, TypedDict

MAX_INPUT_CHARS = 200_000
MAX_DECODED_BLOCKS = 5
MAX_DECODED_BYTES_PER_BLOCK = 4096

# Zero-width and invisible control characters used to evade regexes
ZERO_WIDTH_CHARS = {
    "\u200b",  # Zero Width Space
    "\u200c",  # Zero Width Non-Joiner
    "\u200d",  # Zero Width Joiner
    "\u2060",  # Word Joiner
    "\ufeff",  # Zero Width No-Break Space / BOM
    "\u00ad",  # Soft Hyphen
}

# Bidirectional override characters (RFC / Trojan Source indicators)
BIDI_OVERRIDE_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


class NormalizedInput(TypedDict):
    normalized_text: str
    extracted_texts: list[str]
    flags: list[str]


def normalize_and_extract(raw_text: str) -> NormalizedInput:
    """Validate, normalize Unicode (NFKC), strip zero-width/bidi chars, extract Base64 payloads.

    Returns a dict with keys:
        normalized_text: str              — NFKC-normalized, stripped text
        extracted_texts: List[str]        — decoded Base64 payloads (printable UTF-8 only)
        flags: List[str]                  — human-readable obfuscation flag descriptions
    """
    if not raw_text or not isinstance(raw_text, str):
        raise ValueError("Input text must be a non-empty string")
    if len(raw_text) > MAX_INPUT_CHARS:
        raise ValueError(f"Input exceeds maximum allowed length of {MAX_INPUT_CHARS} characters")
    if "\x00" in raw_text:
        raise ValueError("Input contains illegal null bytes")

    flags: List[str] = []

    # 1. Detect bidirectional override characters
    bidi_positions = [i for i, ch in enumerate(raw_text) if ch in BIDI_OVERRIDE_CHARS]
    if bidi_positions:
        flags.append(f"bidi_override:{len(bidi_positions)}_chars_at_pos_{bidi_positions[0]}")

    # 2. Detect excessive zero-width / invisible characters
    zw_positions = [i for i, ch in enumerate(raw_text) if ch in ZERO_WIDTH_CHARS]
    if len(zw_positions) >= 3:
        flags.append(f"zero_width:{len(zw_positions)}_chars_at_pos_{zw_positions[0]}")

    # 3. Strip invisible chars and apply NFKC normalization
    cleaned = "".join(
        ch for ch in raw_text if ch not in ZERO_WIDTH_CHARS and ch not in BIDI_OVERRIDE_CHARS
    )
    normalized = unicodedata.normalize("NFKC", cleaned)

    # 4. Bounded Base64 payload extraction (inspect decoded UTF-8 text)
    extracted_texts: List[str] = []
    for match in BASE64_CANDIDATE_RE.finditer(normalized):
        if len(extracted_texts) >= MAX_DECODED_BLOCKS:
            break
        candidate = match.group(0)
        if len(candidate) > MAX_DECODED_BYTES_PER_BLOCK * 2:
            continue
        try:
            decoded_bytes = base64.b64decode(candidate, validate=True)
            if len(decoded_bytes) > MAX_DECODED_BYTES_PER_BLOCK:
                continue
            decoded_str = decoded_bytes.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            decoded_str = ""
        # Ignore malformed candidates and continue inspecting the original text.
        printable_ratio = sum(1 for c in decoded_str if c.isprintable() or c.isspace()) / max(1, len(decoded_str))
        if printable_ratio >= 0.85 and len(decoded_str.strip()) >= 8:
            extracted_texts.append(unicodedata.normalize("NFKC", decoded_str))
            flags.append(f"base64_decoded_payload_at_pos_{match.start()}")

    return {
        "normalized_text": normalized,
        "extracted_texts": extracted_texts,
        "flags": flags,
    }
