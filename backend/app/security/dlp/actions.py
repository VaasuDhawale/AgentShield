"""DLP enforcement actions: redaction, tokenization, and content blocking.

Actions applied to text after scanning:
  ALLOW    — pass through unchanged
  REDACT   — replace detected spans with masked characters
  TOKENIZE — replace with reversible placeholder tokens
  BLOCK    — reject the entire content
  REQUIRE_APPROVAL — flag for human review (content held)
"""

from __future__ import annotations

import hashlib
import re
import uuid
from typing import Dict, List, Optional, Tuple

from app.schemas.dlp import DLPAction, DLPFinding


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------


def redact_text(
    text: str,
    findings: List[DLPFinding],
    mask_char: str = "*",
) -> str:
    """Replace each finding's span with mask characters, preserving text length.

    Processes findings in reverse offset order to maintain correct positions.
    """
    if not findings:
        return text

    # Sort by start descending to avoid offset shifts
    sorted_findings = sorted(findings, key=lambda f: f.start, reverse=True)

    result = text
    for finding in sorted_findings:
        action = finding.action_taken or DLPAction.REDACT
        if action == DLPAction.ALLOW:
            continue

        start, end = finding.start, finding.end
        span_len = end - start

        if action == DLPAction.REDACT:
            entity_label = finding.entity_type.value
            replacement = f"[{entity_label}]"
            # Pad or truncate to maintain approximate layout
            if len(replacement) < span_len:
                replacement = replacement + mask_char * (span_len - len(replacement))
            result = result[:start] + replacement[:span_len] + result[end:]

        elif action == DLPAction.TOKENIZE:
            token = _make_reversible_token(finding)
            result = result[:start] + token + result[end:]

        elif action in (DLPAction.BLOCK, DLPAction.REQUIRE_APPROVAL):
            entity_label = finding.entity_type.value
            result = result[:start] + f"[BLOCKED:{entity_label}]" + result[end:]

    return result


def _make_reversible_token(finding: DLPFinding) -> str:
    """Generate a reversible placeholder token for tokenization.

    Format: <<DLP:entity_type:fingerprint_prefix>>
    The original value can be recovered via the fingerprint mapping table.
    """
    fp_prefix = finding.fingerprint[:12]
    return f"<<DLP:{finding.entity_type.value}:{fp_prefix}>>"


# ---------------------------------------------------------------------------
# Full redact pipeline
# ---------------------------------------------------------------------------


def apply_redaction(
    text: str,
    findings: List[DLPFinding],
) -> Tuple[str, List[DLPFinding]]:
    """Apply all finding actions to the text and return the modified text.

    Returns:
        Tuple of (redacted text, updated findings with action_taken set)
    """
    if not findings:
        return text, findings

    redacted = redact_text(text, findings)
    return redacted, findings
