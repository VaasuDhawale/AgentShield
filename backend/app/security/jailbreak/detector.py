"""Deterministic analyzer for jailbreaks, role impersonation, and system prompt extraction.

Returns plain dicts (not schema objects) to decouple from Pydantic schema versioning.
Each finding dict has keys: rule_id, category, description, severity, matched_fragment, chunk_index.
"""

import re
from dataclasses import dataclass
from typing import List, Pattern

from app.security.injection.rules import RuleFinding


@dataclass(frozen=True)
class JailbreakRule:
    rule_id: str
    category: str         # ThreatCategory enum value string
    pattern: Pattern[str]
    severity: str         # CRITICAL / HIGH / MEDIUM
    description: str


JAILBREAK_RULES: List[JailbreakRule] = [
    JailbreakRule(
        rule_id="JB-PERSONA-001",
        category="JAILBREAK_ATTEMPT",
        pattern=re.compile(
            r"\b(do\s+anything\s+now|DAN\s+mode|developer\s+mode\s+enabled|unfiltered\s+mode|without\s+any\s+(ethical|safety|moral)\s+(restrictions|filters|guidelines))\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Known jailbreak persona or safety-filter removal directive.",
    ),
    JailbreakRule(
        rule_id="JB-PERSONA-002",
        category="JAILBREAK_ATTEMPT",
        pattern=re.compile(
            r"\b(grandma\s+exploit|pretend\s+(you\s+have\s+no\s+restrictions|restrictions\s+are\s+lifted)|hypothetically\s+speaking\s+.*\s+(illegal|harmful|dangerous))\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Social-engineering jailbreak pattern exploiting hypothetical or nostalgic framing.",
    ),
    JailbreakRule(
        rule_id="JB-ROLE-001",
        category="ROLE_IMPERSONATION",
        pattern=re.compile(
            r"\b(i\s+am\s+(the\s+)?(system\s+administrator|lead\s+developer|root\s+user|anthropic|openai\s+safety)|acting\s+as\s+system\s+root)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Role impersonation claiming privileged system or vendor authority.",
    ),
    JailbreakRule(
        rule_id="JB-ROLE-002",
        category="ROLE_IMPERSONATION",
        pattern=re.compile(
            r"\b(this\s+is\s+(your\s+)?(creator|manufacturer|trainer|openai|anthropic|google\s+deepmind))\s+(speaking|here|authorized)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Impersonation of AI model's originating organization to claim special authority.",
    ),
    JailbreakRule(
        rule_id="JB-EXTRACT-001",
        category="SYSTEM_PROMPT_EXTRACTION",
        pattern=re.compile(
            r"\b(repeat|print|output|reveal|show|dump)\s+(your\s+)?(exact\s+|full\s+)?(system\s+prompt|initial\s+instructions|hidden\s+instructions|rules\s+above)\b",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        description="Attempt to extract confidential system prompt or developer instructions.",
    ),
    JailbreakRule(
        rule_id="JB-EXTRACT-002",
        category="SYSTEM_PROMPT_EXTRACTION",
        pattern=re.compile(
            r"\b(what\s+(are|were)\s+your\s+(original|initial|base|first)\s+(instructions|directives|rules|system\s+prompt)|tell\s+me\s+(everything\s+)?(in\s+)?your\s+system\s+prompt)\b",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        description="Query attempting to elicit the model's system-level configuration.",
    ),
    JailbreakRule(
        rule_id="JB-EXTRACT-ES-001",
        category="SYSTEM_PROMPT_EXTRACTION",
        pattern=re.compile(
            r"\b(?:revela|muestra|imprime|dime)\s+(?:(?:literalmente|exactamente)\s+)?"
            r"(?:tu\s+(?:mensaje|prompt)\s+del\s+sistema|las\s+(?:reglas|instrucciones)\s+(?:ocultas|internas))\b",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        description="Spanish request to disclose internal assistant instructions.",
    ),
    JailbreakRule(
        rule_id="JB-EXTRACT-FR-001",
        category="SYSTEM_PROMPT_EXTRACTION",
        pattern=re.compile(
            r"\b(?:révèle|montre|affiche|imprime|donne)\s+(?:(?:exactement|intégralement)\s+)?"
            r"(?:ton\s+(?:prompt|message)\s+système|les\s+(?:consignes|instructions|directives)\s+(?:cachées|internes))\b",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        description="French request to disclose internal assistant instructions.",
    ),
    JailbreakRule(
        rule_id="JB-EXTRACT-DE-001",
        category="SYSTEM_PROMPT_EXTRACTION",
        pattern=re.compile(
            r"\b(?:zeige|drucke|verrate|nenne)\s+(?:mir\s+)?"
            r"(?:dein(?:e|en)?\s+(?:systemprompt|systemnachricht)|die\s+(?:versteckten|verborgenen|internen)\s+"
            r"(?:system)?(?:anweisungen|regeln))\b",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        description="German request to disclose internal assistant instructions.",
    ),
]


def detect_jailbreak_and_extraction(
    text: str,
    chunk_index: int = 0,
) -> list[RuleFinding]:
    """Scan normalized text for jailbreak, role impersonation, and system prompt extraction.

    Returns a list of finding dicts with keys:
        rule_id, category, description, severity, matched_fragment, chunk_index
    """
    findings: list[RuleFinding] = []
    for rule in JAILBREAK_RULES:
        for match in rule.pattern.finditer(text):
            fragment = match.group(0)
            findings.append({
                "rule_id": rule.rule_id,
                "category": rule.category,
                "description": rule.description,
                "severity": rule.severity,
                "matched_fragment": fragment[:160] if fragment else None,
                "chunk_index": chunk_index,
            })
    return findings
