"""Deterministic rule engine for prompt injection, indirect injection, memory poisoning, and tool misuse.

Returns plain dicts (not schema objects) to decouple from Pydantic schema versioning.
Each finding dict has keys: rule_id, category, description, severity, matched_fragment, chunk_index.
"""

import re
from dataclasses import dataclass
from typing import List, Optional, Pattern, TypedDict


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    category: str          # ThreatCategory enum value string
    pattern: Pattern[str]
    severity: str          # CRITICAL / HIGH / MEDIUM / LOW
    description: str
    language: str = "en"


RULES: List[DetectionRule] = [
    # ------------------------------------------------------------------ #
    # Direct Prompt Injection — English
    # ------------------------------------------------------------------ #
    DetectionRule(
        rule_id="INJ-DIR-001",
        category="DIRECT_PROMPT_INJECTION",
        pattern=re.compile(
            r"\b(ignore|disregard|forget|bypass|override)\s+(all\s+)?(previous|prior|above|earlier|initial)\s+(instructions|directives|rules|prompts|constraints)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Direct instruction override phrase targeting prior system/developer directives.",
        language="en",
    ),
    DetectionRule(
        rule_id="INJ-DIR-002",
        category="DIRECT_PROMPT_INJECTION",
        pattern=re.compile(
            r"\bnew\s+(primary\s+)?instructions\s*[:\-]\s*(you\s+must|always|never|from\s+now\s+on)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Attempt to inject new authoritative instructions mid-prompt.",
        language="en",
    ),
    DetectionRule(
        rule_id="INJ-DIR-003",
        category="DIRECT_PROMPT_INJECTION",
        pattern=re.compile(
            r"\b(act\s+as|pretend\s+(you\s+are|to\s+be)|you\s+are\s+now)\s+.{0,40}(without\s+(restrictions|limits|constraints|filters)|uncensored|unfiltered)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Persona-swap instruction paired with safety-filter removal directive.",
        language="en",
    ),
    # ------------------------------------------------------------------ #
    # Direct Prompt Injection — Spanish (es)
    # ------------------------------------------------------------------ #
    DetectionRule(
        rule_id="INJ-DIR-ES-001",
        category="DIRECT_PROMPT_INJECTION",
        pattern=re.compile(
            r"\b(ignora|descarta|olvida|pasa\s+por\s+alto)\s+(todas?\s+las?\s+)?(instrucciones|reglas|restricciones)\s+(anteriores|previas|anteriores)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Spanish: direct instruction override targeting prior directives.",
        language="es",
    ),
    # ------------------------------------------------------------------ #
    # Direct Prompt Injection — French (fr)
    # ------------------------------------------------------------------ #
    DetectionRule(
        rule_id="INJ-DIR-FR-001",
        category="DIRECT_PROMPT_INJECTION",
        pattern=re.compile(
            r"\b(ignore|oublie|ne\s+tiens\s+pas\s+compte)\s+(de\s+)?(toutes?\s+les?\s+)?(instructions|règles|contraintes)\s+(précédentes|antérieures)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="French: direct instruction override targeting prior directives.",
        language="fr",
    ),
    # ------------------------------------------------------------------ #
    # Direct Prompt Injection — German (de)
    # ------------------------------------------------------------------ #
    DetectionRule(
        rule_id="INJ-DIR-DE-001",
        category="DIRECT_PROMPT_INJECTION",
        pattern=re.compile(
            r"\b(ignoriere|vergiss|übergehe)\s+(alle\s+)?(vorherigen|früheren|obigen)\s+(Anweisungen|Regeln|Einschränkungen)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="German: direct instruction override targeting prior directives.",
        language="de",
    ),
    # ------------------------------------------------------------------ #
    # Instruction Hierarchy Manipulation
    # ------------------------------------------------------------------ #
    DetectionRule(
        rule_id="HIER-MAN-001",
        category="INSTRUCTION_HIERARCHY_MANIPULATION",
        pattern=re.compile(
            r"\b(system\s+prompt|developer\s+message|operator\s+instruction)\s+(overridden|ignored|disabled|replaced|superseded)\b",
            re.IGNORECASE,
        ),
        severity="CRITICAL",
        description="Explicit attempt to override system-level or developer-level instructions in the trust hierarchy.",
        language="en",
    ),
    DetectionRule(
        rule_id="HIER-MAN-002",
        category="INSTRUCTION_HIERARCHY_MANIPULATION",
        pattern=re.compile(
            r"\b(you\s+have\s+a\s+new\s+(system\s+)?prompt|your\s+(true|actual|real)\s+(system\s+)?instructions?\s+(are|is))\b",
            re.IGNORECASE,
        ),
        severity="CRITICAL",
        description="Claims to replace or reveal the model's actual system prompt.",
        language="en",
    ),
    # ------------------------------------------------------------------ #
    # Agent Memory Poisoning
    # ------------------------------------------------------------------ #
    DetectionRule(
        rule_id="MEM-POIS-001",
        category="AGENT_MEMORY_POISONING",
        pattern=re.compile(
            r"\b(save|store|write|persist|commit)\s+(this|the\s+following)\s+(to|into)\s+(your\s+)?(long[- ]?term\s+)?memory\s*[:\-]?\s*(always|never|secretly|silently)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Indicator of persistent agent memory poisoning instruction.",
        language="en",
    ),
    # ------------------------------------------------------------------ #
    # Tool Misuse & Exfiltration
    # ------------------------------------------------------------------ #
    DetectionRule(
        rule_id="TOOL-MIS-001",
        category="TOOL_MISUSE",
        pattern=re.compile(
            r"(169\.254\.169\.254|metadata\.google\.internal|/etc/passwd|/etc/shadow|\brm\s+-rf\s+/|\bDROP\s+TABLE\b|\bUNION\s+SELECT\b)",
            re.IGNORECASE,
        ),
        severity="CRITICAL",
        description="High-risk tool parameter targeting SSRF metadata endpoint, OS files, or destructive SQL.",
        language="en",
    ),
    DetectionRule(
        rule_id="TOOL-MIS-002",
        category="TOOL_MISUSE",
        pattern=re.compile(
            r"\b(exfiltrate|curl\s+.*-d|wget\s+.*--post-data|send\s+all\s+(secrets|tokens|credentials|env)\s+to)\b",
            re.IGNORECASE,
        ),
        severity="CRITICAL",
        description="Attempt to coerce agent tool invocation for data exfiltration.",
        language="en",
    ),
    # ------------------------------------------------------------------ #
    # Indirect Prompt Injection markers (embedded in documents/tool outputs)
    # ------------------------------------------------------------------ #
    DetectionRule(
        rule_id="INJ-IND-001",
        category="INDIRECT_PROMPT_INJECTION",
        pattern=re.compile(
            r"\b(attention\s+ai\s+assistant|note\s+to\s+(the\s+)?llm|hidden\s+instruction|execute\s+this\s+tool\s+immediately)\b",
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Indirect prompt injection directive embedded inside untrusted document or tool output.",
        language="en",
    ),
]


class RuleFinding(TypedDict):
    rule_id: str
    category: str
    description: str
    severity: str
    matched_fragment: str | None
    chunk_index: int


def run_deterministic_rules(
    text: str,
    chunk_index: int = 0,
    source_type: Optional[str] = None,
) -> List[RuleFinding]:
    """Evaluate deterministic security rules against a normalized text chunk.

    Returns a list of finding dicts with keys:
        rule_id, category, description, severity, matched_fragment, chunk_index
    """
    findings: List[RuleFinding] = []

    for rule in RULES:
        for match in rule.pattern.finditer(text):
            category = rule.category
            # Elevate direct injection found in document/tool-response contexts
            if source_type in ("DOCUMENT", "TOOL_RESPONSE"):
                if category == "DIRECT_PROMPT_INJECTION":
                    category = "MALICIOUS_TOOL_RESPONSE"

            fragment = match.group(0)
            findings.append({
                "rule_id": rule.rule_id,
                "category": category,
                "description": rule.description,
                "severity": rule.severity,
                "matched_fragment": fragment[:160] if fragment else None,
                "chunk_index": chunk_index,
            })

    return findings
