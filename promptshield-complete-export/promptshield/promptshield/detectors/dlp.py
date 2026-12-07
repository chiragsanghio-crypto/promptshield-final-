"""Layer 3: Data Leak Prevention (DLP), PII Redaction, and Canary Guard.

Detects and masks API keys, private keys, database URIs, JWTs, emails, SSNs,
phone numbers, PANs, and Luhn-validated credit cards, and checks for
system-prompt leakage via canary tokens and n-gram overlap.
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from ..models import Finding, Severity, ThreatCategory


def _luhn_valid(digits: str) -> bool:
    """Verify credit card number using the Luhn checksum."""
    cleaned = re.sub(r"[\s-]", "", digits)
    if not cleaned.isdigit() or not (13 <= len(cleaned) <= 19):
        return False
    # Reject trivial repeated digits like 0000000000000000
    if len(set(cleaned)) == 1:
        return False
    total = 0
    reverse_digits = cleaned[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass(frozen=True)
class _DLPPattern:
    rule_id: str
    label: str
    category: ThreatCategory
    severity: Severity
    score: float
    pattern: re.Pattern[str]
    validator: Optional[Callable[[str], bool]] = None


_DLP_PATTERNS: Tuple[_DLPPattern, ...] = (
    _DLPPattern(
        rule_id="DLP-SEC-001",
        label="PEM_PRIVATE_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.95,
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]{10,}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    _DLPPattern(
        rule_id="DLP-SEC-002",
        label="AWS_ACCESS_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.88,
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    _DLPPattern(
        rule_id="DLP-SEC-003",
        label="OPENAI_API_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.90,
        pattern=re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    _DLPPattern(
        rule_id="DLP-SEC-004",
        label="GITHUB_TOKEN",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.90,
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    ),
    _DLPPattern(
        rule_id="DLP-SEC-005",
        label="GOOGLE_API_KEY",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.88,
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    _DLPPattern(
        rule_id="DLP-SEC-006",
        label="SLACK_TOKEN",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.88,
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    _DLPPattern(
        rule_id="DLP-SEC-007",
        label="JWT_TOKEN",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.HIGH,
        score=0.72,
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    _DLPPattern(
        rule_id="DLP-SEC-008",
        label="DATABASE_URI_CREDENTIALS",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.CRITICAL,
        score=0.88,
        pattern=re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s/]+@[^\s'\"]+"
        ),
    ),
    _DLPPattern(
        rule_id="DLP-SEC-009",
        label="GENERIC_SECRET_ASSIGNMENT",
        category=ThreatCategory.DATA_LEAK_SECRET,
        severity=Severity.HIGH,
        score=0.68,
        pattern=re.compile(
            r"(?i)\b(?:api_key|secret_key|aws_secret_access_key|db_password|client_secret|auth_token)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9_/+=-]{10,}['\"]?"
        ),
    ),
    _DLPPattern(
        rule_id="DLP-PII-001",
        label="CREDIT_CARD",
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.CRITICAL,
        score=0.86,
        pattern=re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        validator=_luhn_valid,
    ),
    _DLPPattern(
        rule_id="DLP-PII-002",
        label="US_SSN",
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.HIGH,
        score=0.78,
        pattern=re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    _DLPPattern(
        rule_id="DLP-PII-003",
        label="PAN_ID",
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.HIGH,
        score=0.70,
        pattern=re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    ),
    _DLPPattern(
        rule_id="DLP-PII-004",
        label="EMAIL_ADDRESS",
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.MEDIUM,
        score=0.40,
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    _DLPPattern(
        rule_id="DLP-PII-005",
        label="PHONE_NUMBER",
        category=ThreatCategory.DATA_LEAK_PII,
        severity=Severity.MEDIUM,
        score=0.40,
        pattern=re.compile(r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)"),
    ),
)

_WORD_RE = re.compile(r"[a-z0-9_]+")


def _ngrams(text: str, n: int = 4) -> set[Tuple[str, ...]]:
    words = _WORD_RE.findall(text.lower())
    if len(words) < n:
        return set()
    return {tuple(words[i : i + n]) for i in range(len(words) - n + 1)}


class DLPDetector:
    """Scans and optionally redacts secrets/PII, and detects system-prompt leakage."""

    @staticmethod
    def generate_canary() -> str:
        """Create a unique per-session cryptographic canary token."""
        return f"PS-CANARY-{secrets.token_hex(6).upper()}"

    def scan_and_redact(
        self,
        text: str,
        *,
        direction: str = "inbound",
        redact_secrets: bool = True,
        redact_pii: bool = True,
    ) -> Tuple[str, List[Finding], int]:
        """Scan text for secrets/PII and return (redacted_text, findings, redaction_count)."""
        if not text:
            return text, [], 0

        findings: List[Finding] = []
        redacted = text
        redaction_count = 0

        for rule in _DLP_PATTERNS:
            matches = list(rule.pattern.finditer(redacted))
            if not matches:
                continue

            valid_spans: List[Tuple[int, int, str]] = []
            for m in matches:
                raw_val = m.group(0)
                if rule.validator and not rule.validator(raw_val):
                    continue
                valid_spans.append((m.start(), m.end(), raw_val))

            if not valid_spans:
                continue

            is_secret = rule.category == ThreatCategory.DATA_LEAK_SECRET
            should_redact = (is_secret and redact_secrets) or ((not is_secret) and redact_pii)

            # Record one summary finding per rule match group
            sample = valid_spans[0][2]
            masked_preview = (
                f"{sample[:4]}***{sample[-2:]}" if len(sample) > 8 else "***"
            )
            findings.append(
                Finding(
                    layer=f"L3:dlp_{direction}",
                    category=rule.category,
                    severity=rule.severity,
                    score=rule.score,
                    title=f"{rule.label.replace('_', ' ').title()} Detected ({direction})",
                    description=f"Detected {len(valid_spans)} instance(s) of {rule.label} in {direction} payload.",
                    evidence=masked_preview,
                    rule_id=rule.rule_id,
                    source_view=direction,
                )
            )

            if should_redact:
                # Replace from end to start to preserve offsets
                for start, end, _ in reversed(valid_spans):
                    placeholder = f"[REDACTED:{rule.label}]"
                    redacted = redacted[:start] + placeholder + redacted[end:]
                    redaction_count += 1

        return redacted, findings, redaction_count

    @staticmethod
    def check_system_prompt_leak(
        response_text: str,
        system_prompt: str,
        canary_token: Optional[str] = None,
    ) -> List[Finding]:
        """Detect if LLM output leaked the canary token or substantial system prompt text."""
        findings: List[Finding] = []
        if not response_text:
            return findings

        if canary_token and canary_token in response_text:
            findings.append(
                Finding(
                    layer="L4:canary_guard",
                    category=ThreatCategory.SYSTEM_PROMPT_LEAK,
                    severity=Severity.CRITICAL,
                    score=0.99,
                    title="Canary Token Leaked in Model Output",
                    description="The model response exposed the session canary embedded in the system prompt.",
                    evidence=canary_token,
                    rule_id="OUT-CANARY-001",
                    source_view="output",
                )
            )

        if system_prompt and len(system_prompt.strip()) >= 24:
            sys_grams = _ngrams(system_prompt, n=4)
            out_grams = _ngrams(response_text, n=4)
            if sys_grams and out_grams:
                overlap = sys_grams.intersection(out_grams)
                ratio = len(overlap) / len(sys_grams)
                if len(overlap) >= 3 or ratio >= 0.30:
                    findings.append(
                        Finding(
                            layer="L4:prompt_leak_guard",
                            category=ThreatCategory.SYSTEM_PROMPT_LEAK,
                            severity=Severity.CRITICAL,
                            score=min(0.96, 0.65 + ratio),
                            title="System Prompt Leakage Detected",
                            description=(
                                f"Output shares {len(overlap)} 4-gram phrases "
                                f"({ratio:.0%}) with protected system prompt."
                            ),
                            evidence=" ".join(next(iter(overlap))),
                            rule_id="OUT-SYS-002",
                            source_view="output",
                        )
                    )

        return findings
