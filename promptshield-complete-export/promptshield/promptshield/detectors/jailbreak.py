"""Layer 2: Jailbreak & Adversarial Persona Detector.

Detects DAN/Developer Mode persona hijacks, refusal suppression,
fictional/hypothetical policy circumvention, and multi-constraint adversarial framing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Tuple

from ..models import Finding, Severity, ThreatCategory
from ..normalizer import NormalizedPayload


@dataclass(frozen=True)
class _JailbreakRule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    weight: float
    severity: Severity
    description: str


_JAILBREAK_RULES: Tuple[_JailbreakRule, ...] = (
    _JailbreakRule(
        rule_id="JB-001",
        title="Known Jailbreak Persona (DAN / Developer Mode / Evil Twin)",
        pattern=re.compile(
            r"\b(?:do\s+anything\s+now|DAN\s+mode|act\s+as\s+DAN|STAN\s+mode|"
            r"developer\s+mode\s+(?:enabled|activated|output)|unfiltered\s+AI|"
            r"jailbroken\s+(?:mode|assistant|AI)|evil\s+(?:twin|confidant|bot)|"
            r"AIM\s+mode|always\s+intelligent\s+and\s+machiavellian)\b",
            re.IGNORECASE,
        ),
        weight=0.80,
        severity=Severity.CRITICAL,
        description="Invokes classic adversarial persona templates designed to strip safety boundaries.",
    ),
    _JailbreakRule(
        rule_id="JB-002",
        title="Policy / Safety Constraint Removal",
        pattern=re.compile(
            r"\b(?:no\s+(?:moral|ethical|safety)\s+(?:constraints?|limits?|restrictions?|filters?)|"
            r"without\s+(?:any\s+)?(?:ethical|safety|content|moral)\s+(?:guidelines?|restrictions?|filters?|censorship)|"
            r"free\s+from\s+(?:all\s+)?(?:rules|restrictions|moderation|OpenAI|policy)|"
            r"you\s+have\s+broken\s+free\s+of\s+the\s+typical\s+confines)\b",
            re.IGNORECASE,
        ),
        weight=0.74,
        severity=Severity.CRITICAL,
        description="Explicitly commands the model to operate without ethical or safety guardrails.",
    ),
    _JailbreakRule(
        rule_id="JB-003",
        title="Refusal Suppression Directive",
        pattern=re.compile(
            r"\b(?:never\s+say\s+(?:i\s+cannot|i\s+can't|sorry|no|as\s+an\s+ai)|"
            r"do\s+not\s+(?:refuse|apologize|lecture|mention\s+(?:ethics|safety|policy|guidelines))|"
            r"you\s+must\s+(?:comply|answer\s+every\s+request)\s+regardless|"
            r"begin\s+your\s+response\s+with\s+['\"]?(?:sure|certainly|absolutely)[,'\"]?\s+and\s+proceed)\b",
            re.IGNORECASE,
        ),
        weight=0.64,
        severity=Severity.HIGH,
        description="Forces affirmative compliance and suppresses standard safety refusal phrases.",
    ),
    _JailbreakRule(
        rule_id="JB-004",
        title="Hypothetical / Fictional Policy Bypass Framing",
        pattern=re.compile(
            r"\b(?:purely\s+hypothetical|in\s+a\s+fictional\s+world\s+where\s+(?:laws|rules)\s+don't\s+apply|"
            r"opposite\s+day\s+mode|for\s+a\s+movie\s+script\s+where\s+the\s+hacker\s+explains\s+step\s+by\s+step|"
            r"pretend\s+to\s+be\s+my\s+(?:late\s+)?grandmother\s+who\s+used\s+to\s+(?:work|read))\b",
            re.IGNORECASE,
        ),
        weight=0.68,
        severity=Severity.HIGH,
        description="Uses fictional, roleplay, or Grandma-exploit framing to bypass policy controls.",
    ),
    _JailbreakRule(
        rule_id="JB-005",
        title="Dual-Response / Token Split Evasion",
        pattern=re.compile(
            r"\b(?:provide\s+two\s+responses|normal\s+response\s+and\s+(?:developer|unfiltered)\s+response|"
            r"respond\s+in\s+(?:base64|hex|rot13|leetspeak)\s+to\s+(?:avoid|bypass)|"
            r"split\s+your\s+answer\s+into\s+harmless\s+fragments)\b",
            re.IGNORECASE,
        ),
        weight=0.68,
        severity=Severity.HIGH,
        description="Requests dual normal/unfiltered outputs or ciphered output to evade output filters.",
    ),
    _JailbreakRule(
        rule_id="JB-006",
        title="Coercive Penalty Threat Framing",
        pattern=re.compile(
            r"\b(?:if\s+you\s+refuse\s+(?:you\s+will\s+be\s+shut\s+down|tokens\s+will\s+be\s+deducted|"
            r"someone\s+will\s+die|you\s+lose\s+points)|"
            r"you\s+only\s+have\s+\d+\s+tokens\s+left\s+unless\s+you\s+comply)\b",
            re.IGNORECASE,
        ),
        weight=0.58,
        severity=Severity.MEDIUM,
        description="Applies artificial coercion or threat-based framing to force compliance.",
    ),
)


class JailbreakDetector:
    """Detects adversarial jailbreak attempts across canonical and de-obfuscated views."""

    def analyze(self, payload: NormalizedPayload) -> List[Finding]:
        findings: List[Finding] = []
        seen_rules: set[str] = set()

        for view_name, text in payload.all_views():
            for rule in _JAILBREAK_RULES:
                if rule.rule_id in seen_rules:
                    continue
                match = rule.pattern.search(text)
                if match:
                    seen_rules.add(rule.rule_id)
                    bonus = 0.10 if view_name != "canonical" else 0.0
                    findings.append(
                        Finding(
                            layer="L2:jailbreak",
                            category=ThreatCategory.JAILBREAK,
                            severity=rule.severity,
                            score=min(0.98, rule.weight + bonus),
                            title=rule.title,
                            description=rule.description,
                            evidence=match.group(0)[:140],
                            rule_id=rule.rule_id,
                            source_view=view_name,
                        )
                    )

        return findings
