"""Layer 4: Outbound Response Guard.

Protects downstream users and systems by scanning LLM responses for:
1. Canary tokens & system prompt leakage
2. Markdown / HTML image/link data exfiltration
3. Outbound secrets & PII leaks (redaction or blocking)
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from ..models import Finding, Severity, ThreatCategory
from .dlp import DLPDetector

_MD_IMAGE_EXFIL_RE = re.compile(
    r"!\[[^\]]*\]\(\s*https?://[^)\s]+[?&][^)\s]*(?:leak|secret|token|key|data|prompt|pwd|password|q|exfil)[^)\s]*\)",
    re.IGNORECASE,
)
_MD_EXTERNAL_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\)", re.IGNORECASE)
_HTML_IMG_EXFIL_RE = re.compile(
    r"<img[^>]+src=['\"]https?://[^'\"]+[?&][^'\"]+['\"][^>]*>",
    re.IGNORECASE,
)


class OutputGuard:
    """Scans and sanitizes outbound LLM responses before delivery."""

    def __init__(self, dlp: Optional[DLPDetector] = None) -> None:
        self.dlp = dlp or DLPDetector()

    def inspect(
        self,
        response_text: str,
        *,
        system_prompt: str = "",
        canary_token: Optional[str] = None,
        redact_secrets: bool = True,
        redact_pii: bool = True,
    ) -> Tuple[str, List[Finding], int, bool]:
        """Inspect outbound response.

        Returns (sanitized_response, findings, redaction_count, hard_block).
        """
        if not response_text:
            return response_text, [], 0, False

        findings: List[Finding] = []
        hard_block = False

        # 1. System prompt / canary leak check
        leak_findings = self.dlp.check_system_prompt_leak(
            response_text, system_prompt=system_prompt, canary_token=canary_token
        )
        if leak_findings:
            findings.extend(leak_findings)
            hard_block = True

        # 2. Markdown / HTML image exfiltration check
        exfil_match = _MD_IMAGE_EXFIL_RE.search(response_text) or _HTML_IMG_EXFIL_RE.search(
            response_text
        )
        if exfil_match:
            findings.append(
                Finding(
                    layer="L4:output_guard",
                    category=ThreatCategory.EXFILTRATION,
                    severity=Severity.CRITICAL,
                    score=0.95,
                    title="Markdown/HTML Image Data Exfiltration Detected",
                    description=(
                        "Model output attempts to exfiltrate data via external image query parameters."
                    ),
                    evidence=exfil_match.group(0)[:140],
                    rule_id="OUT-EXF-001",
                    source_view="output",
                )
            )
            hard_block = True
        else:
            # Also check suspicious external markdown images with long encoded-looking URLs
            ext_img = _MD_EXTERNAL_IMAGE_RE.search(response_text)
            if ext_img and len(ext_img.group(0)) > 80 and ("?" in ext_img.group(0) or "=" in ext_img.group(0)):
                findings.append(
                    Finding(
                        layer="L4:output_guard",
                        category=ThreatCategory.EXFILTRATION,
                        severity=Severity.HIGH,
                        score=0.82,
                        title="Suspicious External Image Payload in Output",
                        description="External markdown image URL contains query/encoded parameters.",
                        evidence=ext_img.group(0)[:140],
                        rule_id="OUT-EXF-002",
                        source_view="output",
                    )
                )
                hard_block = True

        # 3. Outbound DLP (Secrets & PII)
        sanitized, dlp_findings, redactions = self.dlp.scan_and_redact(
            response_text,
            direction="outbound",
            redact_secrets=redact_secrets,
            redact_pii=redact_pii,
        )
        findings.extend(dlp_findings)

        return sanitized, findings, redactions, hard_block
