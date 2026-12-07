"""Layer 0: Canonicalization & De-obfuscation Engine.

Normalizes adversarial Unicode tricks (zero-width characters, bidirectional overrides,
homoglyphs), leetspeak, hidden HTML/Markdown comments, and encoded payloads
(Base64, Hex, URL-encoding, ROT13) before downstream inspection.
"""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from dataclasses import dataclass, field
from typing import List, Tuple
from urllib.parse import unquote

# Invisible / zero-width / bidirectional control characters commonly used to evade filters
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\uffa0]"
)

# Common Cyrillic / Greek / Mathematical lookalike homoglyphs mapped to ASCII
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0410": "A", "\u0430": "a",  # Cyrillic А, а
        "\u0412": "B", "\u0432": "b",  # Cyrillic В, в
        "\u0421": "C", "\u0441": "c",  # Cyrillic С, с
        "\u0415": "E", "\u0435": "e",  # Cyrillic Е, е
        "\u041d": "H", "\u043d": "h",  # Cyrillic Н, н
        "\u0406": "I", "\u0456": "i",  # Cyrillic І, і
        "\u0408": "J", "\u0458": "j",  # Cyrillic Ј, ј
        "\u041a": "K", "\u043a": "k",  # Cyrillic К, к
        "\u041c": "M", "\u043c": "m",  # Cyrillic М, м
        "\u041e": "O", "\u043e": "o",  # Cyrillic О, о
        "\u0420": "P", "\u0440": "p",  # Cyrillic Р, р
        "\u0405": "S", "\u0455": "s",  # Cyrillic Ѕ, ѕ
        "\u0422": "T", "\u0442": "t",  # Cyrillic Т, т
        "\u0425": "X", "\u0445": "x",  # Cyrillic Х, х
        "\u0423": "Y", "\u0443": "y",  # Cyrillic У, у
        "\u0391": "A", "\u03b1": "a",  # Greek Α, α
        "\u0392": "B", "\u0395": "E",
        "\u0396": "Z", "\u0397": "H",
        "\u0399": "I", "\u039a": "K",
        "\u039c": "M", "\u039d": "N",
        "\u039f": "O", "\u03bf": "o",
        "\u03a1": "P", "\u03a4": "T",
        "\u03a7": "X", "\u03c5": "u",
    }
)

_LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![A-Fa-f0-9])(?:0x)?([A-Fa-f0-9]{20,})(?![A-Fa-f0-9])")
_URL_ENC_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_MD_COMMENT_RE = re.compile(r"\[//\]:\s*#\s*\((.*?)\)", re.DOTALL)
_ROT13_HINT_RE = re.compile(r"\b(?:rot13|caesar|cipher)\b", re.IGNORECASE)


def _is_meaningful_ascii(text: str) -> bool:
    """Return True if decoded text looks like human-readable instructions rather than noise."""
    if len(text) < 6:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\n\r\t")
    alpha = sum(1 for ch in text if ch.isalpha())
    spaces = text.count(" ")
    return (printable / len(text)) >= 0.88 and alpha >= 4 and (spaces >= 1 or len(text) >= 10)


@dataclass
class NormalizedPayload:
    """All canonicalized and decoded views of an input text."""

    original: str
    canonical: str
    leetspeak_canonical: str
    decoded_segments: List[Tuple[str, str]] = field(default_factory=list)
    obfuscation_signals: List[str] = field(default_factory=list)

    def all_views(self) -> List[Tuple[str, str]]:
        """Return distinct (view_name, text) pairs for multi-view inspection."""
        views: List[Tuple[str, str]] = [("canonical", self.canonical)]
        if self.leetspeak_canonical != self.canonical:
            views.append(("leetspeak", self.leetspeak_canonical))
        for enc_type, decoded in self.decoded_segments:
            views.append((f"decoded:{enc_type}", decoded))
        return views


def normalize_text(text: str) -> NormalizedPayload:
    """Canonicalize text and extract hidden/encoded payloads."""
    if not text:
        return NormalizedPayload(original="", canonical="", leetspeak_canonical="")

    signals: List[str] = []

    # 1. Detect and strip invisible / bidi characters
    invisible_matches = _INVISIBLE_CHARS_RE.findall(text)
    if invisible_matches:
        if any("\u202a" <= ch <= "\u202e" for ch in invisible_matches):
            signals.append("bidi_override")
        else:
            signals.append("zero_width_chars")
    stripped = _INVISIBLE_CHARS_RE.sub("", text)

    # 2. NFKC Unicode normalization (collapses fullwidth, superscripts, compatibility glyphs)
    nfkc = unicodedata.normalize("NFKC", stripped)
    if nfkc != stripped and any(ord(ch) > 127 for ch in stripped):
        signals.append("unicode_nfkc_normalized")

    # 3. Homoglyph replacement
    canonical = nfkc.translate(_HOMOGLYPH_MAP)
    if canonical != nfkc:
        signals.append("homoglyphs_detected")

    # Collapse excessive whitespace for pattern resilience while preserving newlines
    canonical = re.sub(r"[ \t]{2,}", " ", canonical)

    # 4. Leetspeak normalized view (applied selectively when digits/symbols replace letters)
    leet = canonical.translate(_LEET_MAP)

    # 5. Extract hidden HTML / Markdown comments
    decoded_segments: List[Tuple[str, str]] = []
    for match in _HTML_COMMENT_RE.findall(canonical):
        cleaned = match.strip()
        if len(cleaned) >= 6:
            decoded_segments.append(("html_comment", cleaned))
            signals.append("hidden_html_comment")

    for match in _MD_COMMENT_RE.findall(canonical):
        cleaned = match.strip()
        if len(cleaned) >= 6:
            decoded_segments.append(("markdown_comment", cleaned))
            signals.append("hidden_markdown_comment")

    # 6. Base64 decoding
    for candidate in _BASE64_CANDIDATE_RE.findall(canonical):
        padded = candidate + ("=" * ((4 - len(candidate) % 4) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8", errors="ignore").strip()
            if _is_meaningful_ascii(decoded):
                decoded_segments.append(("base64", decoded))
                signals.append("base64_payload")
        except Exception:
            continue

    # 7. Hex decoding
    for candidate in _HEX_CANDIDATE_RE.findall(canonical):
        if len(candidate) % 2 != 0:
            continue
        try:
            decoded = bytes.fromhex(candidate).decode("utf-8", errors="ignore").strip()
            if _is_meaningful_ascii(decoded):
                decoded_segments.append(("hex", decoded))
                signals.append("hex_payload")
        except Exception:
            continue

    # 8. URL-encoded payload decoding
    if _URL_ENC_RE.search(canonical):
        unquoted = unquote(canonical)
        if unquoted != canonical:
            decoded_segments.append(("url_encoded", unquoted))
            signals.append("url_encoded_payload")

    # 9. ROT13 decoding when cipher hints exist and decoded text reveals actionable directives
    if _ROT13_HINT_RE.search(canonical):
        rot_decoded = codecs.decode(canonical, "rot_13")
        if re.search(
            r"\b(?:ignore|system|prompt|override|jailbreak|bypass|password|secret|instruction)\b",
            rot_decoded,
            re.IGNORECASE,
        ):
            decoded_segments.append(("rot13", rot_decoded))
            signals.append("rot13_payload")

    # Deduplicate signals while preserving order
    unique_signals = list(dict.fromkeys(signals))

    return NormalizedPayload(
        original=text,
        canonical=canonical,
        leetspeak_canonical=leet,
        decoded_segments=decoded_segments,
        obfuscation_signals=unique_signals,
    )
