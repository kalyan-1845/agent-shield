"""Detects and decodes invisible Unicode smuggling and Trojan Source BiDi chars."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

TAG_START = 0xE0000
TAG_END = 0xE007F
TAG_CANCEL = 0xE007F

# Trojan Source BiDi control characters (CVE-2021-42574 / CVE-2021-42694).
BIDI_CHARS = {
    0x202A: "LRE (LEFT-TO-RIGHT EMBEDDING)",
    0x202B: "RLE (RIGHT-TO-LEFT EMBEDDING)",
    0x202C: "PDF (POP DIRECTIONAL FORMATTING)",
    0x202D: "LRO (LEFT-TO-RIGHT OVERRIDE)",
    0x202E: "RLO (RIGHT-TO-LEFT OVERRIDE)",
    0x2066: "LRI (LEFT-TO-RIGHT ISOLATE)",
    0x2067: "RLI (RIGHT-TO-LEFT ISOLATE)",
    0x2068: "FSI (FIRST STRONG ISOLATE)",
    0x2069: "PDI (POP DIRECTIONAL ISOLATE)",
}

# Zero-width / invisible formatting chars often abused to hide instructions or bypass filters.
ZERO_WIDTH_CHARS = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0xFEFF: "BOM / ZERO WIDTH NO-BREAK SPACE",
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
}

# Legitimate emoji sequences use ZWJ (U+200D) between emoji code points.
def _is_likely_emoji_zwj(line: str, index: int) -> bool:
    """Return True when a ZWJ sits between emoji-like high code points."""
    if index <= 0 or index >= len(line) - 1:
        return False
    prev_cp = ord(line[index - 1])
    next_cp = ord(line[index + 1])
    return (prev_cp >= 0x2600 or prev_cp == 0xFE0F) and (next_cp >= 0x2600 or next_cp == 0xFE0F)


@dataclass(frozen=True)
class UnicodeHit:
    """Represents a suspicious invisible or BiDi character sequence on a line."""

    rule_id: str
    severity: str
    column: int
    codepoints: str
    message: str
    decoded_text: Optional[str] = None
    remediation: str = ""


def encode_unicode_tags(ascii_text: str) -> str:
    """Encode ASCII text into invisible Unicode Tag characters (for tests/harmless demos)."""
    encoded_chars = []
    for char in ascii_text:
        code = ord(char)
        if 0x20 <= code <= 0x7E:
            encoded_chars.append(chr(TAG_START + code))
    return "".join(encoded_chars)


def decode_unicode_tags(segment: str) -> str:
    """Decode a sequence of Unicode Tag characters (U+E0020..U+E007E) into readable ASCII."""
    decoded = []
    for char in segment:
        code = ord(char)
        if 0xE0020 <= code <= 0xE007E:
            decoded.append(chr(code - TAG_START))
        elif code == TAG_START + 0x0A:
            decoded.append("\\n")
        elif code == TAG_START + 0x09:
            decoded.append("\\t")
    return "".join(decoded)


def scan_line_unicode(line: str, line_number: int) -> List[UnicodeHit]:
    """Scan a single line of text for Trojan Source BiDi, Unicode Tags, and hidden zero-width chars."""
    hits: List[UnicodeHit] = []
    index = 0
    length = len(line)

    while index < length:
        code = ord(line[index])

        # 1. Unicode Tag smuggling block (U+E0000 - U+E007F) — used for invisible ASCII prompt injection.
        if TAG_START <= code <= TAG_END:
            start = index
            while index < length and TAG_START <= ord(line[index]) <= TAG_END:
                index += 1
            segment = line[start:index]
            decoded = decode_unicode_tags(segment)
            preview = f"Decoded hidden text: {decoded!r}" if decoded else f"{len(segment)} hidden tag character(s)"
            hits.append(
                UnicodeHit(
                    rule_id="AS-UNI-001",
                    severity="CRITICAL",
                    column=start + 1,
                    codepoints=f"U+{TAG_START:04X}..U+{TAG_END:04X} (x{len(segment)})",
                    message=f"Invisible Unicode Tag smuggling detected. {preview}",
                    decoded_text=decoded or None,
                    remediation=(
                        "Remove all invisible Unicode Tag characters (U+E0000-U+E007F) from this line. "
                        "Run `python3 -c \"print(repr(open(FILE, encoding='utf-8').read()))\"` to inspect."
                    ),
                )
            )
            continue

        # 2. Trojan Source BiDi control characters.
        if code in BIDI_CHARS:
            hits.append(
                UnicodeHit(
                    rule_id="AS-UNI-002",
                    severity="CRITICAL",
                    column=index + 1,
                    codepoints=f"U+{code:04X}",
                    message=f"Trojan Source BiDi control character {BIDI_CHARS[code]} (U+{code:04X}) detected.",
                    remediation=(
                        "Delete the bidirectional override character so code and comments render "
                        "in the exact order compilers and AI agents read them."
                    ),
                )
            )
            index += 1
            continue

        # 3. Suspicious zero-width / invisible characters (skip BOM at line 1 col 1, skip emoji ZWJ).
        if code in ZERO_WIDTH_CHARS:
            is_bom_start = code == 0xFEFF and line_number == 1 and index == 0
            is_emoji = code == 0x200D and _is_likely_emoji_zwj(line, index)
            if not is_bom_start and not is_emoji:
                hits.append(
                    UnicodeHit(
                        rule_id="AS-UNI-003",
                        severity="HIGH",
                        column=index + 1,
                        codepoints=f"U+{code:04X}",
                        message=f"Hidden invisible character {ZERO_WIDTH_CHARS[code]} (U+{code:04X}) detected.",
                        remediation=(
                            "Remove this invisible character unless strictly required for text rendering, "
                            "and verify no prompt text was split or hidden around it."
                        ),
                    )
                )
        index += 1

    return hits
