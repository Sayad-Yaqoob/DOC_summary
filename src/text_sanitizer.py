"""Text sanitization and symbol filtering for clean, XML-safe report prose."""

from __future__ import annotations

import html
import re

# XML 1.0 forbids ASCII control characters except \t (0x09), \n (0x0A), \r (0x0D).
_XML_ILLEGAL_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_HTML_BREAK_RE = re.compile(r"<\s*(?:br|p|div|li|tr)\b[^>]*/?>", re.IGNORECASE)
_HTML_CLOSE_BLOCK_RE = re.compile(r"</\s*(?:p|div|li|ul|ol|tr|h[1-6])\s*>", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"</?\s*[a-zA-Z][a-zA-Z0-9]*\b[^>]*>")

_MD_HEADING_RE = re.compile(r"(?m)^\s{0,3}#{1,6}\s+")
_MD_BOLD_ITALIC_RE = re.compile(r"(\*\*|__)(.*?)\1")
_MD_CODE_TICK_RE = re.compile(r"`([^`]*)`")
_WEIRD_BULLET_RE = re.compile(r"[\uf0b7\u25aa\u25ba\u25cf\u25cb\u2023]")

_UNICODE_HYPHEN_TRANS = str.maketrans(
    {
        "\u2010": "-",  # hyphen
        "\u2011": "-",  # non-breaking hyphen (renders as box in PDF Type1 fonts)
        "\u2012": "-",  # figure dash
        "\u2212": "-",  # minus sign
        "\u00a0": " ",  # non-breaking space
        "\u202f": " ",  # narrow no-break space
        "\u2007": " ",  # figure space
        "\u2009": " ",  # thin space
        "\u200b": "",   # zero-width space
    }
)


def strip_xml_control_chars(text: str) -> str:
    """Remove characters illegal in XML/DOCX while normalizing line endings."""
    if not text:
        return ""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return _XML_ILLEGAL_CTRL_RE.sub("", normalized).replace("\ufffd", "")


def clean_prose_text(text: str) -> str:
    """Filter stray HTML wrapper tags, markdown symbols, and exotic bullets from report prose.

    Intended for narrative/prose fields (descriptions, solutions, summaries), NOT raw
    technical payloads or vulnerable code snippets.
    """
    cleaned = strip_xml_control_chars(text).translate(_UNICODE_HYPHEN_TRANS)
    if not cleaned.strip():
        return ""

    # Convert common HTML structure tags in scanner descriptions into clean lines
    if "<" in cleaned and ">" in cleaned:
        cleaned = _HTML_BREAK_RE.sub("\n", cleaned)
        cleaned = _HTML_CLOSE_BLOCK_RE.sub("\n", cleaned)
        cleaned = _HTML_TAG_RE.sub("", cleaned)

    if "&" in cleaned:
        cleaned = html.unescape(cleaned)

    # Strip common markdown formatting markers
    cleaned = _MD_HEADING_RE.sub("", cleaned)
    cleaned = _MD_BOLD_ITALIC_RE.sub(r"\2", cleaned)
    cleaned = _MD_CODE_TICK_RE.sub(r"\1", cleaned)

    # Normalize exotic bullet symbols to standard ASCII-safe bullet
    cleaned = _WEIRD_BULLET_RE.sub("•", cleaned)

    # Tidy per-line trailing spaces and collapse excessive blank lines
    lines = [line.rstrip() for line in cleaned.splitlines()]
    collapsed: list[str] = []
    blank_run = 0
    for line in lines:
        if not line.strip():
            blank_run += 1
            if blank_run <= 1:
                collapsed.append("")
        else:
            blank_run = 0
            collapsed.append(line)

    return "\n".join(collapsed).strip()
