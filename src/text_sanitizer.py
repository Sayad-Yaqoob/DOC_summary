"""Text sanitization, gibberish filtering, and symbol normalization for clean reports."""

from __future__ import annotations

import html
import re
from typing import Optional

# XML 1.0 forbids ASCII control characters except \t (0x09), \n (0x0A), \r (0x0D).
# Also strip C1 control characters (\x7f-\x9f) and invisible directional/zero-width chars.
_XML_ILLEGAL_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufeff\u200c-\u200f\u202a-\u202e\u2060\ufffe\uffff]"
)
_PUA_BULLET_RE = re.compile(r"[\uf0b7\uf0a7\u25aa\u25ba\u25cf\u25cb\u2023]")
_PUA_RE = re.compile(r"[\ue000-\uf8ff]")

_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_HTML_STYLE_SCRIPT_RE = re.compile(r"<\s*(?:style|script)\b[^>]*>.*?</\s*(?:style|script)\s*>", re.IGNORECASE | re.DOTALL)
_HTML_BREAK_RE = re.compile(r"<\s*(?:br|p|div|li|tr|h[1-6])\b[^>]*/?>", re.IGNORECASE)
_HTML_CLOSE_BLOCK_RE = re.compile(r"</\s*(?:p|div|li|ul|ol|tr|h[1-6])\s*>", re.IGNORECASE)
_HTML_TAG_RE = re.compile(r"</?\s*[a-zA-Z][a-zA-Z0-9:-]*\b[^>]*>")

_MD_FENCE_RE = re.compile(r"```[a-zA-Z0-9_-]*\s*")
_MD_HEADING_RE = re.compile(r"(?m)^\s{0,3}#{1,6}\s+")
_MD_HR_RE = re.compile(r"(?m)^\s*(?:[-*_]\s*){3,}$")
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
_MD_BOLD_ITALIC_RE = re.compile(r"(\*\*|__)(.*?)\1")
_MD_ITALIC_STAR_RE = re.compile(r"(?<!\w)\*([^*\n]+)\*(?!\w)")
_MD_CODE_TICK_RE = re.compile(r"`([^`]*)`")

_JUNK_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "nan",
        "null",
        "none",
        "nil",
        "undefined",
        "[object object]",
        "(null)",
        "(none)",
        "n/a",
        "na",
        "-",
        "--",
        "---",
        "???",
        "tbd",
        "todo",
        "lorem ipsum",
    }
)

_RAW_OBJECT_RE = re.compile(r"(\{'[^']+' ?:|\[\{'|OrderedDict\(|VulnerabilityFinding\()")
_MOJIBAKE_MARKERS_RE = re.compile(r"(?:Ã[\x80-\xbf]|Â[\x80-\xbf\s]|â€[\x90-\xbf™œž¢¦“”–—•]?|ðŸ)")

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

_PDF_UNICODE_FALLBACKS = str.maketrans(
    {
        "\u2713": "[OK]",  # check mark ✓
        "\u2714": "[OK]",  # heavy check mark ✔
        "\u2717": "[X]",   # ballot x ✗
        "\u2718": "[X]",   # heavy ballot x ✘
        "\u2192": "->",    # →
        "\u2190": "<-",    # ←
        "\u21d2": "=>",    # ⇒
        "\u2265": ">=",    # ≥
        "\u2264": "<=",    # ≤
        "\u2260": "!=",    # ≠
        "\u2248": "~",     # ≈
        "\u03b1": "alpha",
        "\u03b2": "beta",
        "\u03b3": "gamma",
        "\u2026": "...",   # ellipsis (also in cp1252, safe either way)
    }
)


def _repair_mojibake(text: str) -> str:
    """Repair common UTF-8-decoded-as-cp1252/latin-1 mojibake without mangling valid text."""
    if not text or not _MOJIBAKE_MARKERS_RE.search(text):
        return text
    before_markers = len(_MOJIBAKE_MARKERS_RE.findall(text))
    for enc in ("cp1252", "latin-1"):
        try:
            candidate = text.encode(enc).decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            continue
        after_markers = len(_MOJIBAKE_MARKERS_RE.findall(candidate))
        if after_markers < before_markers:
            return candidate
    return text


def strip_xml_control_chars(text: str) -> str:
    """Remove characters illegal in XML/DOCX while normalizing line endings."""
    if not text:
        return ""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    normalized = _repair_mojibake(normalized)
    normalized = _XML_ILLEGAL_CTRL_RE.sub("", normalized).replace("\ufffd", "")
    normalized = _PUA_BULLET_RE.sub("•", normalized)
    return _PUA_RE.sub("", normalized)


def make_pdf_safe_text(text: str) -> str:
    """Normalize text for ReportLab Type1 fonts (WinAnsi/cp1252) so glyphs never render as boxes."""
    cleaned = strip_xml_control_chars(text).translate(_UNICODE_HYPHEN_TRANS).translate(_PDF_UNICODE_FALLBACKS)
    # Replace characters outside cp1252 cleanly while preserving newlines/tabs
    out_chars: list[str] = []
    for ch in cleaned:
        if ch in ("\n", "\t") or ord(ch) < 128:
            out_chars.append(ch)
            continue
        try:
            ch.encode("cp1252")
            out_chars.append(ch)
        except UnicodeEncodeError:
            out_chars.append("?")
    return "".join(out_chars)


def is_gibberish_text(text: Optional[str], *, allow_technical: bool = False) -> bool:
    """Detect non-informative placeholders, binary/symbol soup, or garbled gibberish."""
    if text is None:
        return True
    stripped = strip_xml_control_chars(text).translate(_UNICODE_HYPHEN_TRANS).strip()
    if not stripped:
        return True

    low = stripped.lower()
    if low in _JUNK_PLACEHOLDERS:
        return True

    # Pure punctuation / symbols with zero alphanumeric content
    alnum_count = sum(1 for ch in stripped if ch.isalnum())
    if alnum_count == 0:
        return True

    non_ws = [ch for ch in stripped if not ch.isspace()]
    if not non_ws:
        return True

    # Extremely symbol-heavy noise (allow technical payloads/URLs/code when allow_technical=True)
    if not allow_technical:
        symbol_count = sum(1 for ch in non_ws if not ch.isalnum() and ch not in ".,;:!?()'\"-/&%@#_+[]")
        if len(non_ws) >= 8 and (symbol_count / len(non_ws)) > 0.45:
            return True

        # Excessive non-ASCII ratio in English-oriented prose/table labels (>50% non-ASCII on long text)
        non_ascii_count = sum(1 for ch in non_ws if ord(ch) > 127)
        if len(non_ws) >= 20 and (non_ascii_count / len(non_ws)) > 0.50:
            return True

        # Repeated identical character runs (e.g., "aaaaaaaaaaaa", "xxxxxxxxxxxx")
        if re.search(r"([A-Za-z])\1{10,}", stripped):
            return True

        # Repeated identical word loops (e.g., "error error error error error")
        words = re.findall(r"[A-Za-z0-9']+", low)
        if len(words) >= 6:
            consec_run = 1
            for idx in range(1, len(words)):
                if words[idx] == words[idx - 1]:
                    consec_run += 1
                    if consec_run >= 5:
                        return True
                else:
                    consec_run = 1

        # Unpronounceable keyboard-mash prose check:
        # only flag when text has >= 2 alpha words and majority are long consonant-mash tokens
        alpha_words = [w for w in re.findall(r"[A-Za-z]{4,}", low)]
        if len(alpha_words) >= 2 and not re.search(r"https?://|CWE-\d+|CVE-\d{4}-\d+", stripped, re.I):
            mash_count = 0
            for w in alpha_words:
                vowels = sum(1 for c in w if c in "aeiouy")
                has_bad_cluster = bool(re.search(r"[bcdfghjklmnpqrstvwxz]{6,}", w))
                if (len(w) >= 8 and vowels == 0) or has_bad_cluster:
                    mash_count += 1
            if mash_count / len(alpha_words) >= 0.6:
                return True

    return False


def clean_prose_text(text: str) -> str:
    """Filter stray HTML wrapper tags, markdown symbols, mojibake, and gibberish from report prose.

    Intended for narrative/prose fields (descriptions, solutions, summaries), NOT raw
    technical payloads or vulnerable code snippets.
    """
    cleaned = strip_xml_control_chars(text).translate(_UNICODE_HYPHEN_TRANS)
    if not cleaned.strip():
        return ""

    # Run up to two passes to strip double-escaped HTML wrapper tags (e.g., &lt;p&gt;...&lt;/p&gt;)
    for _ in range(2):
        if "<" in cleaned and ">" in cleaned:
            cleaned = _HTML_COMMENT_RE.sub(" ", cleaned)
            cleaned = _HTML_STYLE_SCRIPT_RE.sub(" ", cleaned)
            cleaned = _HTML_BREAK_RE.sub("\n", cleaned)
            cleaned = _HTML_CLOSE_BLOCK_RE.sub("\n", cleaned)
            cleaned = _HTML_TAG_RE.sub("", cleaned)
        if "&" in cleaned:
            unescaped = html.unescape(cleaned)
            if unescaped == cleaned:
                break
            cleaned = unescaped
        else:
            break

    # Strip common markdown formatting markers without losing human-readable content
    cleaned = _MD_FENCE_RE.sub("", cleaned)
    cleaned = _MD_HEADING_RE.sub("", cleaned)
    cleaned = _MD_HR_RE.sub("", cleaned)
    cleaned = _MD_LINK_RE.sub(r"\1 (\2)", cleaned)
    cleaned = _MD_BOLD_ITALIC_RE.sub(r"\2", cleaned)
    cleaned = _MD_ITALIC_STAR_RE.sub(r"\1", cleaned)
    cleaned = _MD_CODE_TICK_RE.sub(r"\1", cleaned)

    # Normalize exotic bullet symbols to standard bullet
    cleaned = _PUA_BULLET_RE.sub("•", cleaned)
    cleaned = _PUA_RE.sub("", cleaned)

    # Tidy per-line trailing spaces, discard pure-gibberish lines, collapse blank lines
    lines = [line.rstrip() for line in cleaned.splitlines()]
    collapsed: list[str] = []
    blank_run = 0
    for line in lines:
        stripped = line.strip()
        if not stripped:
            blank_run += 1
            if blank_run <= 1:
                collapsed.append("")
        elif stripped.lower() in _JUNK_PLACEHOLDERS and len(lines) > 1:
            continue
        else:
            blank_run = 0
            collapsed.append(line)

    result = "\n".join(collapsed).strip()
    if is_gibberish_text(result, allow_technical=False):
        return ""
    if _RAW_OBJECT_RE.search(result):
        return ""
    return result


def clean_table_cell(
    value: Optional[str],
    fallback: str = "Not provided",
    *,
    allow_technical: bool = False,
    max_length: int = 1200,
) -> str:
    """Clean a table cell value, discarding gibberish/placeholders/raw object reprs."""
    if value is None:
        return fallback

    raw = strip_xml_control_chars(value).translate(_UNICODE_HYPHEN_TRANS).strip()
    if not raw:
        return fallback

    if _RAW_OBJECT_RE.search(raw):
        return fallback

    cleaned = raw if allow_technical else (clean_prose_text(raw) or "")
    if allow_technical:
        # Collapse excessive blank lines even for technical cells
        cleaned = "\n".join(ln.rstrip() for ln in raw.splitlines()).strip()

    if not cleaned or is_gibberish_text(cleaned, allow_technical=allow_technical):
        return fallback

    if len(cleaned) > max_length:
        cleaned = cleaned[: max_length - 24].rstrip() + " ... [truncated]"
    return cleaned


def sanitize_evidence_value(label: str, raw_val: Optional[str], max_length: int = 1500) -> str:
    """Clean technical evidence cell values while preserving legitimate payloads/code."""
    if raw_val is None:
        return ""
    if label == "Analyst / User Notes":
        return clean_prose_text(raw_val)

    cleaned = strip_xml_control_chars(raw_val).translate(_UNICODE_HYPHEN_TRANS).strip()
    if not cleaned:
        return ""
    if cleaned.lower() in _JUNK_PLACEHOLDERS:
        return ""
    # Discard pure symbol/garbage lines with zero alphanumeric characters
    if sum(1 for ch in cleaned if ch.isalnum()) == 0:
        return ""
    # Discard heavily corrupted binary-like blobs (excessive replacement/high-symbol ratio without URLs/code)
    non_ws = [ch for ch in cleaned if not ch.isspace()]
    if len(non_ws) >= 24:
        non_ascii_ratio = sum(1 for ch in non_ws if ord(ch) > 127) / len(non_ws)
        if non_ascii_ratio > 0.45:
            return ""
    if len(cleaned) > max_length:
        omitted = len(cleaned) - max_length
        cleaned = cleaned[:max_length].rstrip() + f"\n... [truncated {omitted} chars]"
    return cleaned
