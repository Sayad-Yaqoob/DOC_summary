"""Strict structured AI output contracts and factual verification."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from src.ai.privacy_policy import OutboundGroqPayload
from src.data_models import AnalysisStatistics
from src.text_sanitizer import clean_prose_text, is_gibberish_text

_CODE_FENCE_RE = re.compile(r"```")
_HEADING_LINE_RE = re.compile(r"(?m)^\s*#{1,6}\s+")
_RAW_OBJECT_RE = re.compile(r"(\{'[^']+' ?:|\[\{'|OrderedDict\(|VulnerabilityFinding\()")

_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CVE_CWE_RE = re.compile(r"\b(?:CVE-\d{4}-\d+|CWE-\d+)\b", re.IGNORECASE)
_CVSS_VEC_RE = re.compile(r"CVSS:\d+\.\d+/", re.IGNORECASE)
_CODE_HINT_RE = re.compile(r"<script|\$_GET|\$_POST|SELECT\s+\*\s+FROM", re.IGNORECASE)


@dataclass(frozen=True)
class SectionContract:
    """Contract defining bounds and validation rules for an AI-generated section."""

    section_name: str
    max_paragraphs: int
    max_words: int
    min_chars_per_paragraph: int


EXECUTIVE_SUMMARY_CONTRACT = SectionContract(
    section_name="Executive Summary",
    max_paragraphs=4,
    max_words=280,
    min_chars_per_paragraph=20,
)

FINDING_CONTEXT_CONTRACT = SectionContract(
    section_name="Finding Context Note",
    max_paragraphs=2,
    max_words=140,
    min_chars_per_paragraph=15,
)


class ExecutiveSummaryContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    executive_summary_paragraphs: list[str] = Field(
        min_length=1,
        max_length=EXECUTIVE_SUMMARY_CONTRACT.max_paragraphs,
    )


class FindingContextItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_number: int = Field(ge=1)
    contextual_note: str = Field(min_length=FINDING_CONTEXT_CONTRACT.min_chars_per_paragraph)


class FindingContextBatchModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[FindingContextItem] = Field(min_length=1)


def _violates_common_prose_rules(text: str) -> bool:
    if _CODE_FENCE_RE.search(text):
        return True
    if _HEADING_LINE_RE.search(text):
        return True
    if _RAW_OBJECT_RE.search(text):
        return True
    return False


def validate_executive_summary_contract(
    raw_dict: dict[str, Any],
    stats: AnalysisStatistics,
    aggregate_payload: OutboundGroqPayload,
    strict_aggregate_only: bool = True,
) -> Optional[list[str]]:
    """Validate Executive Summary structure, bounds, and factual consistency."""
    try:
        parsed = ExecutiveSummaryContractModel.model_validate(raw_dict)
    except ValidationError:
        return None

    cleaned_paragraphs: list[str] = []
    seen_norm: set[str] = set()
    for raw_p in parsed.executive_summary_paragraphs:
        if _violates_common_prose_rules(raw_p):
            return None
        cleaned = clean_prose_text(raw_p)
        if len(cleaned) < EXECUTIVE_SUMMARY_CONTRACT.min_chars_per_paragraph:
            return None
        if is_gibberish_text(cleaned, allow_technical=False):
            return None
        norm = " ".join(cleaned.lower().split())
        if norm in seen_norm:
            # Reject duplicate paragraphs
            return None
        seen_norm.add(norm)
        cleaned_paragraphs.append(cleaned)

    if not cleaned_paragraphs or len(cleaned_paragraphs) > EXECUTIVE_SUMMARY_CONTRACT.max_paragraphs:
        return None

    joined = " ".join(cleaned_paragraphs)
    if len(joined.split()) > EXECUTIVE_SUMMARY_CONTRACT.max_words:
        return None

    # Must cite exact total findings
    if str(stats.total_findings) not in joined:
        return None

    if strict_aggregate_only:
        for pattern in (_URL_RE, _IPV4_RE, _EMAIL_RE, _CVE_CWE_RE, _CVSS_VEC_RE, _CODE_HINT_RE):
            if pattern.search(joined):
                return None

    sev_expected = {
        "critical": stats.critical_count,
        "high": stats.high_count,
        "medium": stats.medium_count,
        "low": stats.low_count,
        "unknown": stats.unknown_severity_count,
    }
    for sev_word, expected_val in sev_expected.items():
        for m in re.finditer(rf"(?<![\d.])(\d+)(?!\s*%|\.\d)\s+{sev_word}\b", joined, re.IGNORECASE):
            if int(m.group(1)) != expected_val:
                return None

    allowed_ints: set[int] = {
        stats.total_findings,
        stats.critical_count,
        stats.high_count,
        stats.medium_count,
        stats.low_count,
        stats.unknown_severity_count,
        100,
    }
    for cat_cnt in aggregate_payload.vulnerability_categories.values():
        allowed_ints.add(cat_cnt)

    pct_map = aggregate_payload.severity_percentages.model_dump()
    allowed_pct_floats: set[float] = set(pct_map.values())
    for pv in pct_map.values():
        allowed_ints.add(int(pv))
        allowed_ints.add(int(round(pv)))

    for m in re.finditer(r"\b(\d+(?:\.\d+)?)\s*%", joined):
        val = float(m.group(1))
        if not any(abs(val - allowed) <= 0.51 for allowed in (allowed_pct_floats | {100.0, 0.0})):
            return None

    for m in re.finditer(
        r"\b(\d+)\s+(?:total\s+)?(?:findings?|vulnerabilit(?:y|ies)|issues?|exposures?)\b",
        joined,
        re.IGNORECASE,
    ):
        if int(m.group(1)) not in allowed_ints:
            return None

    for m in re.finditer(r"\b(\d+(?:\.\d+)?)\b", joined):
        raw_num = m.group(1)
        if "." in raw_num:
            val_f = float(raw_num)
            if not any(abs(val_f - allowed) <= 0.11 for allowed in allowed_pct_floats):
                return None
        else:
            val_i = int(raw_num)
            if val_i > 10 and val_i not in allowed_ints:
                return None

    return cleaned_paragraphs


def validate_finding_context_batch(
    raw_dict: dict[str, Any],
    expected_report_numbers: set[int],
) -> tuple[dict[int, str], list[str]]:
    """Validate local Ollama contextual notes against per-finding contracts."""
    notices: list[str] = []
    try:
        parsed = FindingContextBatchModel.model_validate(raw_dict)
    except ValidationError:
        notices.append("Ollama finding context batch failed schema validation; skipped contextual notes for batch.")
        return {}, notices

    accepted: dict[int, str] = {}
    for item in parsed.findings:
        if item.report_number not in expected_report_numbers or item.report_number in accepted:
            continue
        if _violates_common_prose_rules(item.contextual_note):
            continue
        cleaned = clean_prose_text(item.contextual_note)
        if is_gibberish_text(cleaned, allow_technical=False):
            continue
        paras = [p for p in cleaned.splitlines() if p.strip()]
        if not paras or len(paras) > FINDING_CONTEXT_CONTRACT.max_paragraphs:
            continue
        if len(cleaned.split()) > FINDING_CONTEXT_CONTRACT.max_words:
            continue
        if len(cleaned) < FINDING_CONTEXT_CONTRACT.min_chars_per_paragraph:
            continue
        accepted[item.report_number] = cleaned

    missing = expected_report_numbers - set(accepted.keys())
    if missing:
        notices.append(
            f"Ollama omitted or failed validation for finding context note(s) {sorted(missing)}; kept deterministic details."
        )
    return accepted, notices
