"""Structured internal data models for PKCERT assessment reporting."""

from __future__ import annotations

from typing import Any, Literal, Optional
import re
from pydantic import BaseModel, Field

from src.text_sanitizer import clean_prose_text, clean_table_cell, is_gibberish_text, strip_xml_control_chars

EXPECTED_CSV_COLUMNS: tuple[str, ...] = (
    "check_name",
    "severity",
    "location",
    "location_appsource",
    "affected_params",
    "vulnerable_lines",
    "injected_data",
    "matched_signature",
    "check_id",
    "ignore_id",
    "track_id",
    "description",
    "solution",
    "vulnerable_code",
    "user_notes",
    "severity_4step",
    "cvss3_vector",
    "cvss3_score",
    "cvss3_base_score",
    "cvss3_severity",
    "ref_cwe",
    "ref_cve",
)

CORE_RECOMMENDED_COLUMNS: tuple[str, ...] = (
    "check_name",
    "severity",
    "location",
    "description",
    "solution",
)

SEVERITY_ORDER: tuple[str, ...] = ("Critical", "High", "Medium", "Low", "Unknown")

SEVERITY_RANK_MAP: dict[str, int] = {
    "Critical": 1,
    "High": 2,
    "Medium": 3,
    "Low": 4,
    "Unknown": 5,
}

DEFAULT_PLACEHOLDER = "Not provided"

_CVSS_VECTOR_PREFIX_RE = re.compile(r"CVSS:\d+(?:\.\d+)?/\S+", re.IGNORECASE)
_CVSS_NUMERIC_RE = re.compile(r"\b(10(?:\.0+)?|[0-9](?:\.[0-9]{1,2})?)\b")


def _extract_numeric_cvss_score(raw: Optional[str]) -> Optional[str]:
    """Extract a valid numeric CVSS score (0.0-10.0), discarding vectors and gibberish."""
    if not is_present(raw):
        return None
    cleaned = strip_xml_control_chars(raw or "").strip()
    if is_gibberish_text(cleaned, allow_technical=True):
        return None
    # Strip embedded vector strings so '3.1' from 'CVSS:3.1/...' is never mistaken for a score
    without_vec = _CVSS_VECTOR_PREFIX_RE.sub(" ", cleaned).strip()
    if not without_vec:
        return None
    match = _CVSS_NUMERIC_RE.search(without_vec)
    if not match:
        return None
    val = float(match.group(1))
    if 0.0 <= val <= 10.0:
        return match.group(1)
    return None


def clean_display(value: Optional[str], placeholder: str = DEFAULT_PLACEHOLDER) -> str:
    """Return stripped text for display or placeholder when empty/None."""
    if value is None:
        return placeholder
    stripped = value.strip()
    return stripped if stripped else placeholder


def is_present(value: Optional[str]) -> bool:
    """Return True if value contains non-whitespace characters."""
    return value is not None and bool(value.strip())


def normalize_severity(raw_severity: Optional[str]) -> tuple[str, int, bool]:
    """Normalize severity for grouping/sorting without altering original value.

    Returns (normalized_label, sort_rank, is_expected_category).
    """
    if raw_severity is None:
        return ("Unknown", SEVERITY_RANK_MAP["Unknown"], False)
    cleaned = raw_severity.strip().lower()
    mapping = {
        "critical": ("Critical", 1, True),
        "high": ("High", 2, True),
        "medium": ("Medium", 3, True),
        "low": ("Low", 4, True),
    }
    return mapping.get(cleaned, ("Unknown", 5, False))


class RawCsvRecord(BaseModel):
    """Exact raw record extracted from a CSV row prior to normalization."""

    source_row_number: int
    csv_line_number: int
    raw_values: dict[str, Optional[str]] = Field(default_factory=dict)
    extra_columns: dict[str, Optional[str]] = Field(default_factory=dict)


class MalformedCsvRecord(BaseModel):
    """Metadata describing a structurally malformed CSV record."""

    source_row_number: int
    csv_line_number: int
    column_count_found: int
    column_count_expected: int
    reason: str


class CsvReadResult(BaseModel):
    """Complete result from reading a CSV input file."""

    file_name: str
    encoding_used: str
    had_bom: bool = False
    is_empty_file: bool = False
    headers: list[str] = Field(default_factory=list)
    duplicate_headers: list[str] = Field(default_factory=list)
    missing_columns: list[str] = Field(default_factory=list)
    unexpected_columns: list[str] = Field(default_factory=list)
    total_rows_read: int = 0
    empty_rows_count: int = 0
    empty_row_numbers: list[int] = Field(default_factory=list)
    records: list[RawCsvRecord] = Field(default_factory=list)
    malformed_records: list[MalformedCsvRecord] = Field(default_factory=list)
    read_warnings: list[str] = Field(default_factory=list)


class VulnerabilityFinding(BaseModel):
    """Structured internal finding preserving both original and display-ready fields."""

    finding_uid: str
    source_row_number: int
    csv_line_number: int

    # Original preserved fields (never overwritten during normalization)
    check_name: Optional[str] = None
    severity_original: Optional[str] = None
    location: Optional[str] = None
    location_appsource: Optional[str] = None
    affected_params: Optional[str] = None
    vulnerable_lines: Optional[str] = None
    injected_data: Optional[str] = None
    matched_signature: Optional[str] = None
    check_id: Optional[str] = None
    ignore_id: Optional[str] = None
    track_id: Optional[str] = None
    description: Optional[str] = None
    solution: Optional[str] = None
    vulnerable_code: Optional[str] = None
    user_notes: Optional[str] = None
    severity_4step: Optional[str] = None
    cvss3_vector: Optional[str] = None
    cvss3_score: Optional[str] = None
    cvss3_base_score: Optional[str] = None
    cvss3_severity: Optional[str] = None
    ref_cwe: Optional[str] = None
    ref_cve: Optional[str] = None
    extra_fields: dict[str, Optional[str]] = Field(default_factory=dict)

    # Derived grouping/ordering metadata (kept strictly separate from originals)
    severity_normalized: Literal["Critical", "High", "Medium", "Low", "Unknown"] = "Unknown"
    severity_rank: int = 5
    severity_is_expected: bool = False

    # Assigned after deterministic ordering
    report_number: Optional[int] = None

    @property
    def display_name(self) -> str:
        return clean_table_cell(self.check_name, fallback="Unnamed Vulnerability")

    @property
    def display_severity(self) -> str:
        if self.severity_is_expected:
            return self.severity_normalized
        raw = clean_table_cell(self.severity_original, fallback="", allow_technical=False)
        return f"Unknown ({raw})" if raw else "Unknown (Missing)"

    @property
    def display_location(self) -> str:
        return clean_table_cell(self.location, fallback=DEFAULT_PLACEHOLDER, allow_technical=True)

    @property
    def effective_cvss_score(self) -> Optional[str]:
        score = _extract_numeric_cvss_score(self.cvss3_score)
        if score is not None:
            return score
        return _extract_numeric_cvss_score(self.cvss3_base_score)

    @property
    def display_cvss(self) -> str:
        """Return only the numerical CVSS score for summary tables, or 'N/A'."""
        score = self.effective_cvss_score
        return score if score else "N/A"

    @property
    def display_cvss_detailed(self) -> str:
        """Return score and CVSS vector for detailed analysis without repeating severity labels."""
        score = self.effective_cvss_score
        vec = clean_table_cell(self.cvss3_vector, fallback="", allow_technical=True)
        if score and vec:
            return f"{score} — {vec}"
        if score:
            return score
        if vec:
            return vec
        return "N/A"

    @property
    def has_description(self) -> bool:
        return bool(self.description and clean_prose_text(self.description))

    @property
    def has_solution(self) -> bool:
        return bool(self.solution and clean_prose_text(self.solution))

    @property
    def has_cvss(self) -> bool:
        return bool(
            self.effective_cvss_score
            or is_present(self.cvss3_vector)
            or is_present(self.cvss3_severity)
        )


class AssessmentMetadata(BaseModel):
    """Target and document metadata supplied independently of CSV findings."""

    target_owner: str = DEFAULT_PLACEHOLDER
    target_custodian: str = DEFAULT_PLACEHOLDER
    target_name: str = DEFAULT_PLACEHOLDER
    target_type: str = DEFAULT_PLACEHOLDER
    target_ip: str = DEFAULT_PLACEHOLDER
    target_url: str = DEFAULT_PLACEHOLDER
    assessment_type: str = DEFAULT_PLACEHOLDER
    assessment_date: str = DEFAULT_PLACEHOLDER
    credentials_used: str = DEFAULT_PLACEHOLDER
    technology_footprint: str = DEFAULT_PLACEHOLDER
    web_server_cdn: str = DEFAULT_PLACEHOLDER
    languages: str = DEFAULT_PLACEHOLDER
    platform_cms: str = DEFAULT_PLACEHOLDER
    date_of_issuance: str = DEFAULT_PLACEHOLDER
    document_version: str = "1.0"
    reference_number: str = DEFAULT_PLACEHOLDER
    classification: str = "CONFIDENTIAL"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AssessmentMetadata":
        """Create metadata, converting blank or gibberish values to consistent defaults."""
        technical_fields = {
            "target_ip",
            "target_url",
            "reference_number",
            "assessment_date",
            "date_of_issuance",
            "document_version",
            "web_server_cdn",
            "languages",
            "platform_cms",
        }
        cleaned: dict[str, Any] = {}
        defaults = cls()
        for field_name in cls.model_fields:
            raw = data.get(field_name)
            default_val = getattr(defaults, field_name)
            if raw is None or (isinstance(raw, str) and not raw.strip()):
                cleaned[field_name] = default_val
            else:
                cleaned[field_name] = clean_table_cell(
                    str(raw),
                    fallback=default_val,
                    allow_technical=(field_name in technical_fields),
                )
        return cls(**cleaned)


class DuplicateGroup(BaseModel):
    """Flagged group of potentially duplicate findings (always retained)."""

    match_type: str
    finding_uids: list[str]
    source_rows: list[int]


class ValidationResult(BaseModel):
    """Dataset validation outcome without exposing sensitive CSV payload text."""

    is_valid: bool
    is_incomplete_draft: bool = False
    has_malformed_records: bool = False
    missing_columns: list[str] = Field(default_factory=list)
    unexpected_columns: list[str] = Field(default_factory=list)
    duplicate_headers: list[str] = Field(default_factory=list)
    total_rows_read: int = 0
    accepted_records_count: int = 0
    rejected_records_count: int = 0
    empty_rows_count: int = 0
    findings_missing_name: list[int] = Field(default_factory=list)
    findings_missing_severity: list[int] = Field(default_factory=list)
    findings_unexpected_severity: list[int] = Field(default_factory=list)
    findings_missing_location: list[int] = Field(default_factory=list)
    findings_missing_description: list[int] = Field(default_factory=list)
    findings_missing_solution: list[int] = Field(default_factory=list)
    findings_missing_cvss: list[int] = Field(default_factory=list)
    findings_missing_check_id: list[int] = Field(default_factory=list)
    duplicate_groups: list[DuplicateGroup] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class AnalysisStatistics(BaseModel):
    """Deterministic vulnerability statistics reconciled against total findings."""

    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    unknown_severity_count: int = 0
    unknown_severity_labels: dict[str, int] = Field(default_factory=dict)
    missing_description_count: int = 0
    missing_solution_count: int = 0
    missing_cvss_count: int = 0
    highest_severity_present: Optional[str] = None
    highest_severity_findings: list[str] = Field(default_factory=list)
    reconciled: bool = True


class ConsolidatedRecommendation(BaseModel):
    """Consolidated remediation entry preserving exact source text and traceability."""

    priority: str
    priority_rank: int
    remediation_action: str
    is_missing_remediation: bool = False
    affected_endpoints: list[str] = Field(default_factory=list)
    finding_numbers: list[int] = Field(default_factory=list)
    finding_uids: list[str] = Field(default_factory=list)


class CompletenessReport(BaseModel):
    """End-to-end data integrity and completeness verification summary."""

    passed: bool
    is_incomplete_draft: bool = False
    csv_records_read: int
    empty_rows_skipped: int
    accepted_records: int
    rejected_malformed_records: int
    findings_prepared: int
    findings_in_summary_table: int
    findings_in_detailed_analysis: int
    findings_accounted_in_recommendations: int
    missing_remediation_prepared: int
    missing_remediation_flagged: int
    identifier_reconciliation_passed: bool
    severity_reconciliation_passed: bool
    missing_identifiers_from_report: list[str] = Field(default_factory=list)
    extra_identifiers_in_report: list[str] = Field(default_factory=list)
    severity_mismatches: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
