"""Privacy guardrails, strict outbound payload validation, and consent disclosure."""

from __future__ import annotations

import json
import os
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

# Sensitive raw fields that must NEVER be transmitted to external APIs.
RESTRICTED_SENSITIVE_FIELDS: frozenset[str] = frozenset(
    {
        "check_name",
        "location",
        "location_appsource",
        "affected_params",
        "vulnerable_lines",
        "injected_data",
        "matched_signature",
        "vulnerable_code",
        "description",
        "solution",
        "user_notes",
        "check_id",
        "ignore_id",
        "track_id",
        "cvss3_vector",
        "cvss3_score",
        "cvss3_base_score",
        "cvss3_severity",
        "ref_cwe",
        "ref_cve",
        "target_name",
        "target_ip",
        "target_url",
        "target_owner",
        "target_custodian",
        "assessment_date",
        "credentials_used",
        "redacted_impact_summary",
        "redacted_remediation_summary",
        "full_csv",
        "full_report",
    }
)

# Strict allowlist of aggregate top-level fields permitted in outgoing Groq requests.
APPROVED_GROQ_ALLOWLIST: frozenset[str] = frozenset(
    {
        "total_findings",
        "severity_distribution",
        "severity_percentages",
        "vulnerability_categories",
    }
)

ALLOWED_VULN_CATEGORY_KEYS: frozenset[str] = frozenset(
    {
        "cross_site_scripting",
        "sql_and_code_injection",
        "authentication_and_session",
        "access_control",
        "cryptographic_issues",
        "security_misconfiguration",
        "information_disclosure",
        "input_validation_and_redirect",
        "other",
    }
)

GROQ_DISCLOSURE_CATEGORIES: tuple[str, ...] = (
    "Total number of findings (integer count)",
    "Aggregate counts by severity (Critical, High, Medium, Low, Unknown)",
    "Aggregate percentages by severity, calculated locally",
    "Generic, non-identifying vulnerability category counts (e.g., cross_site_scripting, security_misconfiguration, other)",
)

_URL_RE = re.compile(r"https?://[^\s<>'\"`]+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CVSS_VEC_RE = re.compile(r"CVSS:\d+\.\d+/", re.IGNORECASE)
_CVE_CWE_RE = re.compile(r"\b(?:CVE-\d{4}-\d+|CWE-\d+)\b", re.IGNORECASE)


class PrivacyViolationError(RuntimeError):
    """Raised when an action would violate local-only or aggregate-only privacy controls."""


class SeverityCountsPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    critical: int = Field(ge=0)
    high: int = Field(ge=0)
    medium: int = Field(ge=0)
    low: int = Field(ge=0)
    unknown: int = Field(ge=0)


class SeverityPercentagesPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    critical: float = Field(ge=0.0, le=100.0)
    high: float = Field(ge=0.0, le=100.0)
    medium: float = Field(ge=0.0, le=100.0)
    low: float = Field(ge=0.0, le=100.0)
    unknown: float = Field(ge=0.0, le=100.0)


class OutboundGroqPayload(BaseModel):
    """Strict allowlist schema for outgoing Groq Executive Summary requests."""

    model_config = ConfigDict(extra="forbid")

    total_findings: int = Field(ge=0)
    severity_distribution: SeverityCountsPayload
    severity_percentages: SeverityPercentagesPayload
    vulnerability_categories: dict[str, int]


def validate_outbound_groq_payload(payload: dict[str, Any]) -> OutboundGroqPayload:
    """Enforce strict allowlist, type, and non-identifying checks before any Groq call."""
    if not isinstance(payload, dict):
        raise PrivacyViolationError("Outgoing Groq payload must be a dictionary.")

    unexpected_top = set(payload.keys()) - APPROVED_GROQ_ALLOWLIST
    if unexpected_top:
        raise PrivacyViolationError(
            f"Outgoing Groq payload contains unapproved top-level keys: {sorted(unexpected_top)}"
        )

    try:
        validated = OutboundGroqPayload.model_validate(payload)
    except ValidationError as exc:
        raise PrivacyViolationError(
            f"Outgoing Groq payload failed strict allowlist schema validation ({exc.error_count()} error(s))."
        ) from None

    sev_sum = (
        validated.severity_distribution.critical
        + validated.severity_distribution.high
        + validated.severity_distribution.medium
        + validated.severity_distribution.low
        + validated.severity_distribution.unknown
    )
    if sev_sum != validated.total_findings:
        raise PrivacyViolationError("Severity distribution counts do not reconcile with total_findings.")

    for cat_key, cat_count in validated.vulnerability_categories.items():
        if cat_key not in ALLOWED_VULN_CATEGORY_KEYS:
            raise PrivacyViolationError(
                f"Outgoing Groq payload contains unapproved vulnerability category key: '{cat_key}'."
            )
        if not isinstance(cat_count, int) or isinstance(cat_count, bool) or cat_count < 0:
            raise PrivacyViolationError("Vulnerability category counts must be non-negative integers.")

    cat_sum = sum(validated.vulnerability_categories.values())
    if cat_sum != validated.total_findings:
        raise PrivacyViolationError("Vulnerability category counts do not reconcile with total_findings.")

    # Defense-in-depth scan of serialized JSON for any forbidden patterns
    serialized = json.dumps(validated.model_dump(), ensure_ascii=False)
    for pattern, label in (
        (_URL_RE, "URL"),
        (_IPV4_RE, "IPv4 address"),
        (_EMAIL_RE, "email address"),
        (_CVSS_VEC_RE, "CVSS vector"),
        (_CVE_CWE_RE, "CVE/CWE identifier"),
    ):
        if pattern.search(serialized):
            raise PrivacyViolationError(
                f"Outgoing Groq payload rejected because serialized content matched restricted {label} pattern."
            )

    return validated


def assert_local_only_compliant(settings: dict[str, Any]) -> None:
    """Verify optional external integrations remain strictly compliant and allowlist-scoped."""
    privacy_cfg = settings.get("privacy", {})
    groq_cfg = privacy_cfg.get("groq", {})
    env_enabled = os.environ.get("GROQ_ENABLED", "false").strip().lower() == "true"

    if groq_cfg.get("enabled", False) or env_enabled:
        allowed = set(groq_cfg.get("allowed_fields", []))
        forbidden_overlap = allowed & RESTRICTED_SENSITIVE_FIELDS
        if forbidden_overlap:
            raise PrivacyViolationError(
                "Configuration attempted to allow restricted sensitive cybersecurity fields for external transmission."
            )
        unapproved = allowed - APPROVED_GROQ_ALLOWLIST
        if unapproved:
            raise PrivacyViolationError(
                "Configuration attempted to allow fields outside the approved aggregate Groq allowlist."
            )
        if not groq_cfg.get("require_explicit_opt_in", True) or not allowed:
            raise PrivacyViolationError(
                "External Groq integration cannot be enabled without explicit opt-in and approved aggregate allowlist."
            )


def build_privacy_disclosure_text() -> str:
    """Return a clear user-facing disclosure describing Groq external transmission."""
    lines = [
        "Groq-assisted Executive Summary generation sends ONLY approved aggregate statistics to Groq's external API.",
        "",
        "Information that WILL be transmitted (strict allowlist):",
    ]
    for idx, cat in enumerate(GROQ_DISCLOSURE_CATEGORIES, start=1):
        lines.append(f"  {idx}. {cat}")
    lines.extend(
        [
            "",
            "Information that NEVER leaves your computer:",
            "  • Names, emails, phone numbers, organization/client names, or assessment metadata",
            "  • IP addresses, domains, URLs, API endpoints, file paths, or hostnames",
            "  • Finding names, descriptions, remediation text, parameters, payloads, signatures, or source code",
            "  • CVSS vectors, CWE/CVE IDs, Check/Track IDs, CSV row numbers, or raw CSV/report files",
            "",
            "All parsing, analysis, tables, DOCX, PDF, and integrity checks remain 100% local in Python.",
        ]
    )
    return "\n".join(lines)


def sanitize_filename_component(value: str, fallback: str = "Assessment") -> str:
    """Sanitize a metadata string for safe local Windows/POSIX filenames."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    cleaned = cleaned.strip("._-")
    return cleaned[:60] if cleaned else fallback
