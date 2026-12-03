"""Tests for end-to-end data integrity verification and privacy guardrails."""

from __future__ import annotations

import pytest

from src.analyzer import analyze_findings, sort_findings
from src.data_models import (
    AssessmentMetadata,
    CsvReadResult,
    ValidationResult,
    VulnerabilityFinding,
)
from src.integrity_checker import verify_completeness
from src.privacy_guard import PrivacyViolationError, assert_local_only_compliant
from src.recommendation_engine import build_recommendations


def test_integrity_checker_catches_dropped_finding() -> None:
    f1 = VulnerabilityFinding(
        finding_uid="CHK-1",
        source_row_number=1,
        csv_line_number=2,
        check_name="XSS",
        severity_original="High",
        severity_normalized="High",
        severity_rank=2,
        severity_is_expected=True,
        location="https://example.invalid/1",
        solution="Encode output.",
    )
    f2 = VulnerabilityFinding(
        finding_uid="CHK-2",
        source_row_number=2,
        csv_line_number=3,
        check_name="SQLi",
        severity_original="Critical",
        severity_normalized="Critical",
        severity_rank=1,
        severity_is_expected=True,
        location="https://example.invalid/2",
        solution="Use prepared statements.",
    )
    ordered = sort_findings([f1, f2])
    stats = analyze_findings(ordered)
    recs = build_recommendations(ordered)

    csv_res = CsvReadResult(file_name="test.csv", encoding_used="utf-8", total_rows_read=2)
    val_res = ValidationResult(is_valid=True, total_rows_read=2, accepted_records_count=2)

    # Simulate a bug where summary table dropped 1 finding
    comp = verify_completeness(
        csv_result=csv_res,
        validation=val_res,
        prepared_findings=ordered,
        stats=stats,
        summary_table_findings=[ordered[0]],
        detailed_analysis_findings=ordered,
        recommendations=recs,
    )
    assert comp.passed is False
    assert comp.identifier_reconciliation_passed is False
    assert "CHK-1" in comp.missing_identifiers_from_report


def test_privacy_guard_blocks_sensitive_external_config() -> None:
    # Default config passes
    assert_local_only_compliant({"privacy": {"local_only": True, "groq": {"enabled": False}}})

    # Enabling Groq with restricted field must fail
    with pytest.raises(PrivacyViolationError):
        assert_local_only_compliant(
            {
                "privacy": {
                    "groq": {
                        "enabled": True,
                        "require_explicit_opt_in": True,
                        "allowed_fields": ["description"],
                    }
                }
            }
        )


def test_metadata_defaults_never_invent_org_info() -> None:
    meta = AssessmentMetadata.from_dict({"target_name": "", "target_ip": None})
    assert meta.target_name == "Not provided"
    assert meta.target_ip == "Not provided"
    assert meta.document_version == "1.0"
    assert meta.classification == "CONFIDENTIAL"
