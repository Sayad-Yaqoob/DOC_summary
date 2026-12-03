"""Tests for dataset validation, duplicate retention, and missing-field flagging."""

from __future__ import annotations

from pathlib import Path

from src.csv_reader import read_assessment_csv
from src.data_models import EXPECTED_CSV_COLUMNS
from src.validator import validate_and_build_findings


def _make_row(**overrides: str) -> str:
    data = {col: "" for col in EXPECTED_CSV_COLUMNS}
    data.update(overrides)
    return ",".join('"' + data[col].replace('"', '""') + '"' for col in EXPECTED_CSV_COLUMNS)


def test_duplicate_looking_findings_are_flagged_and_retained(tmp_path: Path) -> None:
    csv_file = tmp_path / "dups.csv"
    rows = [
        _make_row(
            check_name="Reflected XSS",
            severity="High",
            location="https://example.invalid/search",
            affected_params="q",
            check_id="CHK-1",
            description="Reflected input.",
            solution="Encode output.",
        ),
        _make_row(
            check_name="Reflected XSS",
            severity="High",
            location="https://example.invalid/profile",
            affected_params="name",
            check_id="CHK-2",
            description="Reflected input.",
            solution="Encode output.",
        ),
        _make_row(
            check_name="Reflected XSS",
            severity="High",
            location="https://example.invalid/search",
            affected_params="q",
            check_id="CHK-3",
            description="Reflected input.",
            solution="Encode output.",
        ),
    ]
    csv_file.write_text(",".join(EXPECTED_CSV_COLUMNS) + "\n" + "\n".join(rows), encoding="utf-8")

    csv_res = read_assessment_csv(csv_file)
    findings, validation = validate_and_build_findings(csv_res)

    assert validation.is_valid is True
    assert len(findings) == 3  # None deleted!
    assert len(validation.duplicate_groups) >= 1


def test_missing_fields_and_unexpected_severity_flagged(tmp_path: Path) -> None:
    csv_file = tmp_path / "gaps.csv"
    rows = [
        _make_row(check_name="", severity="Informational", location=""),
        _make_row(check_name="Weak TLS", severity="", location="https://example.invalid:443"),
    ]
    csv_file.write_text(",".join(EXPECTED_CSV_COLUMNS) + "\n" + "\n".join(rows), encoding="utf-8")

    csv_res = read_assessment_csv(csv_file)
    findings, validation = validate_and_build_findings(csv_res)

    assert validation.is_valid is True
    assert validation.findings_missing_name == [1]
    assert validation.findings_missing_severity == [2]
    assert validation.findings_unexpected_severity == [1]
    assert validation.findings_missing_description == [1, 2]
    assert validation.findings_missing_solution == [1, 2]
    assert validation.findings_missing_cvss == [1, 2]
    assert validation.findings_missing_check_id == [1, 2]
    assert findings[0].severity_original == "Informational"
    assert findings[0].severity_normalized == "Unknown"


def test_malformed_csv_strict_vs_incomplete_draft(tmp_path: Path) -> None:
    csv_file = tmp_path / "bad.csv"
    csv_file.write_text(
        ",".join(EXPECTED_CSV_COLUMNS) + "\n"
        + _make_row(check_name="Open Redirect", severity="Medium", location="https://example.invalid/redir") + "\n"
        + "Only,Two,Columns\n",
        encoding="utf-8",
    )
    csv_res = read_assessment_csv(csv_file)

    _, strict_val = validate_and_build_findings(csv_res, allow_incomplete_draft=False)
    assert strict_val.is_valid is False
    assert strict_val.has_malformed_records is True

    draft_findings, draft_val = validate_and_build_findings(csv_res, allow_incomplete_draft=True)
    assert draft_val.is_valid is True
    assert draft_val.is_incomplete_draft is True
    assert len(draft_findings) == 1
