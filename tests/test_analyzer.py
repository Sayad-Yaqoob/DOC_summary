"""Tests for severity ordering, statistics reconciliation, and recommendation consolidation."""

from __future__ import annotations

from pathlib import Path

from src.analyzer import analyze_findings, sort_findings
from src.csv_reader import read_assessment_csv
from src.data_models import EXPECTED_CSV_COLUMNS
from src.recommendation_engine import MISSING_REMEDIATION_TEXT, build_recommendations
from src.validator import validate_and_build_findings


def _make_row(**overrides: str) -> str:
    data = {col: "" for col in EXPECTED_CSV_COLUMNS}
    data.update(overrides)
    return ",".join('"' + data[col].replace('"', '""') + '"' for col in EXPECTED_CSV_COLUMNS)


def test_ordering_statistics_and_recommendations(tmp_path: Path) -> None:
    csv_file = tmp_path / "mixed.csv"
    rows = [
        _make_row(check_name="Cookie Flag", severity="low", location="https://example.invalid/1", solution="Set HttpOnly.", check_id="C1"),
        _make_row(check_name="RCE", severity=" CRITICAL ", location="https://example.invalid/2", solution="", check_id="C2"),
        _make_row(check_name="CORS Misconfig", severity="Medium", location="https://example.invalid/3", solution="Restrict Origin header.", check_id="C3"),
        _make_row(check_name="CORS Duplicate Endpoint", severity="medium", location="https://example.invalid/4", solution="  Restrict   Origin header. ", check_id="C4"),
        _make_row(check_name="SSRF", severity="High", location="https://example.invalid/5", solution="Validate outbound URLs.", check_id="C5"),
        _make_row(check_name="Weird Finding", severity="Informational", location="https://example.invalid/6", solution="Review notice.", check_id="C6"),
    ]
    csv_file.write_text(",".join(EXPECTED_CSV_COLUMNS) + "\n" + "\n".join(rows), encoding="utf-8")

    csv_res = read_assessment_csv(csv_file)
    findings, _ = validate_and_build_findings(csv_res)
    ordered = sort_findings(findings)
    stats = analyze_findings(ordered)
    recs = build_recommendations(ordered)

    # Order: Critical (RCE), High (SSRF), Medium (CORS #3, #4), Low (Cookie), Unknown (Weird)
    assert [f.check_id for f in ordered] == ["C2", "C5", "C3", "C4", "C1", "C6"]
    # Original unnormalized severity preserved
    assert ordered[0].severity_original == " CRITICAL "
    assert stats.total_findings == 6
    assert stats.critical_count == 1
    assert stats.high_count == 1
    assert stats.medium_count == 2
    assert stats.low_count == 1
    assert stats.unknown_severity_count == 1
    assert stats.reconciled is True
    assert stats.missing_solution_count == 1
    assert stats.highest_severity_present == "Critical"
    assert stats.highest_severity_findings == ["RCE"]

    # C3 and C4 consolidated into 1 recommendation with both endpoints retained
    assert len(recs) == 5
    missing_recs = [r for r in recs if r.is_missing_remediation]
    assert len(missing_recs) == 1
    assert missing_recs[0].remediation_action == MISSING_REMEDIATION_TEXT
    assert missing_recs[0].finding_uids == ["C2"]

    cors_recs = [r for r in recs if "Restrict" in r.remediation_action]
    assert len(cors_recs) == 1
    assert len(cors_recs[0].affected_endpoints) == 2
    assert cors_recs[0].finding_uids == ["C3", "C4"]
