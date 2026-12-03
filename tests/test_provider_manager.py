"""Tests for ProviderManager, section output contracts, and saved document verification."""

from __future__ import annotations

from pathlib import Path

from docx import Document

from src.ai.base_provider import AIReportRequest, ProviderUnavailableError
from src.ai.content_validator import validate_executive_summary_contract
from src.ai.groq_provider import build_aggregate_groq_payload
from src.ai.provider_manager import ProviderManager
from src.analyzer import analyze_findings, sort_findings
from src.csv_reader import read_assessment_csv
from src.integrity_checker import verify_generated_documents
from src.main import load_metadata, load_settings, run_pipeline
from src.report_content import build_report_model
from src.validator import validate_and_build_findings

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_deterministic_provider_manager_without_ai(tmp_path: Path) -> None:
    settings = load_settings(PROJECT_ROOT / "config" / "settings.json")
    mgr = ProviderManager(project_root=tmp_path, settings=settings)

    status = mgr.check_provider("deterministic")
    assert status.available is True
    assert status.is_local is True
    assert status.requires_consent is False

    csv_res = read_assessment_csv(FIXTURES_DIR / "synthetic_xss_single.csv")
    findings, _ = validate_and_build_findings(csv_res)
    ordered = sort_findings(findings)
    stats = analyze_findings(ordered)
    meta = load_metadata(FIXTURES_DIR / "synthetic_metadata.json")

    content = mgr.generate_content(
        "deterministic",
        AIReportRequest(metadata=meta, sorted_findings=ordered, stats=stats),
    )
    assert content.provider_used == "deterministic"
    assert content.executive_summary_paragraphs is None


def test_content_validator_rejects_fences_headings_duplicates_and_long_text() -> None:
    csv_res = read_assessment_csv(FIXTURES_DIR / "synthetic_xss_single.csv")
    findings, _ = validate_and_build_findings(csv_res)
    ordered = sort_findings(findings)
    stats = analyze_findings(ordered)
    agg = build_aggregate_groq_payload(ordered, stats)

    # Reject markdown code fence
    assert (
        validate_executive_summary_contract(
            {"executive_summary_paragraphs": ["This assessment found 1 finding.\n```json\n{}\n```"]},
            stats,
            agg,
        )
        is None
    )
    # Reject unrequested markdown heading
    assert (
        validate_executive_summary_contract(
            {"executive_summary_paragraphs": ["# Executive Summary\nThis assessment found 1 finding."]},
            stats,
            agg,
        )
        is None
    )
    # Reject duplicate paragraphs
    p = "The assessment recorded 1 finding at the High severity level across the dataset."
    assert (
        validate_executive_summary_contract(
            {"executive_summary_paragraphs": [p, p]},
            stats,
            agg,
        )
        is None
    )
    # Reject excessive word count (> 280 words)
    too_long = " ".join(["finding"] * 290) + " 1"
    assert (
        validate_executive_summary_contract(
            {"executive_summary_paragraphs": [too_long]},
            stats,
            agg,
        )
        is None
    )


def test_document_verification_detects_corrupted_margin_and_forbidden_token(tmp_path: Path) -> None:
    res = run_pipeline(
        csv_path=FIXTURES_DIR / "synthetic_sample_assessment.csv",
        metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
        output_dir=tmp_path / "doc_verify",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=PROJECT_ROOT,
        provider="deterministic",
    )
    assert res.success is True
    assert res.document_verification is not None
    assert res.document_verification.passed is True
    assert res.document_verification.docx_finding_rows == 5
    assert res.document_verification.docx_detailed_headings == 5

    # Tamper with a copy of the DOCX to verify verify_generated_documents catches issues
    csv_res = read_assessment_csv(FIXTURES_DIR / "synthetic_sample_assessment.csv")
    findings, _ = validate_and_build_findings(csv_res)
    ordered = sort_findings(findings)
    stats = analyze_findings(ordered)
    settings = load_settings(PROJECT_ROOT / "config" / "settings.json")
    model = build_report_model(
        load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
        ordered,
        stats,
        [],
        validate_and_build_findings(csv_res)[1],
        settings,
    )

    tampered = tmp_path / "tampered.docx"
    doc = Document(res.docx_path)
    doc.sections[0].left_margin = 457200  # 0.5 inch instead of 1.0 inch
    doc.add_paragraph("Present in scans")
    doc.add_paragraph("{'raw_key': 'raw_value'}")
    doc.save(str(tampered))

    check = verify_generated_documents(tampered, None, model, ordered)
    assert check.passed is False
    assert any("margin" in e for e in check.errors)
    assert any("Present in scans" in e for e in check.errors)
    assert any("raw Python dict" in e for e in check.errors)


def test_provider_manager_does_not_silently_switch_on_ollama_failure(tmp_path: Path) -> None:
    import httpx

    settings = load_settings(PROJECT_ROOT / "config" / "settings.json")

    class _DownClient:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url):
            raise httpx.ConnectError("down")

    mgr = ProviderManager(
        project_root=tmp_path,
        settings=settings,
        ollama_http_factory=lambda **kw: _DownClient(),
    )
    csv_res = read_assessment_csv(FIXTURES_DIR / "synthetic_xss_single.csv")
    findings, _ = validate_and_build_findings(csv_res)
    ordered = sort_findings(findings)
    stats = analyze_findings(ordered)
    meta = load_metadata(FIXTURES_DIR / "synthetic_metadata.json")

    try:
        mgr.generate_content(
            "ollama",
            AIReportRequest(metadata=meta, sorted_findings=ordered, stats=stats),
        )
        raise AssertionError("Expected ProviderUnavailableError")
    except ProviderUnavailableError:
        pass
