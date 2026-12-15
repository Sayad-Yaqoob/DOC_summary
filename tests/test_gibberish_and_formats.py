"""Tests for gibberish filtering, table consistency, output format toggles, and frozen path resolution."""

from __future__ import annotations

import sys
from pathlib import Path

import pymupdf
import pytest
from docx import Document

from src.data_models import EXPECTED_CSV_COLUMNS, AssessmentMetadata
from src.main import load_metadata, run_pipeline
from src.paths import get_bundle_root, get_runtime_root, resolve_resource_path
from src.text_sanitizer import clean_prose_text, clean_table_cell, is_gibberish_text, make_pdf_safe_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _make_row(**overrides: str) -> str:
    data = {col: "" for col in EXPECTED_CSV_COLUMNS}
    data.update(overrides)
    return ",".join('"' + data[col].replace('"', '""') + '"' for col in EXPECTED_CSV_COLUMNS)


def test_gibberish_and_mojibake_cleaned_from_tables_and_prose(tmp_path: Path) -> None:
    csv_file = tmp_path / "gibberish_cases.csv"
    rows = [
        _make_row(
            check_name="â€™SQL Injectionâ€™ &amp; <p>Auth Bypass</p>",
            severity="Critical",
            location="https://portal.example.invalid/login",
            affected_params="nan",
            injected_data="???",
            matched_signature="   \x0b\x0c   ",
            description="<style>body{display:none}</style>&lt;p&gt;Unsanitized input leads to DB access.&lt;/p&gt;",
            solution="Use parameterized queries.",
            user_notes="asdkjfhaskjdfh qwrtyzxcvb bcdfghjklm",
            cvss3_score="9.8 (Critical)",
            ref_cwe="CWE-89",
            ref_cve="null",
        ),
        _make_row(
            check_name="Broken Endpoint Exposure",
            severity="High",
            location="https://portal.example.invalid/admin",
            description="aaaaaaaaaaaa",
            solution="undefined",
            cvss3_score="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            ref_cwe="nan",
            ref_cve="---",
        ),
        _make_row(
            check_name="Reflected XSS ✓ → Check",
            severity="Medium",
            location="https://portal.example.invalid/search",
            description="Input is reflected without escaping {'raw_leak': 'should_not_break'}.",
            solution="Encode all user output.",
            cvss3_score="nan",
        ),
    ]
    csv_file.write_text(",".join(EXPECTED_CSV_COLUMNS) + "\n" + "\n".join(rows), encoding="utf-8")

    meta = AssessmentMetadata.from_dict(
        {
            "target_name": "Portal Demo",
            "target_ip": "null",
            "web_server_cdn": "nginx/1.24",
            "languages": "nan",
            "platform_cms": "Custom",
        }
    )
    assert meta.target_ip == "Not provided"
    assert meta.languages == "Not provided"

    res = run_pipeline(
        csv_path=csv_file,
        metadata=meta,
        output_dir=tmp_path / "out",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=PROJECT_ROOT,
        pdf_backend="reportlab",
    )
    assert res.success is True
    assert res.completeness is not None and res.completeness.passed is True
    assert res.document_verification is not None and res.document_verification.passed is True

    doc = Document(res.docx_path)
    table_text = "\n".join(c.text for tbl in doc.tables for r in tbl.rows for c in r.cells)
    para_text = "\n".join(p.text for p in doc.paragraphs)
    combined = table_text + "\n" + para_text

    # Gibberish, CSS/HTML clutter, mojibake, and raw junk placeholders must be gone
    for unwanted in (
        "body{display:none}",
        "<p>",
        "&lt;p&gt;",
        "â€™",
        "asdkjfhaskjdfh",
        "aaaaaaaaaaaa",
        "undefined",
        "{'raw_leak'",
    ):
        assert unwanted not in combined

    # Check Section 2 Findings Table has clean numeric CVSS or N/A (never vectors, severity words, or nan)
    vuln_tbl = next(
        t for t in doc.tables if [c.text.strip() for c in t.rows[0].cells] == ["#", "Vulnerability", "Severity", "Location", "CVSS v3"]
    )
    cvss_cells = [r.cells[4].text.strip() for r in vuln_tbl.rows[1:]]
    assert cvss_cells == ["9.8", "N/A", "N/A"]

    # PDF must also render cleanly with no unsupported box glyphs
    pdf_doc = pymupdf.open(res.pdf_result.pdf_path)
    pdf_text = "\n".join(page.get_text() for page in pdf_doc)
    pdf_doc.close()
    assert "9.8" in pdf_text
    assert "body{display:none}" not in pdf_text


def test_sanitizer_helpers_edge_cases() -> None:
    assert is_gibberish_text("asdkjfhaskjdfh zxcvbnmkljh") is True
    assert is_gibberish_text("error error error error error error") is True
    assert is_gibberish_text("nan") is True
    assert is_gibberish_text("Replace dynamic SQL with prepared statements.") is False
    assert clean_table_cell("  https://example.invalid/a?b=1  ", allow_technical=True) == "https://example.invalid/a?b=1"
    assert clean_prose_text("<b>Hello</b> &amp; <i>world</i>") == "Hello & world"
    assert make_pdf_safe_text("Status ✓ → ≥ 1") == "Status [OK] -> >= 1"


def test_output_format_docx_only_and_pdf_only(tmp_path: Path) -> None:
    csv_path = FIXTURES_DIR / "synthetic_xss_single.csv"
    metadata = load_metadata(FIXTURES_DIR / "synthetic_metadata.json")

    # 1. DOCX only
    res_docx = run_pipeline(
        csv_path=csv_path,
        metadata=metadata,
        output_dir=tmp_path / "docx_only",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        output_format="docx",
        project_root=PROJECT_ROOT,
    )
    assert res_docx.success is True
    assert res_docx.docx_path and Path(res_docx.docx_path).is_file()
    assert res_docx.pdf_result is not None and res_docx.pdf_result.generated is False
    assert res_docx.document_verification is not None
    assert res_docx.document_verification.passed is True
    assert res_docx.document_verification.docx_checked is True
    assert res_docx.document_verification.pdf_checked is False

    # 2. PDF only
    res_pdf = run_pipeline(
        csv_path=csv_path,
        metadata=metadata,
        output_dir=tmp_path / "pdf_only",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        output_format="pdf",
        pdf_backend="reportlab",
        project_root=PROJECT_ROOT,
    )
    assert res_pdf.success is True
    assert res_pdf.docx_path is None
    assert not list((tmp_path / "pdf_only").glob("*.docx"))
    assert res_pdf.pdf_result is not None and res_pdf.pdf_result.generated is True
    assert Path(res_pdf.pdf_result.pdf_path).is_file()
    assert res_pdf.document_verification is not None
    assert res_pdf.document_verification.passed is True
    assert res_pdf.document_verification.docx_checked is False
    assert res_pdf.document_verification.pdf_checked is True


def test_frozen_path_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe_dir = tmp_path / "exe_folder"
    meipass_dir = tmp_path / "meipass_bundle"
    exe_dir.mkdir()
    (meipass_dir / "config").mkdir(parents=True)
    (meipass_dir / "config" / "settings.json").write_text("{}", encoding="utf-8")

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(meipass_dir), raising=False)
    monkeypatch.setattr(sys, "executable", str(exe_dir / "PKCERT_Report_Generator.exe"))

    assert get_runtime_root() == exe_dir.resolve()
    assert get_bundle_root() == meipass_dir.resolve()
    # Falls back to bundle when not present next to exe
    assert resolve_resource_path("config/settings.json") == meipass_dir.resolve() / "config" / "settings.json"
    # Prefers runtime override next to exe when created
    (exe_dir / "config").mkdir()
    (exe_dir / "config" / "settings.json").write_text('{"override": true}', encoding="utf-8")
    assert resolve_resource_path("config/settings.json") == exe_dir.resolve() / "config" / "settings.json"
