"""End-to-end integration tests for DOCX, PDF, charts, scale, and visual structure."""

from __future__ import annotations

import json
from pathlib import Path

import pymupdf
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches

from src.csv_reader import read_assessment_csv
from src.data_models import EXPECTED_CSV_COLUMNS, AssessmentMetadata
from src.main import load_metadata, run_pipeline
from src.validator import validate_and_build_findings

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _make_row(**overrides: str) -> str:
    data = {col: "" for col in EXPECTED_CSV_COLUMNS}
    data.update(overrides)
    return ",".join('"' + data[col].replace('"', '""') + '"' for col in EXPECTED_CSV_COLUMNS)


def test_single_dummy_xss_integration(tmp_path: Path) -> None:
    csv_path = FIXTURES_DIR / "synthetic_xss_single.csv"
    metadata = load_metadata(FIXTURES_DIR / "synthetic_metadata.json")
    out_dir = tmp_path / "out"

    res = run_pipeline(
        csv_path=csv_path,
        metadata=metadata,
        output_dir=out_dir,
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        pdf_backend="reportlab",
        project_root=PROJECT_ROOT,
    )

    assert res.success is True
    assert res.completeness is not None and res.completeness.passed is True
    assert res.docx_path and Path(res.docx_path).is_file()
    assert res.pdf_result and res.pdf_result.generated is True
    assert res.pdf_result.pdf_path and Path(res.pdf_result.pdf_path).is_file()

    # Inspect DOCX structure & text
    doc = Document(res.docx_path)
    all_text = "\n".join(p.text for p in doc.paragraphs)
    assert "NATIONAL CYBER EMERGENCY RESPONSE TEAM OF PAKISTAN (PKCERT)" in all_text
    assert "Executive Summary" in all_text
    assert "1. SUMMARY OF FINDINGS" in all_text
    assert "2. VULNERABILITY ASSESSMENT FINDINGS" in all_text
    assert "3. DETAILED ANALYSIS" in all_text
    assert "3.1 Reflected Cross-Site Scripting (XSS) (Synthetic Citizen Portal) [High]" in all_text
    assert "4. RECOMMENDATIONS" in all_text
    assert "Technical Support" in all_text
    assert "------------- End of Document -------------" in all_text
    # Cover logo embedded
    assert len(doc.inline_shapes) >= 1

    # Inspect PDF readability with PyMuPDF
    pdf_doc = pymupdf.open(res.pdf_result.pdf_path)
    assert pdf_doc.page_count >= 2
    pdf_text = "\n".join(page.get_text() for page in pdf_doc)
    assert "Reflected Cross-Site Scripting (XSS)" in pdf_text
    assert "------------- End of Document -------------" in pdf_text
    pdf_doc.close()

    # Verify overwrite protection
    res_dup = run_pipeline(
        csv_path=csv_path,
        metadata=metadata,
        output_dir=out_dir,
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        pdf_backend="reportlab",
        overwrite=False,
        project_root=PROJECT_ROOT,
    )
    assert res_dup.success is False
    assert "already exist" in (res_dup.error_message or "")


def test_hundreds_of_findings_long_urls_and_special_chars(tmp_path: Path) -> None:
    csv_file = tmp_path / "bulk_220.csv"
    severities = ["Critical", "High", "Medium", "Low"]
    rows: list[str] = []
    long_url = (
        "https://portal.example.invalid/api/v2/departments/records/search"
        "?token=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "&filter=region_north&sort=descending&include_archived=true"
    )
    long_desc = "Detailed impact description. " * 40 + "\nSpecial chars: <tag> & \"quoted\" — Unicode ✓."
    for i in range(1, 221):
        sev = severities[(i - 1) % 4]
        rows.append(
            _make_row(
                check_name=f"Synthetic Vulnerability #{i}",
                severity=sev,
                location=f"{long_url}&item={i}",
                injected_data=f"<script>alert({i})</script>",
                check_id=f"SYNTH-{i:04d}",
                description=long_desc if i <= 5 else f"Finding {i} description.",
                solution="Apply standard remediation." if i % 2 == 0 else f"Specific fix #{i}.",
                cvss3_score="7.5" if i % 3 != 0 else "",
                cvss3_severity="High" if i % 3 != 0 else "",
                ref_cwe="CWE-79",
            )
        )
    csv_file.write_text(",".join(EXPECTED_CSV_COLUMNS) + "\n" + "\n".join(rows), encoding="utf-8")

    meta = AssessmentMetadata(target_name="Bulk Scale Target", assessment_date="2026-12-01")
    res = run_pipeline(
        csv_path=csv_file,
        metadata=meta,
        output_dir=tmp_path / "out_bulk",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        pdf_backend="reportlab",
        project_root=PROJECT_ROOT,
    )

    assert res.success is True
    assert res.statistics.total_findings == 220
    assert res.statistics.critical_count == 55
    assert res.statistics.high_count == 55
    assert res.statistics.medium_count == 55
    assert res.statistics.low_count == 55
    assert res.completeness is not None
    assert res.completeness.findings_in_summary_table == 220
    assert res.completeness.findings_in_detailed_analysis == 220
    assert res.completeness.findings_accounted_in_recommendations == 220
    assert res.completeness.passed is True

    doc = Document(res.docx_path)
    # Cover logo + severity chart
    assert len(doc.inline_shapes) == 2

    # Ensure no sensitive payloads leaked into validation_summary.json
    summary_text = Path(res.validation_summary_path).read_text(encoding="utf-8")
    summary_data = json.loads(summary_text)
    assert summary_data["completeness"]["passed"] is True
    assert "<script>alert" not in summary_text
    assert long_url not in summary_text


def test_empty_csv_returns_clean_failure(tmp_path: Path) -> None:
    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("", encoding="utf-8")
    res = run_pipeline(
        csv_path=empty_csv,
        output_dir=tmp_path / "out_empty",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=PROJECT_ROOT,
    )
    assert res.success is False
    assert res.validation.is_valid is False


def test_supervisor_formatting_and_cleanup_requirements(tmp_path: Path) -> None:
    csv_path = FIXTURES_DIR / "synthetic_sample_assessment.csv"
    metadata = load_metadata(FIXTURES_DIR / "synthetic_metadata.json")
    out_dir = tmp_path / "supervisor_out"

    # 1. Verify underlying CSV vectors & identifiers remain preserved in data models
    csv_res = read_assessment_csv(csv_path)
    findings, _ = validate_and_build_findings(csv_res)
    assert findings[0].cvss3_vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert findings[0].check_id == "CHK-SQLI-001"
    assert findings[0].track_id == "TRK-2001"

    res = run_pipeline(
        csv_path=csv_path,
        metadata=metadata,
        output_dir=out_dir,
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        pdf_backend="reportlab",
        project_root=PROJECT_ROOT,
    )
    assert res.success is True
    assert res.completeness is not None and res.completeness.passed is True

    doc = Document(res.docx_path)

    # 2. All four page margins set to 1.0 inch
    sec = doc.sections[0]
    assert sec.top_margin == Inches(1.0)
    assert sec.bottom_margin == Inches(1.0)
    assert sec.left_margin == Inches(1.0)
    assert sec.right_margin == Inches(1.0)
    printable_width = sec.page_width - sec.left_margin - sec.right_margin

    # 3. Tables fit within page boundaries
    for tbl in doc.tables:
        total_w = sum(cell.width for cell in tbl.rows[0].cells if cell.width is not None)
        assert total_w <= printable_width + 2000  # <= 6.27 in (within rounding EMU tolerance)

    # 4. CVSS summary table displays ONLY numerical scores (or N/A), never vectors or severity labels
    vuln_tbl = None
    for tbl in doc.tables:
        hdrs = [c.text.strip() for c in tbl.rows[0].cells]
        if hdrs == ["#", "Vulnerability", "Severity", "Location", "CVSS v3"]:
            vuln_tbl = tbl
            break
    assert vuln_tbl is not None
    cvss_cells = [row.cells[4].text.strip() for row in vuln_tbl.rows[1:]]
    assert cvss_cells == ["9.8", "6.1", "5.3", "N/A", "N/A"]
    for val in cvss_cells:
        assert "CVSS:" not in val
        assert "(" not in val

    # 5. 'Present in scans' and internal tracking identifiers absent from user-facing DOCX & PDF
    all_para_text = "\n".join(p.text for p in doc.paragraphs)
    all_table_text = "\n".join(c.text for tbl in doc.tables for row in tbl.rows for c in row.cells)
    full_docx_text = all_para_text + "\n" + all_table_text
    for internal_token in (
        "Present in scans",
        "CSV Record #",
        "CHK-SQLI-001",
        "TRK-2001",
        "4-Step Severity (Scanner)",
    ):
        assert internal_token not in full_docx_text

    # 6. Justified alignment on ordinary body paragraphs; headings left-aligned; cover titles centered
    exec_paras = []
    in_exec = False
    for p in doc.paragraphs:
        t = p.text.strip()
        if t == "Executive Summary":
            in_exec = True
            assert p.alignment == WD_ALIGN_PARAGRAPH.LEFT
            continue
        if t == "1. SUMMARY OF FINDINGS":
            assert p.alignment == WD_ALIGN_PARAGRAPH.LEFT
            break
        if in_exec and t:
            exec_paras.append(p)
    assert len(exec_paras) >= 1
    for p in exec_paras:
        assert p.alignment == WD_ALIGN_PARAGRAPH.JUSTIFY

    # 7. Verify Consolidated Application Summary uses 'Severity | Count' (not 'Name')
    sev_tbl = None
    for tbl in doc.tables:
        hdrs = [c.text.strip() for c in tbl.rows[0].cells]
        if len(hdrs) == 2 and hdrs[0] == "Severity":
            sev_tbl = tbl
            break
    assert sev_tbl is not None
    assert [c.text.strip() for c in sev_tbl.rows[0].cells] == ["Severity", "Count"]

    # 8. Verify local PDF exists and also excludes internal scan/ID clutter
    pdf_doc = pymupdf.open(res.pdf_result.pdf_path)
    pdf_text = "\n".join(page.get_text() for page in pdf_doc)
    pdf_doc.close()
    assert "Present in scans" not in pdf_text
    assert "CHK-SQLI-001" not in pdf_text
    assert "TRK-2001" not in pdf_text


def test_symbol_filtering_and_custom_output_naming_collision(tmp_path: Path) -> None:
    csv_file = tmp_path / "noisy_symbols.csv"
    row = _make_row(
        check_name="**HTML Injection**",
        severity="High",
        location="https://example.invalid/form",
        injected_data="<script>alert(1)</script>\x0b",
        description="<p>Input is <b>unsanitized</b>.<br/>Use `escaping`.\uf0b7 Line 2\ufffd\x0c</p>",
        solution="### Fix\n**Encode** all user output.",
        cvss3_score="7.2",
    )
    csv_file.write_text(",".join(EXPECTED_CSV_COLUMNS) + "\n" + row, encoding="utf-8")

    out_dir = tmp_path / "custom_out"
    res1 = run_pipeline(
        csv_path=csv_file,
        metadata=AssessmentMetadata(target_name="Custom Target", assessment_date="2026-12-02"),
        output_dir=out_dir,
        output_filename="../../My Custom Report!!.docx",
        collision_policy="auto_increment",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=PROJECT_ROOT,
    )
    assert res1.success is True
    assert Path(res1.docx_path).name == "My_Custom_Report.docx"
    assert Path(res1.pdf_result.pdf_path).name == "My_Custom_Report.pdf"

    # Second run with auto_increment creates _v2 cleanly without overwriting or crashing
    res2 = run_pipeline(
        csv_path=csv_file,
        metadata=AssessmentMetadata(target_name="Custom Target", assessment_date="2026-12-02"),
        output_dir=out_dir,
        output_filename="My Custom Report!!",
        collision_policy="auto_increment",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=PROJECT_ROOT,
    )
    assert res2.success is True
    assert Path(res2.docx_path).name == "My_Custom_Report_v2.docx"
    assert Path(res2.pdf_result.pdf_path).name == "My_Custom_Report_v2.pdf"

    # Verify prose was filtered of HTML/markdown/weird symbols while literal payload kept intact
    doc = Document(res1.docx_path)
    para_text = "\n".join(p.text for p in doc.paragraphs)
    tbl_text = "\n".join(c.text for tbl in doc.tables for r in tbl.rows for c in r.cells)
    assert "<p>" not in para_text
    assert "**Encode**" not in para_text
    assert "### Fix" not in para_text
    assert "\uf0b7" not in para_text
    assert "<script>alert(1)</script>" in tbl_text
