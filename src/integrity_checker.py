"""Data integrity and completeness verification across the entire reporting pipeline."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path
from typing import Optional

import pymupdf
from docx import Document
from docx.shared import Inches
from pydantic import BaseModel, Field

from src.data_models import (
    AnalysisStatistics,
    CompletenessReport,
    ConsolidatedRecommendation,
    CsvReadResult,
    ValidationResult,
    VulnerabilityFinding,
)
from src.report_content import ReportDocumentModel

_RAW_OBJECT_RE = re.compile(r"(\{'[^']+' ?:|\[\{'|OrderedDict\(|VulnerabilityFinding\()")
_FORBIDDEN_PRESENTATION_TOKENS = (
    "Present in scans",
    "CSV Record #",
    "4-Step Severity (Scanner)",
)


class DocumentVerificationResult(BaseModel):
    """Post-generation verification of actual saved DOCX and PDF files."""

    passed: bool
    docx_checked: bool = False
    pdf_checked: bool = False
    docx_tables_count: int = 0
    docx_finding_rows: int = 0
    docx_detailed_headings: int = 0
    pdf_page_count: int = 0
    errors: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


def verify_completeness(
    csv_result: CsvReadResult,
    validation: ValidationResult,
    prepared_findings: list[VulnerabilityFinding],
    stats: AnalysisStatistics,
    summary_table_findings: list[VulnerabilityFinding],
    detailed_analysis_findings: list[VulnerabilityFinding],
    recommendations: list[ConsolidatedRecommendation],
) -> CompletenessReport:
    """Reconcile record counts, identifiers, severity distributions, and remediations."""
    notes: list[str] = []

    expected_uids = Counter(f.finding_uid for f in prepared_findings)
    summary_uids = Counter(f.finding_uid for f in summary_table_findings)
    detailed_uids = Counter(f.finding_uid for f in detailed_analysis_findings)

    rec_uid_list: list[str] = []
    missing_rem_flagged = 0
    for rec in recommendations:
        rec_uid_list.extend(rec.finding_uids)
        if rec.is_missing_remediation:
            missing_rem_flagged += len(rec.finding_uids)
    rec_uids = Counter(rec_uid_list)

    missing_from_report = sorted(
        set((expected_uids - summary_uids).keys())
        | set((expected_uids - detailed_uids).keys())
        | set((expected_uids - rec_uids).keys())
    )
    extra_in_report = sorted(
        set((summary_uids - expected_uids).keys())
        | set((detailed_uids - expected_uids).keys())
        | set((rec_uids - expected_uids).keys())
    )

    identifier_ok = (
        expected_uids == summary_uids == detailed_uids == rec_uids
        and len(missing_from_report) == 0
        and len(extra_in_report) == 0
    )

    # Reconcile severity counts across input, stats, summary, and detailed sections
    def _sev_counter(items: list[VulnerabilityFinding]) -> Counter[str]:
        return Counter(f.severity_normalized for f in items)

    input_sev = _sev_counter(prepared_findings)
    summary_sev = _sev_counter(summary_table_findings)
    detailed_sev = _sev_counter(detailed_analysis_findings)
    stats_sev = Counter(
        {
            "Critical": stats.critical_count,
            "High": stats.high_count,
            "Medium": stats.medium_count,
            "Low": stats.low_count,
            "Unknown": stats.unknown_severity_count,
        }
    )
    # Remove zero counts for comparison parity
    stats_sev = Counter({k: v for k, v in stats_sev.items() if v > 0})

    severity_mismatches: list[str] = []
    for label in ("Critical", "High", "Medium", "Low", "Unknown"):
        counts = {
            "prepared": input_sev.get(label, 0),
            "stats": stats_sev.get(label, 0),
            "summary": summary_sev.get(label, 0),
            "detailed": detailed_sev.get(label, 0),
        }
        if len(set(counts.values())) > 1:
            severity_mismatches.append(f"{label}: {counts}")

    severity_ok = len(severity_mismatches) == 0 and stats.reconciled

    # Check row accounting: read == empty + accepted + rejected
    row_accounting_ok = (
        csv_result.total_rows_read
        == csv_result.empty_rows_count
        + validation.accepted_records_count
        + validation.rejected_records_count
    )
    if not row_accounting_ok:
        notes.append(
            "CSV row accounting mismatch between total rows read and (empty + accepted + rejected)."
        )

    missing_rem_prepared = sum(1 for f in prepared_findings if not f.has_solution)
    missing_rem_ok = missing_rem_prepared == missing_rem_flagged
    if not missing_rem_ok:
        notes.append(
            f"Missing remediation mismatch: {missing_rem_prepared} in input vs {missing_rem_flagged} flagged."
        )

    if validation.has_malformed_records:
        if validation.is_incomplete_draft:
            notes.append(
                f"Incomplete draft mode: {validation.rejected_records_count} malformed CSV record(s) "
                "could not be parsed as findings and are flagged in the draft notice."
            )
        else:
            notes.append(
                f"Validation blocked full completion: {validation.rejected_records_count} malformed CSV record(s) present."
            )

    if not identifier_ok:
        notes.append("Finding identifier reconciliation failed across report sections.")
    if not severity_ok:
        notes.append("Severity count reconciliation failed.")

    passed = (
        row_accounting_ok
        and identifier_ok
        and severity_ok
        and missing_rem_ok
        and (len(prepared_findings) == len(summary_table_findings) == len(detailed_analysis_findings) == len(rec_uid_list))
        and (not validation.has_malformed_records or validation.is_incomplete_draft)
    )

    if passed and not validation.has_malformed_records:
        notes.append(
            "All CSV findings, identifiers, severity distributions, and remediation mappings reconciled with 100% completeness."
        )

    return CompletenessReport(
        passed=passed,
        is_incomplete_draft=validation.is_incomplete_draft,
        csv_records_read=csv_result.total_rows_read,
        empty_rows_skipped=csv_result.empty_rows_count,
        accepted_records=validation.accepted_records_count,
        rejected_malformed_records=validation.rejected_records_count,
        findings_prepared=len(prepared_findings),
        findings_in_summary_table=len(summary_table_findings),
        findings_in_detailed_analysis=len(detailed_analysis_findings),
        findings_accounted_in_recommendations=len(rec_uid_list),
        missing_remediation_prepared=missing_rem_prepared,
        missing_remediation_flagged=missing_rem_flagged,
        identifier_reconciliation_passed=identifier_ok,
        severity_reconciliation_passed=severity_ok,
        missing_identifiers_from_report=missing_from_report,
        extra_identifiers_in_report=extra_in_report,
        severity_mismatches=severity_mismatches,
        notes=notes,
    )


def verify_generated_documents(
    docx_path: Optional[str | Path],
    pdf_path: Optional[str | Path],
    model: ReportDocumentModel,
    expected_findings: list[VulnerabilityFinding],
) -> DocumentVerificationResult:
    """Verify actual saved DOCX and/or PDF files against layout, structure, and completeness rules."""
    errors: list[str] = []
    notes: list[str] = []

    if docx_path is None and pdf_path is None:
        return DocumentVerificationResult(
            passed=False,
            errors=["No output document (DOCX or PDF) was generated for verification."],
        )

    required_sections = (
        "Executive Summary",
        "1. SUMMARY OF FINDINGS",
        "2. VULNERABILITY ASSESSMENT FINDINGS",
        "3. DETAILED ANALYSIS",
        "4. RECOMMENDATIONS",
        "Technical Support",
        model.end_marker,
    )
    expected_count = len(expected_findings)

    docx_checked = False
    docx_tables_count = 0
    docx_finding_rows = 0
    docx_detailed_headings = 0

    if docx_path is not None:
        docx_file = Path(docx_path)
        if not docx_file.is_file() or docx_file.stat().st_size == 0:
            errors.append(f"Generated DOCX file is missing or empty: {docx_file.name}")
        else:
            docx_checked = True
            doc = Document(str(docx_file))
            docx_tables_count = len(doc.tables)
            para_texts = [p.text.strip() for p in doc.paragraphs if p.text.strip()]
            joined_paras = "\n".join(para_texts)

            # 1. Required section headings & end marker
            for sec_name in required_sections:
                if sec_name not in joined_paras:
                    errors.append(f"DOCX missing required section or marker: '{sec_name}'.")

            # 2. Margin verification (1.0 inch on all four sides)
            expected_margin = Inches(1.0)
            tol = 2500
            for idx, sec in enumerate(doc.sections):
                for side, val in (
                    ("top", sec.top_margin),
                    ("bottom", sec.bottom_margin),
                    ("left", sec.left_margin),
                    ("right", sec.right_margin),
                ):
                    if abs(val - expected_margin) > tol:
                        errors.append(f"DOCX section {idx} {side} margin is not 1.0 inch.")
                printable_w = sec.page_width - sec.left_margin - sec.right_margin
                for t_idx, tbl in enumerate(doc.tables):
                    row_w = sum(c.width for c in tbl.rows[0].cells if c.width is not None)
                    if row_w > printable_w + tol:
                        errors.append(f"DOCX table #{t_idx} exceeds printable page width.")

            # 3. Expected tables & headers
            table_headers = [[c.text.strip() for c in tbl.rows[0].cells] for tbl in doc.tables]
            for required_hdr in (
                ["Field", "Value"],
                ["Attribute", "Details"],
                ["Severity", "Count"],
                ["Target", "Web Server / CDN", "Languages", "Platform / CMS"],
            ):
                if required_hdr not in table_headers:
                    errors.append(f"DOCX missing expected table header: {required_hdr}.")

            if expected_count > 0:
                vuln_hdr = ["#", "Vulnerability", "Severity", "Location", "CVSS v3"]
                rec_hdr = ["Priority", "Remediation Action", "Affected Endpoint(s)"]
                if vuln_hdr not in table_headers:
                    errors.append("DOCX missing Vulnerability Assessment Findings table.")
                else:
                    vuln_tbl = doc.tables[table_headers.index(vuln_hdr)]
                    docx_finding_rows = len(vuln_tbl.rows) - 1
                    if docx_finding_rows != expected_count:
                        errors.append(
                            f"DOCX findings table row count ({docx_finding_rows}) != expected ({expected_count})."
                        )
                    # Verify sequential numbering & score-only CVSS cells
                    for r_i in range(1, len(vuln_tbl.rows)):
                        num_cell = vuln_tbl.rows[r_i].cells[0].text.strip()
                        cvss_cell = vuln_tbl.rows[r_i].cells[4].text.strip()
                        if num_cell != str(r_i):
                            errors.append(f"DOCX findings table row {r_i} has unexpected sequence '{num_cell}'.")
                        if "CVSS:" in cvss_cell:
                            errors.append(f"DOCX findings table row {r_i} CVSS cell contains vector instead of score.")

                if rec_hdr not in table_headers:
                    errors.append("DOCX missing Recommendations table.")

            # 4. Detailed Analysis heading count
            docx_detailed_headings = sum(
                1
                for p in para_texts
                if re.match(r"^3\.\d+\s+", p)
            )
            if docx_detailed_headings != expected_count:
                errors.append(
                    f"DOCX detailed analysis heading count ({docx_detailed_headings}) != expected ({expected_count})."
                )

            # 5. Check for forbidden internal clutter, replacement chars, & raw Python object strings
            for token in _FORBIDDEN_PRESENTATION_TOKENS:
                if token in joined_paras:
                    errors.append(f"DOCX contains forbidden internal presentation token: '{token}'.")
            if "\ufffd" in joined_paras:
                errors.append("DOCX body paragraphs contain Unicode replacement gibberish (\\ufffd).")
            if _RAW_OBJECT_RE.search(joined_paras):
                errors.append("DOCX body paragraphs contain raw Python dict/list/object representation.")

            for t_idx, tbl in enumerate(doc.tables):
                hdr = [c.text.strip() for c in tbl.rows[0].cells]
                is_evidence_tbl = len(hdr) == 2 and (
                    hdr[0]
                    in {
                        "Affected Parameters",
                        "Application Source Location",
                        "Vulnerable Lines",
                        "Injected Data / Payload",
                        "Matched Signature",
                        "Vulnerable Code",
                        "Analyst / User Notes",
                    }
                    or hdr[0].startswith("Additional Field (")
                )
                tbl_txt = "\n".join(c.text for row in tbl.rows for c in row.cells)
                for token in _FORBIDDEN_PRESENTATION_TOKENS:
                    if token in tbl_txt:
                        errors.append(f"DOCX table #{t_idx} contains forbidden token: '{token}'.")
                if "\ufffd" in tbl_txt:
                    errors.append(f"DOCX table #{t_idx} contains Unicode replacement gibberish (\\ufffd).")
                if not is_evidence_tbl and _RAW_OBJECT_RE.search(tbl_txt):
                    errors.append(f"DOCX table #{t_idx} contains raw Python dict/list/object representation.")

    # 6. Verify PDF when generated
    pdf_checked = False
    pdf_page_count = 0
    if pdf_path is not None:
        pdf_file = Path(pdf_path)
        if not pdf_file.is_file() or pdf_file.stat().st_size == 0:
            errors.append(f"Generated PDF file is missing or empty: {pdf_file.name}")
        else:
            pdf_doc = pymupdf.open(str(pdf_file))
            try:
                pdf_page_count = pdf_doc.page_count
                pdf_text = "\n".join(page.get_text() for page in pdf_doc)
            finally:
                pdf_doc.close()
            pdf_checked = True
            if pdf_page_count < 2:
                errors.append(f"Generated PDF has fewer than 2 pages ({pdf_page_count}).")
            for sec_name in required_sections:
                if sec_name not in pdf_text:
                    errors.append(f"PDF missing required section or marker: '{sec_name}'.")
            for token in _FORBIDDEN_PRESENTATION_TOKENS:
                if token in pdf_text:
                    errors.append(f"PDF contains forbidden internal presentation token: '{token}'.")
            if _RAW_OBJECT_RE.search(pdf_text):
                errors.append("PDF contains raw Python dict/list/object representation.")

    if not errors:
        parts = []
        if docx_checked:
            parts.append(
                f"DOCX ({docx_tables_count} tables, {docx_finding_rows} finding rows, {docx_detailed_headings} detailed sections)"
            )
        if pdf_checked:
            parts.append(f"PDF ({pdf_page_count} pages)")
        notes.append("Verified generated " + " and ".join(parts) + ".")

    return DocumentVerificationResult(
        passed=len(errors) == 0,
        docx_checked=docx_checked,
        pdf_checked=pdf_checked,
        docx_tables_count=docx_tables_count,
        docx_finding_rows=docx_finding_rows,
        docx_detailed_headings=docx_detailed_headings,
        pdf_page_count=pdf_page_count,
        errors=errors,
        notes=notes,
    )
