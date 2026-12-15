"""Local PDF generation via LibreOffice headless or ReportLab fallback.

Strictly local: never transmits document contents to online conversion APIs.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Optional
from xml.sax.saxutils import escape as xml_escape

from pydantic import BaseModel
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image as RLImage,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from src.report_content import ReportDocumentModel
from src.text_sanitizer import make_pdf_safe_text

RL_PKCERT_GREEN = colors.HexColor("#1B4332")
RL_DARK_SLATE = colors.HexColor("#1F2937")
RL_MUTED_GRAY = colors.HexColor("#4B5563")
RL_BORDER = colors.HexColor("#CBD5E1")
RL_LIGHT_GREEN = colors.HexColor("#E8F0EC")
RL_NOTE_BG = colors.HexColor("#F3F7F4")
RL_ALT_ROW = colors.HexColor("#F9FAFB")
RL_CODE_BG = colors.HexColor("#F8FAFC")
RL_WARN_RED = colors.HexColor("#991B1B")
RL_WARN_BG = colors.HexColor("#FEF2F2")

RL_SEVERITY_COLORS: dict[str, colors.Color] = {
    "Critical": colors.HexColor("#8B0000"),
    "High": colors.HexColor("#C0392B"),
    "Medium": colors.HexColor("#B45309"),
    "Low": colors.HexColor("#1D4E89"),
}


def _rl_severity_color(label: str) -> colors.Color:
    base = label.split(" ", 1)[0].strip()
    return RL_SEVERITY_COLORS.get(base, RL_DARK_SLATE)


class PdfGenerationResult(BaseModel):
    """Transparent result of local PDF generation attempt."""

    generated: bool
    pdf_path: Optional[str] = None
    backend_used: str
    libreoffice_available: bool
    message: str


def find_libreoffice_executable(configured_paths: Optional[list[str]] = None) -> Optional[str]:
    """Locate a local LibreOffice soffice executable if installed."""
    candidates = configured_paths or [
        "soffice",
        "libreoffice",
        r"C:\Program Files\LibreOffice\program\soffice.exe",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
    ]
    for candidate in candidates:
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
        path = Path(candidate)
        if path.is_file():
            return str(path)
    return None


def _convert_docx_with_libreoffice(
    soffice_exe: str,
    docx_path: Path,
    output_pdf_path: Path,
) -> None:
    output_pdf_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp_dir:
        cmd = [
            soffice_exe,
            "--headless",
            "--nologo",
            "--nofirststartwizard",
            "--convert-to",
            "pdf",
            "--outdir",
            tmp_dir,
            str(docx_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"LibreOffice conversion failed with exit code {proc.returncode}.")
        produced = Path(tmp_dir) / f"{docx_path.stem}.pdf"
        if not produced.is_file() or produced.stat().st_size == 0:
            raise RuntimeError("LibreOffice finished without producing a non-empty PDF file.")
        shutil.copyfile(produced, output_pdf_path)


def _rl_safe(text: str) -> str:
    """Normalize text for Type1 fonts, escape XML special characters, and preserve line breaks."""
    safe = make_pdf_safe_text(text or "")
    escaped = xml_escape(safe)
    return escaped.replace("\n", "<br/>")


def _chunk_lines(text: str, max_lines: int = 20, max_chars: int = 1400) -> list[str]:
    """Split oversized multi-line text into page-safe chunks for ReportLab table rows."""
    lines = (text or "").splitlines() or [""]
    chunks: list[str] = []
    current: list[str] = []
    current_chars = 0
    for line in lines:
        # Also break ultra-long single lines cleanly
        while len(line) > max_chars:
            part, line = line[:max_chars], line[max_chars:]
            if current:
                chunks.append("\n".join(current))
                current = []
                current_chars = 0
            chunks.append(part)
        if current and (len(current) >= max_lines or current_chars + len(line) > max_chars):
            chunks.append("\n".join(current))
            current = []
            current_chars = 0
        current.append(line)
        current_chars += len(line) + 1
    if current:
        chunks.append("\n".join(current))
    return chunks or [""]


def _generate_pdf_with_reportlab(
    model: ReportDocumentModel,
    output_pdf_path: Path,
    logo_path: Optional[Path] = None,
    chart_path: Optional[Path] = None,
) -> Path:
    output_pdf_path.parent.mkdir(parents=True, exist_ok=True)

    page_w, page_h = A4
    margin = 1.0 * inch
    # SimpleDocTemplate reserves 6pt internal frame padding on each side unless zeroed;
    # keep usable_w aligned with the actual frame width.
    usable_w = page_w - 2 * margin - 12

    styles = {
        "org": ParagraphStyle(
            "org", fontName="Helvetica-Bold", fontSize=13, leading=16, alignment=TA_CENTER, textColor=RL_PKCERT_GREEN
        ),
        "gov": ParagraphStyle(
            "gov", fontName="Helvetica-Bold", fontSize=10.5, leading=14, alignment=TA_CENTER, textColor=RL_DARK_SLATE
        ),
        "prog": ParagraphStyle(
            "prog", fontName="Helvetica-Oblique", fontSize=9.5, leading=13, alignment=TA_CENTER, textColor=RL_MUTED_GRAY
        ),
        "title": ParagraphStyle(
            "title", fontName="Helvetica-Bold", fontSize=19, leading=23, alignment=TA_CENTER, textColor=RL_PKCERT_GREEN
        ),
        "target": ParagraphStyle(
            "target", fontName="Helvetica-Bold", fontSize=13.5, leading=17, alignment=TA_CENTER, textColor=RL_DARK_SLATE
        ),
        "h1": ParagraphStyle(
            "h1", fontName="Helvetica-Bold", fontSize=13, leading=16, alignment=TA_LEFT, spaceBefore=12, spaceAfter=6, textColor=RL_PKCERT_GREEN, keepWithNext=True
        ),
        "h2": ParagraphStyle(
            "h2", fontName="Helvetica-Bold", fontSize=11, leading=14, alignment=TA_LEFT, spaceBefore=9, spaceAfter=4, textColor=RL_DARK_SLATE, keepWithNext=True
        ),
        "h3": ParagraphStyle(
            "h3", fontName="Helvetica-Bold", fontSize=9.8, leading=13, alignment=TA_LEFT, spaceBefore=6, spaceAfter=2, textColor=RL_PKCERT_GREEN, keepWithNext=True
        ),
        "body": ParagraphStyle(
            "body", fontName="Helvetica", fontSize=9.5, leading=13.5, alignment=TA_JUSTIFY, spaceAfter=5, textColor=RL_DARK_SLATE
        ),
        "body_left": ParagraphStyle(
            "body_left", fontName="Helvetica", fontSize=9.5, leading=13.5, alignment=TA_LEFT, spaceAfter=5, textColor=RL_DARK_SLATE
        ),
        "tbl_hdr": ParagraphStyle(
            "tbl_hdr", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.white
        ),
        "tbl_hdr_center": ParagraphStyle(
            "tbl_hdr_center", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.white, alignment=TA_CENTER
        ),
        "tbl_hdr_right": ParagraphStyle(
            "tbl_hdr_right", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=colors.white, alignment=TA_RIGHT
        ),
        "tbl_cell": ParagraphStyle(
            "tbl_cell", fontName="Helvetica", fontSize=8.2, leading=10.8, textColor=RL_DARK_SLATE, splitLongWords=1
        ),
        "tbl_cell_center": ParagraphStyle(
            "tbl_cell_center", fontName="Helvetica", fontSize=8.2, leading=10.8, textColor=RL_DARK_SLATE, alignment=TA_CENTER, splitLongWords=1
        ),
        "tbl_cell_bold": ParagraphStyle(
            "tbl_cell_bold", fontName="Helvetica-Bold", fontSize=8.2, leading=10.8, textColor=RL_DARK_SLATE, splitLongWords=1
        ),
        "tbl_cell_right": ParagraphStyle(
            "tbl_cell_right", fontName="Helvetica", fontSize=8.5, leading=11, textColor=RL_DARK_SLATE, alignment=TA_RIGHT, splitLongWords=1
        ),
        "tbl_cell_bold_right": ParagraphStyle(
            "tbl_cell_bold_right", fontName="Helvetica-Bold", fontSize=8.5, leading=11, textColor=RL_DARK_SLATE, alignment=TA_RIGHT, splitLongWords=1
        ),
        "tbl_code": ParagraphStyle(
            "tbl_code", fontName="Courier", fontSize=7.6, leading=10.0, textColor=RL_DARK_SLATE, splitLongWords=1
        ),
        "end": ParagraphStyle(
            "end", fontName="Helvetica-Bold", fontSize=9.5, leading=13, alignment=TA_CENTER, textColor=RL_MUTED_GRAY
        ),
    }

    story: list[Any] = []

    # Cover Page
    if logo_path and logo_path.exists():
        img = RLImage(str(logo_path), width=1.45 * inch, height=1.45 * inch, kind="proportional")
        img.hAlign = "CENTER"
        story.append(img)
        story.append(Spacer(1, 10))

    story.append(Paragraph(_rl_safe(model.organization_name), styles["org"]))
    story.append(Spacer(1, 3))
    story.append(Paragraph(_rl_safe(model.government), styles["gov"]))
    story.append(Spacer(1, 2))
    story.append(Paragraph(_rl_safe(model.program), styles["prog"]))
    story.append(Spacer(1, 14))
    story.append(Paragraph(_rl_safe(model.report_title), styles["title"]))
    story.append(Spacer(1, 4))
    story.append(Paragraph(_rl_safe(model.target_name), styles["target"]))
    story.append(Spacer(1, 14))

    if model.incomplete_draft_notice:
        draft_box = Table(
            [[Paragraph(_rl_safe(model.incomplete_draft_notice), ParagraphStyle("warn", parent=styles["tbl_cell_bold"], textColor=RL_WARN_RED))]],
            colWidths=[usable_w],
        )
        draft_box.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), RL_WARN_BG),
                    ("BOX", (0, 0), (-1, -1), 0.8, RL_WARN_RED),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ]
            )
        )
        story.append(draft_box)
        story.append(Spacer(1, 10))

    cover_rows = [[Paragraph("Field", styles["tbl_hdr"]), Paragraph("Value", styles["tbl_hdr"])]]
    for k, v in model.cover_metadata_rows:
        val_style = ParagraphStyle("cls", parent=styles["tbl_cell_bold"], textColor=RL_WARN_RED) if k == "Classification" else styles["tbl_cell"]
        cover_rows.append([Paragraph(_rl_safe(k), styles["tbl_cell_bold"]), Paragraph(_rl_safe(v), val_style)])

    cover_tbl = Table(cover_rows, colWidths=[2.1 * inch, usable_w - 2.1 * inch], repeatRows=1)
    cover_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), RL_PKCERT_GREEN),
                ("BACKGROUND", (0, 1), (0, -1), RL_LIGHT_GREEN),
                ("GRID", (0, 0), (-1, -1), 0.5, RL_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(cover_tbl)
    story.append(Spacer(1, 12))

    note_tbl = Table([[Paragraph(_rl_safe(model.important_note), styles["tbl_cell"])]], colWidths=[usable_w])
    note_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), RL_NOTE_BG),
                ("BOX", (0, 0), (-1, -1), 0.8, RL_PKCERT_GREEN),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(note_tbl)
    story.append(PageBreak())

    # Executive Summary
    story.append(Paragraph("Executive Summary", styles["h1"]))
    for para in model.executive_summary_paragraphs:
        story.append(Paragraph(_rl_safe(para), styles["body"]))
    if chart_path and chart_path.exists():
        story.append(Spacer(1, 6))
        chart_img = RLImage(str(chart_path), width=5.4 * inch, height=2.35 * inch, kind="proportional")
        chart_img.hAlign = "CENTER"
        story.append(chart_img)
        story.append(Spacer(1, 6))

    # 1. Summary of Findings
    story.append(Paragraph("1. SUMMARY OF FINDINGS", styles["h1"]))
    story.append(Paragraph("Basic Information", styles["h2"]))
    basic_rows = [[Paragraph("Attribute", styles["tbl_hdr"]), Paragraph("Details", styles["tbl_hdr"])]]
    for k, v in model.basic_info_rows:
        basic_rows.append([Paragraph(_rl_safe(k), styles["tbl_cell_bold"]), Paragraph(_rl_safe(v), styles["tbl_cell"])])
    basic_tbl = Table(basic_rows, colWidths=[2.1 * inch, usable_w - 2.1 * inch], repeatRows=1)
    basic_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), RL_PKCERT_GREEN),
                ("BACKGROUND", (0, 1), (0, -1), RL_NOTE_BG),
                ("GRID", (0, 0), (-1, -1), 0.5, RL_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(basic_tbl)

    story.append(Paragraph("Consolidated Application Summary", styles["h2"]))
    sev_rows = [[Paragraph("Severity", styles["tbl_hdr"]), Paragraph("Count", styles["tbl_hdr_right"])]]
    for sev_lbl, cnt_str in model.severity_summary_rows:
        is_tot = sev_lbl == "TOTAL"
        lbl_style = (
            styles["tbl_cell_bold"]
            if is_tot
            else ParagraphStyle(f"sev_sum_{sev_lbl}", parent=styles["tbl_cell_bold"], textColor=_rl_severity_color(sev_lbl))
        )
        sev_rows.append(
            [
                Paragraph(_rl_safe(sev_lbl), lbl_style),
                Paragraph(_rl_safe(cnt_str), styles["tbl_cell_bold_right"] if is_tot else styles["tbl_cell_right"]),
            ]
        )
    sev_tbl = Table(sev_rows, colWidths=[usable_w * 0.5, usable_w * 0.5], repeatRows=1)
    sev_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), RL_PKCERT_GREEN),
                ("BACKGROUND", (0, -1), (-1, -1), RL_LIGHT_GREEN),
                ("ALIGN", (1, 1), (1, -1), "RIGHT"),
                ("GRID", (0, 0), (-1, -1), 0.5, RL_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(sev_tbl)

    story.append(Paragraph("Technology Footprint", styles["h2"]))
    tech_rows = [
        [Paragraph(h, styles["tbl_hdr"]) for h in ("Target", "Web Server / CDN", "Languages", "Platform / CMS")]
    ]
    for r in model.technology_footprint_rows:
        tech_rows.append([Paragraph(_rl_safe(c), styles["tbl_cell"]) for c in r])
    tech_tbl = Table(tech_rows, colWidths=[usable_w * 0.25] * 4, repeatRows=1)
    tech_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), RL_PKCERT_GREEN),
                ("GRID", (0, 0), (-1, -1), 0.5, RL_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(tech_tbl)
    if model.technology_footprint_note:
        story.append(Spacer(1, 3))
        story.append(Paragraph(_rl_safe(model.technology_footprint_note), styles["tbl_cell"]))

    # 2. Vulnerability Assessment Findings
    story.append(Paragraph("2. VULNERABILITY ASSESSMENT FINDINGS", styles["h1"]))
    story.append(
        Paragraph(
            _rl_safe(model.findings_section_intro),
            styles["body"],
        )
    )
    if model.consolidated_table_rows:
        v_rows = [
            [
                Paragraph("#", styles["tbl_hdr_center"]),
                Paragraph("Vulnerability", styles["tbl_hdr"]),
                Paragraph("Severity", styles["tbl_hdr"]),
                Paragraph("Location", styles["tbl_hdr"]),
                Paragraph("CVSS v3", styles["tbl_hdr_center"]),
            ]
        ]
        for r in model.consolidated_table_rows:
            sev_style = ParagraphStyle(
                f"sev_tbl_{r[0]}", parent=styles["tbl_cell_bold"], textColor=_rl_severity_color(r[2])
            )
            v_rows.append(
                [
                    Paragraph(_rl_safe(r[0]), styles["tbl_cell_center"]),
                    Paragraph(_rl_safe(r[1]), styles["tbl_cell"]),
                    Paragraph(_rl_safe(r[2]), sev_style),
                    Paragraph(_rl_safe(r[3]), styles["tbl_cell"]),
                    Paragraph(_rl_safe(r[4]), styles["tbl_cell_center"]),
                ]
            )
        v_tbl = Table(
            v_rows,
            colWidths=[0.38 * inch, 1.65 * inch, 0.78 * inch, usable_w - 3.51 * inch, 0.70 * inch],
            repeatRows=1,
        )
        v_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), RL_PKCERT_GREEN),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, RL_ALT_ROW]),
                    ("GRID", (0, 0), (-1, -1), 0.5, RL_BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(v_tbl)
    else:
        story.append(Paragraph("No vulnerability findings were recorded in the supplied assessment CSV.", styles["body"]))

    # 3. Detailed Analysis
    story.append(Paragraph("3. DETAILED ANALYSIS", styles["h1"]))
    if not model.detailed_sections:
        story.append(Paragraph("No detailed finding entries to display.", styles["body"]))
    else:
        for entry in model.detailed_sections:
            head_para = Paragraph(_rl_safe(entry.heading), styles["h2"])
            meta_data = [
                [Paragraph("Location", styles["tbl_cell_bold"]), Paragraph(_rl_safe(entry.location), styles["tbl_cell"])],
                [Paragraph("CVSS v3", styles["tbl_cell_bold"]), Paragraph(_rl_safe(entry.cvss_v3), styles["tbl_cell"])],
                [Paragraph("CWE", styles["tbl_cell_bold"]), Paragraph(_rl_safe(entry.cwe), styles["tbl_cell"])],
                [Paragraph("CVE", styles["tbl_cell_bold"]), Paragraph(_rl_safe(entry.cve), styles["tbl_cell"])],
            ]
            meta_tbl = Table(meta_data, colWidths=[1.45 * inch, usable_w - 1.45 * inch])
            meta_tbl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, -1), RL_NOTE_BG),
                        ("GRID", (0, 0), (-1, -1), 0.5, RL_BORDER),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                        ("LEFTPADDING", (0, 0), (-1, -1), 6),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ]
                )
            )
            story.append(KeepTogether([head_para, meta_tbl]))
            if entry.contextual_note:
                story.append(Paragraph("Contextual Note", styles["h3"]))
                story.append(Paragraph(_rl_safe(entry.contextual_note), styles["body"]))
            story.append(Paragraph("Impact", styles["h3"]))
            story.append(Paragraph(_rl_safe(entry.impact), styles["body"]))
            story.append(Paragraph("Remediation", styles["h3"]))
            story.append(Paragraph(_rl_safe(entry.remediation), styles["body"]))

            if entry.technical_evidence:
                story.append(Paragraph("Technical Evidence", styles["h3"]))
                ev_rows: list[list[Any]] = []
                for k, v in entry.technical_evidence:
                    v_chunks = _chunk_lines(v, max_lines=18, max_chars=1200)
                    for idx_c, chunk in enumerate(v_chunks):
                        lbl = k if idx_c == 0 else f"{k} (cont.)"
                        ev_rows.append(
                            [Paragraph(_rl_safe(lbl), styles["tbl_cell_bold"]), Paragraph(_rl_safe(chunk), styles["tbl_code"])]
                        )
                ev_tbl = Table(ev_rows, colWidths=[1.65 * inch, usable_w - 1.65 * inch])
                ev_tbl.setStyle(
                    TableStyle(
                        [
                            ("BACKGROUND", (0, 0), (-1, -1), RL_CODE_BG),
                            ("GRID", (0, 0), (-1, -1), 0.5, RL_BORDER),
                            ("VALIGN", (0, 0), (-1, -1), "TOP"),
                            ("TOPPADDING", (0, 0), (-1, -1), 4),
                            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                            ("LEFTPADDING", (0, 0), (-1, -1), 6),
                            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                        ]
                    )
                )
                story.append(ev_tbl)

    # 4. Recommendations
    story.append(Paragraph("4. RECOMMENDATIONS", styles["h1"]))
    story.append(Paragraph(_rl_safe(model.recommendations_intro), styles["body"]))
    if model.recommendation_rows:
        rec_rows = [[Paragraph(h, styles["tbl_hdr"]) for h in ("Priority", "Remediation Action", "Affected Endpoint(s)")]]
        for r in model.recommendation_rows:
            ep_chunks = _chunk_lines(r[2], max_lines=5, max_chars=900)
            action_chunks = _chunk_lines(r[1], max_lines=16, max_chars=1200)
            row_count = max(len(ep_chunks), len(action_chunks))
            for idx_r in range(row_count):
                prio_txt = r[0] if idx_r == 0 else f"{r[0]} (cont.)"
                act_txt = action_chunks[idx_r] if idx_r < len(action_chunks) else "(see above)"
                ep_txt = ep_chunks[idx_r] if idx_r < len(ep_chunks) else ""
                rec_rows.append(
                    [
                        Paragraph(_rl_safe(prio_txt), styles["tbl_cell_bold"]),
                        Paragraph(_rl_safe(act_txt), styles["tbl_cell"]),
                        Paragraph(_rl_safe(ep_txt), styles["tbl_cell"]),
                    ]
                )
        rec_tbl = Table(rec_rows, colWidths=[1.15 * inch, 3.05 * inch, usable_w - 4.20 * inch], repeatRows=1)
        rec_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), RL_PKCERT_GREEN),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, RL_ALT_ROW]),
                    ("GRID", (0, 0), (-1, -1), 0.5, RL_BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(rec_tbl)
    else:
        story.append(Paragraph("No remediation actions required (zero findings recorded).", styles["body"]))

    # Technical Support & End Marker
    story.append(Paragraph("Technical Support", styles["h1"]))
    story.append(Paragraph(_rl_safe(model.technical_support_text), styles["body_left"]))
    story.append(Spacer(1, 14))
    story.append(Paragraph(_rl_safe(model.end_marker), styles["end"]))

    def _draw_cover_page(canvas, doc_obj) -> None:
        canvas.saveState()
        canvas.restoreState()

    def _draw_running_chrome(canvas, doc_obj) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(RL_MUTED_GRAY)
        y_hdr = page_h - 0.50 * inch
        canvas.drawString(margin, y_hdr, f"PKCERT Security Assessment Report – {model.target_name}")
        canvas.drawRightString(page_w - margin, y_hdr, model.classification)
        canvas.setStrokeColor(RL_BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(margin, y_hdr - 4, page_w - margin, y_hdr - 4)

        y_ftr = 0.48 * inch
        canvas.drawString(margin, y_ftr, f"Reference No: {model.reference_number} | {model.classification}")
        canvas.drawRightString(page_w - margin, y_ftr, f"Page {doc_obj.page}")
        canvas.restoreState()

    pdf_doc = SimpleDocTemplate(
        str(output_pdf_path),
        pagesize=A4,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=margin,
        bottomMargin=margin,
        title=f"Security Assessment Report - {model.target_name}",
        author="PKCERT",
    )
    pdf_doc.build(story, onFirstPage=_draw_cover_page, onLaterPages=_draw_running_chrome)
    return output_pdf_path


def generate_pdf(
    model: ReportDocumentModel,
    docx_path: Path,
    output_pdf_path: str | Path,
    logo_path: Optional[Path] = None,
    chart_path: Optional[Path] = None,
    pdf_settings: Optional[dict[str, Any]] = None,
    backend_override: Optional[str] = None,
) -> PdfGenerationResult:
    """Generate a local PDF using LibreOffice when available, or ReportLab fallback."""
    cfg = pdf_settings or {}
    backend = (backend_override or cfg.get("backend", "auto")).lower()
    libreoffice_paths = cfg.get("libreoffice_paths")
    soffice_exe = find_libreoffice_executable(libreoffice_paths)
    out_pdf = Path(output_pdf_path)

    if backend == "none":
        return PdfGenerationResult(
            generated=False,
            backend_used="none",
            libreoffice_available=soffice_exe is not None,
            message="PDF generation skipped by configuration (--pdf-backend none).",
        )

    if backend == "libreoffice":
        if not soffice_exe:
            return PdfGenerationResult(
                generated=False,
                backend_used="none",
                libreoffice_available=False,
                message="PDF conversion requires a locally installed LibreOffice (soffice) executable, which was not found.",
            )
        _convert_docx_with_libreoffice(soffice_exe, docx_path, out_pdf)
        return PdfGenerationResult(
            generated=True,
            pdf_path=str(out_pdf),
            backend_used="libreoffice",
            libreoffice_available=True,
            message="PDF generated locally via LibreOffice headless conversion.",
        )

    if backend == "auto" and soffice_exe:
        _convert_docx_with_libreoffice(soffice_exe, docx_path, out_pdf)
        return PdfGenerationResult(
            generated=True,
            pdf_path=str(out_pdf),
            backend_used="libreoffice",
            libreoffice_available=True,
            message="PDF generated locally via LibreOffice headless conversion.",
        )

    # Local ReportLab fallback (when backend is 'reportlab', or 'auto' without LibreOffice)
    if backend in ("auto", "reportlab"):
        _generate_pdf_with_reportlab(model, out_pdf, logo_path=logo_path, chart_path=chart_path)
        msg = (
            "LibreOffice was not detected locally; PDF generated locally using ReportLab."
            if backend == "auto"
            else "PDF generated locally using ReportLab."
        )
        return PdfGenerationResult(
            generated=True,
            pdf_path=str(out_pdf),
            backend_used="reportlab",
            libreoffice_available=soffice_exe is not None,
            message=msg,
        )

    raise ValueError(f"Unsupported PDF backend option: {backend}")
