"""Programmatic Microsoft Word (.docx) generator following strict PKCERT layout."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor

from src.report_content import ReportDocumentModel
from src.text_sanitizer import strip_xml_control_chars

PKCERT_GREEN = RGBColor(0x1B, 0x43, 0x32)
DARK_SLATE = RGBColor(0x1F, 0x29, 0x37)
MUTED_GRAY = RGBColor(0x4B, 0x55, 0x63)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
WARN_RED = RGBColor(0x99, 0x1B, 0x1B)

SEVERITY_COLORS: dict[str, RGBColor] = {
    "Critical": RGBColor(0x8B, 0x00, 0x00),
    "High": RGBColor(0xC0, 0x39, 0x2B),
    "Medium": RGBColor(0xB4, 0x53, 0x09),
    "Low": RGBColor(0x1D, 0x4E, 0x89),
}


def _severity_color(label: str) -> RGBColor:
    base = label.split(" ", 1)[0].strip()
    return SEVERITY_COLORS.get(base, DARK_SLATE)


def _set_cell_shading(cell, fill_hex: str) -> None:
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{fill_hex}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def _set_cell_margins(cell, top: int = 80, bottom: int = 80, left: int = 110, right: int = 110) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for side, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{side}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def _set_table_borders(table, border_color: str = "CBD5E1") -> None:
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'  <w:top w:val="single" w:sz="6" w:space="0" w:color="{border_color}"/>'
        f'  <w:bottom w:val="single" w:sz="6" w:space="0" w:color="{border_color}"/>'
        f'  <w:left w:val="single" w:sz="6" w:space="0" w:color="{border_color}"/>'
        f'  <w:right w:val="single" w:sz="6" w:space="0" w:color="{border_color}"/>'
        f'  <w:insideH w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'  <w:insideV w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f"</w:tblBorders>"
    )
    tblPr.append(borders)


def _set_fixed_layout(table, col_widths_inches: list[float]) -> None:
    table.autofit = False
    tblPr = table._tbl.tblPr

    total_dxa = sum(int(round(w * 1440)) for w in col_widths_inches)
    tblW = tblPr.find(qn("w:tblW"))
    if tblW is None:
        tblW = OxmlElement("w:tblW")
        tblPr.append(tblW)
    tblW.set(qn("w:w"), str(total_dxa))
    tblW.set(qn("w:type"), "dxa")

    tblLayout = tblPr.find(qn("w:tblLayout"))
    if tblLayout is None:
        tblLayout = OxmlElement("w:tblLayout")
        tblPr.append(tblLayout)
    tblLayout.set(qn("w:type"), "fixed")

    # Sync <w:tblGrid><w:gridCol> widths so WPS Writer & Word honor exact fixed column widths
    tblGrid = table._tbl.tblGrid
    if tblGrid is not None:
        for child in list(tblGrid):
            tblGrid.remove(child)
        for width_in in col_widths_inches:
            gridCol = OxmlElement("w:gridCol")
            gridCol.set(qn("w:w"), str(int(round(width_in * 1440))))
            tblGrid.append(gridCol)

    for row in table.rows:
        for idx, width_in in enumerate(col_widths_inches):
            cell = row.cells[idx]
            cell.width = Inches(width_in)
            tcPr = cell._tc.get_or_add_tcPr()
            tcW = tcPr.find(qn("w:tcW"))
            if tcW is None:
                tcW = OxmlElement("w:tcW")
                tcPr.append(tcW)
            tcW.set(qn("w:w"), str(int(round(width_in * 1440))))
            tcW.set(qn("w:type"), "dxa")


def _mark_header_row(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:tblHeader"))
    trPr.append(OxmlElement("w:cantSplit"))


def _mark_cant_split(row) -> None:
    trPr = row._tr.get_or_add_trPr()
    trPr.append(OxmlElement("w:cantSplit"))


def _add_page_number_fields(paragraph) -> None:
    """Insert Word dynamic PAGE of NUMPAGES fields."""
    run_pre = paragraph.add_run("Page ")
    run_pre.font.name = "Calibri"
    run_pre.font.size = Pt(8.5)
    run_pre.font.color.rgb = MUTED_GRAY

    for field_name, suffix in (("PAGE", " of "), ("NUMPAGES", "")):
        fld_begin = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="begin"/>')
        instr = parse_xml(f'<w:instrText {nsdecls("w")} xml:space="preserve"> {field_name} </w:instrText>')
        fld_sep = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="separate"/>')
        fld_end = parse_xml(f'<w:fldChar {nsdecls("w")} w:fldCharType="end"/>')

        r = paragraph.add_run()
        r.font.name = "Calibri"
        r.font.size = Pt(8.5)
        r.font.color.rgb = MUTED_GRAY
        r._r.append(fld_begin)
        r._r.append(instr)
        r._r.append(fld_sep)
        r._r.append(fld_end)

        if suffix:
            r_mid = paragraph.add_run(suffix)
            r_mid.font.name = "Calibri"
            r_mid.font.size = Pt(8.5)
            r_mid.font.color.rgb = MUTED_GRAY


def _add_bottom_border(paragraph, color_hex: str = "1B4332", sz: str = "8") -> None:
    pPr = paragraph._p.get_or_add_pPr()
    pBdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}>'
        f'  <w:bottom w:val="single" w:sz="{sz}" w:space="4" w:color="{color_hex}"/>'
        f"</w:pBdr>"
    )
    pPr.append(pBdr)


def _add_section_heading(doc: Document, title: str, level: int = 1) -> None:
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.LEFT
    p.paragraph_format.keep_with_next = True
    p.paragraph_format.space_before = Pt(14 if level == 1 else 10)
    p.paragraph_format.space_after = Pt(5)
    run = p.add_run(title)
    run.font.name = "Calibri"
    run.font.bold = True
    if level == 1:
        run.font.size = Pt(13.5)
        run.font.color.rgb = PKCERT_GREEN
        _add_bottom_border(p, "1B4332", "6")
    elif level == 2:
        run.font.size = Pt(11.5)
        run.font.color.rgb = DARK_SLATE
    else:
        run.font.size = Pt(10.5)
        run.font.color.rgb = PKCERT_GREEN


def _add_body_paragraph(
    doc: Document,
    text: str,
    bold: bool = False,
    space_after: float = 5,
    font_size: float = 10.0,
    color: RGBColor = DARK_SLATE,
    align: WD_ALIGN_PARAGRAPH = WD_ALIGN_PARAGRAPH.JUSTIFY,
) -> None:
    for line in text.splitlines():
        if not line.strip():
            continue
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.LEFT if line.lstrip().startswith("•") else align
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(space_after)
        p.paragraph_format.line_spacing = 1.15
        if len(line) <= 650:
            p.paragraph_format.keep_together = True
        run = p.add_run(line)
        run.font.name = "Calibri"
        run.font.size = Pt(font_size)
        run.font.bold = bold
        run.font.color.rgb = color


def _populate_cell(
    cell,
    text: str,
    bold: bool = False,
    font_size: float = 9.0,
    color: RGBColor = DARK_SLATE,
    align: WD_ALIGN_PARAGRAPH = WD_ALIGN_PARAGRAPH.LEFT,
    font_name: str = "Calibri",
) -> None:
    cell.text = ""
    cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
    safe_text = strip_xml_control_chars(text)
    lines = safe_text.splitlines() if safe_text else [""]
    for idx, line in enumerate(lines):
        p = cell.paragraphs[0] if idx == 0 else cell.add_paragraph()
        p.alignment = align
        p.paragraph_format.space_before = Pt(1)
        p.paragraph_format.space_after = Pt(1)
        p.paragraph_format.line_spacing = 1.12
        r = p.add_run(line)
        r.font.name = font_name
        r.font.size = Pt(font_size)
        r.font.bold = bold
        r.font.color.rgb = color


def generate_docx(
    model: ReportDocumentModel,
    output_path: str | Path,
    logo_path: Optional[Path] = None,
    chart_path: Optional[Path] = None,
) -> Path:
    """Generate a professionally formatted, editable PKCERT Word (.docx) report."""
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    doc = Document()

    # Configure A4 page with professional 1.0 in margins (usable width = 6.27 in)
    section = doc.sections[0]
    section.page_width = Inches(8.27)
    section.page_height = Inches(11.69)
    section.left_margin = Inches(1.0)
    section.right_margin = Inches(1.0)
    section.top_margin = Inches(1.0)
    section.bottom_margin = Inches(1.0)
    section.different_first_page_header_footer = True

    # Base Normal style
    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Calibri"
    normal_style.font.size = Pt(10)
    normal_style.font.color.rgb = DARK_SLATE

    # Running Header & Footer (Pages 2+)
    header = section.header
    hp = header.paragraphs[0]
    hp.paragraph_format.tab_stops.add_tab_stop(Inches(6.27), WD_TAB_ALIGNMENT.RIGHT)
    _add_bottom_border(hp, "CBD5E1", "4")
    hr_left = hp.add_run(f"PKCERT Security Assessment Report – {model.target_name}\t{model.classification}")
    hr_left.font.name = "Calibri"
    hr_left.font.size = Pt(8.5)
    hr_left.font.color.rgb = MUTED_GRAY

    footer = section.footer
    fp = footer.paragraphs[0]
    fp.paragraph_format.tab_stops.add_tab_stop(Inches(6.27), WD_TAB_ALIGNMENT.RIGHT)
    fr_left = fp.add_run(f"Reference No: {model.reference_number} | {model.classification}\t")
    fr_left.font.name = "Calibri"
    fr_left.font.size = Pt(8.5)
    fr_left.font.color.rgb = MUTED_GRAY
    _add_page_number_fields(fp)

    # ==================== FRONT PAGE ====================
    if logo_path and logo_path.exists():
        p_logo = doc.add_paragraph()
        p_logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_logo.paragraph_format.space_before = Pt(6)
        p_logo.paragraph_format.space_after = Pt(10)
        p_logo.add_run().add_picture(str(logo_path), width=Inches(1.55))

    for text, size, bold, italic, color, space_after in (
        (model.organization_name, 13.5, True, False, PKCERT_GREEN, 3),
        (model.government, 11.0, True, False, DARK_SLATE, 2),
        (model.program, 10.0, False, True, MUTED_GRAY, 16),
        (model.report_title, 20.0, True, False, PKCERT_GREEN, 4),
        (model.target_name, 14.0, True, False, DARK_SLATE, 16),
    ):
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(space_after)
        r = p.add_run(text)
        r.font.name = "Calibri"
        r.font.size = Pt(size)
        r.font.bold = bold
        r.font.italic = italic
        r.font.color.rgb = color

    if model.incomplete_draft_notice:
        draft_tbl = doc.add_table(rows=1, cols=1)
        draft_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders(draft_tbl, "991B1B")
        _set_fixed_layout(draft_tbl, [6.27])
        cell = draft_tbl.cell(0, 0)
        _set_cell_shading(cell, "FEF2F2")
        _set_cell_margins(cell, 100, 100, 140, 140)
        _populate_cell(cell, model.incomplete_draft_notice, bold=True, font_size=9.5, color=WARN_RED)
        p_gap = doc.add_paragraph()
        p_gap.paragraph_format.space_before = Pt(0)
        p_gap.paragraph_format.space_after = Pt(4)

    # Cover Metadata Table
    cover_tbl = doc.add_table(rows=len(model.cover_metadata_rows) + 1, cols=2)
    cover_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(cover_tbl, "CBD5E1")
    _mark_header_row(cover_tbl.rows[0])
    for col_idx, header_text in enumerate(("Field", "Value")):
        c = cover_tbl.rows[0].cells[col_idx]
        _set_cell_shading(c, "1B4332")
        _set_cell_margins(c)
        _populate_cell(c, header_text, bold=True, font_size=9.5, color=WHITE)

    for r_idx, (field_label, field_val) in enumerate(model.cover_metadata_rows, start=1):
        row = cover_tbl.rows[r_idx]
        _mark_cant_split(row)
        bg = "F8FAFC" if r_idx % 2 == 0 else "FFFFFF"
        _set_cell_shading(row.cells[0], "E8F0EC")
        _set_cell_shading(row.cells[1], bg)
        _set_cell_margins(row.cells[0])
        _set_cell_margins(row.cells[1])
        _populate_cell(row.cells[0], field_label, bold=True, font_size=9.5, color=DARK_SLATE)
        _populate_cell(
            row.cells[1],
            field_val,
            bold=(field_label == "Classification"),
            font_size=9.5,
            color=WARN_RED if field_label == "Classification" else DARK_SLATE,
        )
    _set_fixed_layout(cover_tbl, [2.00, 4.27])

    p_spacer = doc.add_paragraph()
    p_spacer.paragraph_format.space_before = Pt(0)
    p_spacer.paragraph_format.space_after = Pt(6)

    # Important Note Box
    note_tbl = doc.add_table(rows=1, cols=1)
    note_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(note_tbl, "1B4332")
    _set_fixed_layout(note_tbl, [6.27])
    _mark_cant_split(note_tbl.rows[0])
    note_cell = note_tbl.cell(0, 0)
    _set_cell_shading(note_cell, "F3F7F4")
    _set_cell_margins(note_cell, 110, 110, 140, 140)
    _populate_cell(
        note_cell,
        model.important_note,
        bold=False,
        font_size=9.0,
        color=DARK_SLATE,
        align=WD_ALIGN_PARAGRAPH.JUSTIFY,
    )

    doc.add_page_break()

    # ==================== EXECUTIVE SUMMARY ====================
    _add_section_heading(doc, "Executive Summary", level=1)
    for para_text in model.executive_summary_paragraphs:
        _add_body_paragraph(doc, para_text, space_after=6, font_size=10.0)

    if chart_path and chart_path.exists():
        p_chart = doc.add_paragraph()
        p_chart.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_chart.paragraph_format.space_before = Pt(6)
        p_chart.paragraph_format.space_after = Pt(8)
        p_chart.add_run().add_picture(str(chart_path), width=Inches(5.3))

    # ==================== 1. SUMMARY OF FINDINGS ====================
    _add_section_heading(doc, "1. SUMMARY OF FINDINGS", level=1)

    _add_section_heading(doc, "Basic Information", level=2)
    basic_tbl = doc.add_table(rows=len(model.basic_info_rows) + 1, cols=2)
    basic_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(basic_tbl)
    _mark_header_row(basic_tbl.rows[0])
    for idx, hdr in enumerate(("Attribute", "Details")):
        _set_cell_shading(basic_tbl.rows[0].cells[idx], "1B4332")
        _set_cell_margins(basic_tbl.rows[0].cells[idx])
        _populate_cell(basic_tbl.rows[0].cells[idx], hdr, bold=True, font_size=9.0, color=WHITE)
    for r_idx, (k, v) in enumerate(model.basic_info_rows, start=1):
        row = basic_tbl.rows[r_idx]
        _mark_cant_split(row)
        _set_cell_shading(row.cells[0], "F3F7F4")
        _set_cell_shading(row.cells[1], "FFFFFF" if r_idx % 2 == 1 else "F9FAFB")
        _set_cell_margins(row.cells[0])
        _set_cell_margins(row.cells[1])
        _populate_cell(row.cells[0], k, bold=True, font_size=9.0)
        _populate_cell(row.cells[1], v, bold=False, font_size=9.0)
    _set_fixed_layout(basic_tbl, [2.00, 4.27])

    _add_section_heading(doc, "Consolidated Application Summary", level=2)
    sev_tbl = doc.add_table(rows=len(model.severity_summary_rows) + 1, cols=2)
    sev_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(sev_tbl)
    _mark_header_row(sev_tbl.rows[0])
    for idx, (hdr, align) in enumerate(
        (("Severity", WD_ALIGN_PARAGRAPH.LEFT), ("Count", WD_ALIGN_PARAGRAPH.RIGHT))
    ):
        c = sev_tbl.rows[0].cells[idx]
        _set_cell_shading(c, "1B4332")
        _set_cell_margins(c)
        _populate_cell(c, hdr, bold=True, font_size=9.0, color=WHITE, align=align)
    for r_idx, (sev_label, count_str) in enumerate(model.severity_summary_rows, start=1):
        row = sev_tbl.rows[r_idx]
        _mark_cant_split(row)
        is_total = sev_label == "TOTAL"
        bg = "E8F0EC" if is_total else ("FFFFFF" if r_idx % 2 == 1 else "F9FAFB")
        _set_cell_shading(row.cells[0], bg)
        _set_cell_shading(row.cells[1], bg)
        _set_cell_margins(row.cells[0])
        _set_cell_margins(row.cells[1])
        lbl_color = DARK_SLATE if is_total else _severity_color(sev_label)
        _populate_cell(row.cells[0], sev_label, bold=True, font_size=9.0, color=lbl_color)
        _populate_cell(
            row.cells[1],
            count_str,
            bold=is_total,
            font_size=9.0,
            color=DARK_SLATE,
            align=WD_ALIGN_PARAGRAPH.RIGHT,
        )
    _set_fixed_layout(sev_tbl, [3.15, 3.12])

    _add_section_heading(doc, "Technology Footprint", level=2)
    tech_headers = ("Target", "Web Server / CDN", "Languages", "Platform / CMS")
    tech_tbl = doc.add_table(rows=len(model.technology_footprint_rows) + 1, cols=4)
    tech_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    _set_table_borders(tech_tbl)
    _mark_header_row(tech_tbl.rows[0])
    for idx, hdr in enumerate(tech_headers):
        c = tech_tbl.rows[0].cells[idx]
        _set_cell_shading(c, "1B4332")
        _set_cell_margins(c)
        _populate_cell(c, hdr, bold=True, font_size=9.0, color=WHITE)
    for r_idx, row_vals in enumerate(model.technology_footprint_rows, start=1):
        row = tech_tbl.rows[r_idx]
        _mark_cant_split(row)
        for c_idx, val in enumerate(row_vals):
            _set_cell_shading(row.cells[c_idx], "FFFFFF")
            _set_cell_margins(row.cells[c_idx])
            _populate_cell(row.cells[c_idx], val, font_size=9.0)
    _set_fixed_layout(tech_tbl, [1.57, 1.57, 1.57, 1.56])

    if model.technology_footprint_note:
        _add_body_paragraph(doc, model.technology_footprint_note, space_after=4, font_size=9.0, color=MUTED_GRAY)

    # ==================== 2. VULNERABILITY ASSESSMENT FINDINGS ====================
    _add_section_heading(doc, "2. VULNERABILITY ASSESSMENT FINDINGS", level=1)
    _add_body_paragraph(
        doc,
        model.findings_section_intro,
        space_after=6,
        font_size=10.0,
    )

    vuln_headers = ("#", "Vulnerability", "Severity", "Location", "CVSS v3")
    if model.consolidated_table_rows:
        vuln_tbl = doc.add_table(rows=len(model.consolidated_table_rows) + 1, cols=5)
        vuln_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders(vuln_tbl)
        _mark_header_row(vuln_tbl.rows[0])
        for idx, hdr in enumerate(vuln_headers):
            c = vuln_tbl.rows[0].cells[idx]
            _set_cell_shading(c, "1B4332")
            _set_cell_margins(c, 70, 70, 80, 80)
            _populate_cell(
                c,
                hdr,
                bold=True,
                font_size=8.5,
                color=WHITE,
                align=WD_ALIGN_PARAGRAPH.CENTER if idx in (0, 4) else WD_ALIGN_PARAGRAPH.LEFT,
            )
        for r_idx, r_vals in enumerate(model.consolidated_table_rows, start=1):
            row = vuln_tbl.rows[r_idx]
            _mark_cant_split(row)
            bg = "FFFFFF" if r_idx % 2 == 1 else "F9FAFB"
            for c_idx, val in enumerate(r_vals):
                _set_cell_shading(row.cells[c_idx], bg)
                _set_cell_margins(row.cells[c_idx], 65, 65, 80, 80)
                is_sev = c_idx == 2
                cell_align = WD_ALIGN_PARAGRAPH.CENTER if c_idx in (0, 4) else WD_ALIGN_PARAGRAPH.LEFT
                _populate_cell(
                    row.cells[c_idx],
                    val,
                    bold=is_sev,
                    font_size=8.5,
                    color=_severity_color(val) if is_sev else DARK_SLATE,
                    align=cell_align,
                )
        _set_fixed_layout(vuln_tbl, [0.40, 1.75, 0.82, 2.55, 0.75])
    else:
        _add_body_paragraph(doc, "No vulnerability findings were recorded in the supplied assessment CSV.", font_size=9.5)

    # ==================== 3. DETAILED ANALYSIS ====================
    _add_section_heading(doc, "3. DETAILED ANALYSIS", level=1)
    if not model.detailed_sections:
        _add_body_paragraph(doc, "No detailed finding entries to display.", font_size=9.5)
    else:
        for entry in model.detailed_sections:
            _add_section_heading(doc, entry.heading, level=2)

            meta_rows = [
                ("Location", entry.location),
                ("CVSS v3", entry.cvss_v3),
                ("CWE", entry.cwe),
                ("CVE", entry.cve),
            ]
            meta_tbl = doc.add_table(rows=len(meta_rows), cols=2)
            meta_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
            _set_table_borders(meta_tbl)
            for r_idx, (k, v) in enumerate(meta_rows):
                row = meta_tbl.rows[r_idx]
                _mark_cant_split(row)
                _set_cell_shading(row.cells[0], "F3F7F4")
                _set_cell_shading(row.cells[1], "FFFFFF")
                _set_cell_margins(row.cells[0], 60, 60, 90, 90)
                _set_cell_margins(row.cells[1], 60, 60, 90, 90)
                _populate_cell(row.cells[0], k, bold=True, font_size=8.8)
                _populate_cell(row.cells[1], v, bold=False, font_size=8.8)
            _set_fixed_layout(meta_tbl, [1.45, 4.82])

            if entry.contextual_note:
                _add_section_heading(doc, "Contextual Note", level=3)
                _add_body_paragraph(doc, entry.contextual_note, space_after=4, font_size=9.5)

            _add_section_heading(doc, "Impact", level=3)
            _add_body_paragraph(doc, entry.impact, space_after=4, font_size=9.5)

            _add_section_heading(doc, "Remediation", level=3)
            _add_body_paragraph(doc, entry.remediation, space_after=4, font_size=9.5)

            if entry.technical_evidence:
                _add_section_heading(doc, "Technical Evidence", level=3)
                ev_tbl = doc.add_table(rows=len(entry.technical_evidence), cols=2)
                ev_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
                _set_table_borders(ev_tbl, "D1D5DB")
                for r_idx, (ev_label, ev_val) in enumerate(entry.technical_evidence):
                    row = ev_tbl.rows[r_idx]
                    if len(ev_val) <= 900 and ev_val.count("\n") <= 15:
                        _mark_cant_split(row)
                    _set_cell_shading(row.cells[0], "F8FAFC")
                    _set_cell_shading(row.cells[1], "F8FAFC")
                    _set_cell_margins(row.cells[0], 55, 55, 85, 85)
                    _set_cell_margins(row.cells[1], 55, 55, 85, 85)
                    _populate_cell(row.cells[0], ev_label, bold=True, font_size=8.3, color=MUTED_GRAY)
                    _populate_cell(
                        row.cells[1],
                        ev_val,
                        bold=False,
                        font_size=8.2,
                        color=DARK_SLATE,
                        font_name="Consolas",
                    )
                _set_fixed_layout(ev_tbl, [1.60, 4.67])

    # ==================== 4. RECOMMENDATIONS ====================
    _add_section_heading(doc, "4. RECOMMENDATIONS", level=1)
    _add_body_paragraph(doc, model.recommendations_intro, space_after=5, font_size=10.0)

    if model.recommendation_rows:
        rec_headers = ("Priority", "Remediation Action", "Affected Endpoint(s)")
        rec_tbl = doc.add_table(rows=len(model.recommendation_rows) + 1, cols=3)
        rec_tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        _set_table_borders(rec_tbl)
        _mark_header_row(rec_tbl.rows[0])
        for idx, hdr in enumerate(rec_headers):
            c = rec_tbl.rows[0].cells[idx]
            _set_cell_shading(c, "1B4332")
            _set_cell_margins(c, 70, 70, 90, 90)
            _populate_cell(c, hdr, bold=True, font_size=9.0, color=WHITE)
        for r_idx, r_vals in enumerate(model.recommendation_rows, start=1):
            row = rec_tbl.rows[r_idx]
            if max(len(v) for v in r_vals) <= 900 and max(v.count("\n") for v in r_vals) <= 15:
                _mark_cant_split(row)
            bg = "FFFFFF" if r_idx % 2 == 1 else "F9FAFB"
            for c_idx, val in enumerate(r_vals):
                _set_cell_shading(row.cells[c_idx], bg)
                _set_cell_margins(row.cells[c_idx], 65, 65, 90, 90)
                _populate_cell(row.cells[c_idx], val, bold=(c_idx == 0), font_size=8.5)
        _set_fixed_layout(rec_tbl, [1.15, 2.82, 2.30])
    else:
        _add_body_paragraph(doc, "No remediation actions required (zero findings recorded).", font_size=9.5)

    # ==================== TECHNICAL SUPPORT ====================
    _add_section_heading(doc, "Technical Support", level=1)
    _add_body_paragraph(
        doc,
        model.technical_support_text,
        space_after=5,
        font_size=9.5,
        align=WD_ALIGN_PARAGRAPH.LEFT,
    )

    # ==================== END OF DOCUMENT ====================
    p_end = doc.add_paragraph()
    p_end.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_end.paragraph_format.space_before = Pt(14)
    p_end.paragraph_format.space_after = Pt(6)
    r_end = p_end.add_run(model.end_marker)
    r_end.font.name = "Calibri"
    r_end.font.size = Pt(10.0)
    r_end.font.bold = True
    r_end.font.color.rgb = MUTED_GRAY

    doc.save(str(out_file))
    return out_file
