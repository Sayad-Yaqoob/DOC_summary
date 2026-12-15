"""Deterministic PKCERT report content builder from validated analysis results."""

from __future__ import annotations

from typing import Any, Optional
from pydantic import BaseModel, Field

from src.ai.base_provider import AIReportContent
from src.data_models import (
    DEFAULT_PLACEHOLDER,
    AnalysisStatistics,
    AssessmentMetadata,
    ConsolidatedRecommendation,
    ValidationResult,
    VulnerabilityFinding,
    clean_display,
    is_present,
)
from src.groq_narrator import GroqNarrativeResult
from src.text_sanitizer import (
    clean_prose_text,
    clean_table_cell,
    sanitize_evidence_value,
    strip_xml_control_chars,
)


class DetailedFindingSection(BaseModel):
    """Structured content for a single Section 3 detailed analysis entry."""

    heading: str
    finding_uid: str
    report_number: int
    severity_label: str
    location: str
    cvss_v3: str
    cwe: str
    cve: str
    contextual_note: Optional[str] = None
    impact: str
    remediation: str
    technical_evidence: list[tuple[str, str]] = Field(default_factory=list)


class ReportDocumentModel(BaseModel):
    """Complete structured model used identically by DOCX and ReportLab PDF renderers."""

    organization_name: str
    government: str
    program: str
    issuing_authority: str
    report_title: str
    target_name: str
    generation_mode: str = "Deterministic Local-Only"
    is_incomplete_draft: bool = False
    incomplete_draft_notice: Optional[str] = None

    cover_metadata_rows: list[tuple[str, str]]
    important_note: str

    executive_summary_paragraphs: list[str]

    basic_info_rows: list[tuple[str, str]]
    severity_summary_rows: list[tuple[str, str]]
    technology_footprint_rows: list[list[str]]
    technology_footprint_note: Optional[str] = None

    findings_section_intro: str = (
        "The table below presents all vulnerability findings identified in the supplied assessment dataset, "
        "ordered by original severity classification and source record sequence."
    )
    consolidated_table_rows: list[list[str]]
    detailed_sections: list[DetailedFindingSection]
    recommendations_intro: str
    recommendation_rows: list[list[str]]

    technical_support_text: str
    reference_number: str
    classification: str
    end_marker: str = "------------- End of Document -------------"


def _format_finding_list(names: list[str]) -> str:
    if not names:
        return ""
    if len(names) == 1:
        return names[0]
    if len(names) == 2:
        return f"{names[0]} and {names[1]}"
    return ", ".join(names[:-1]) + f", and {names[-1]}"


def _build_executive_summary(
    metadata: AssessmentMetadata,
    stats: AnalysisStatistics,
    validation: ValidationResult,
) -> list[str]:
    paragraphs: list[str] = []

    target = metadata.target_name
    has_type = metadata.assessment_type != DEFAULT_PLACEHOLDER
    has_date = metadata.assessment_date != DEFAULT_PLACEHOLDER
    has_url = metadata.target_url != DEFAULT_PLACEHOLDER

    context_parts: list[str] = []
    if has_type:
        context_parts.append(f"a {metadata.assessment_type}")
    else:
        context_parts.append("a cybersecurity vulnerability assessment")
    context_parts.append(f"for {target}")
    if has_url:
        context_parts.append(f"({metadata.target_url})")
    if has_date:
        context_parts.append(f"conducted on {metadata.assessment_date}")

    intro = f"This report documents the results of {' '.join(context_parts)}."

    if stats.total_findings == 0:
        paragraphs.append(
            f"{intro} A total of 0 vulnerability findings were recorded in the supplied assessment dataset. "
            "No findings were excluded or omitted during automated report compilation."
        )
    else:
        dist_parts = [
            f"{stats.critical_count} Critical",
            f"{stats.high_count} High",
            f"{stats.medium_count} Medium",
            f"{stats.low_count} Low",
        ]
        if stats.unknown_severity_count > 0:
            dist_parts.append(f"{stats.unknown_severity_count} Unknown/Unexpected")

        finding_word = "finding" if stats.total_findings == 1 else "findings"
        summary_sentence = (
            f"{intro} Analysis of the supplied assessment records identified a total of "
            f"{stats.total_findings} {finding_word}, comprising "
            f"{', '.join(dist_parts[:-1])}, and {dist_parts[-1]} severity items."
        )
        paragraphs.append(summary_sentence)

        if stats.highest_severity_present and stats.highest_severity_findings:
            names_text = _format_finding_list(stats.highest_severity_findings)
            if len(stats.highest_severity_findings) == 1:
                sig_sentence = (
                    f"Based on the original scanner severity classifications, the highest-severity finding "
                    f"identified is at the {stats.highest_severity_present} level: {names_text}."
                )
            else:
                sig_sentence = (
                    f"Based on the original scanner severity classifications, the most significant findings "
                    f"share the {stats.highest_severity_present} severity level, including: {names_text}."
                )
            paragraphs.append(sig_sentence)

        quality_notes: list[str] = []
        if stats.missing_cvss_count > 0:
            quality_notes.append(f"{stats.missing_cvss_count} lack supplied CVSS v3 data")
        if stats.missing_solution_count > 0:
            quality_notes.append(f"{stats.missing_solution_count} lack supplied remediation text")
        if stats.missing_description_count > 0:
            quality_notes.append(f"{stats.missing_description_count} lack supplied description text")
        if quality_notes:
            paragraphs.append(
                "Data completeness note: among the recorded findings, "
                + ", ".join(quality_notes)
                + "; these items remain fully represented in the detailed sections with explicit 'Not provided' or 'N/A' indicators."
            )

    if validation.is_incomplete_draft:
        paragraphs.append(
            f"INCOMPLETE DRAFT NOTICE: {validation.rejected_records_count} structurally malformed CSV record(s) "
            "could not be safely parsed into vulnerability entries and require manual inspection of the source CSV."
        )

    return paragraphs


def build_report_model(
    metadata: AssessmentMetadata,
    sorted_findings: list[VulnerabilityFinding],
    stats: AnalysisStatistics,
    recommendations: list[ConsolidatedRecommendation],
    validation: ValidationResult,
    settings: dict[str, Any],
    groq_narratives: Optional[GroqNarrativeResult] = None,
    ai_content: Optional[AIReportContent] = None,
) -> ReportDocumentModel:
    """Assemble the complete PKCERT report model from verified data."""
    org = settings.get("organization", {})
    org_name = org.get("name", "NATIONAL CYBER EMERGENCY RESPONSE TEAM OF PAKISTAN (PKCERT)")
    government = org.get("government", "Government of Pakistan")
    program = org.get("program", "Guardian — National Web Asset Registry")
    issuing_authority = org.get(
        "issuing_authority",
        "Pakistan's National Cyber Emergency Response Team (PKCERT)",
    )
    support_email = org.get("support_email", "support@pkcert.gov.pk")
    support_portal = org.get("support_portal", "https://pkcert.gov.pk")
    support_note = org.get(
        "support_note",
        "For clarifications, remediation verification, or re-assessment scheduling, contact the PKCERT Vulnerability Assessment Team referencing the Document Reference No.",
    )

    target_name = metadata.target_name
    doc_name = (
        f"Security Assessment Report – {target_name}"
        if target_name != DEFAULT_PLACEHOLDER
        else "Security Assessment Report"
    )

    cover_metadata_rows = [
        ("Document Version", metadata.document_version),
        ("Document Name", doc_name),
        ("Reference No", metadata.reference_number),
        ("Classification", metadata.classification),
        ("Issuing Authority", issuing_authority),
        ("Date of Issuance", metadata.date_of_issuance),
    ]

    important_note = (
        "IMPORTANT NOTE: This Security Assessment Report is classified as "
        f"{metadata.classification} and is intended solely for the authorized Target Owner and Target Custodian. "
        "It compiles and presents expert-reviewed vulnerability assessment records supplied in the local input dataset "
        "without altering original severity ratings or technical meaning. Unauthorized copying, distribution, or public "
        "disclosure is strictly prohibited. All remediation changes should be validated in a controlled environment prior "
        "to production deployment."
    )

    incomplete_notice: Optional[str] = None
    if validation.is_incomplete_draft:
        incomplete_notice = (
            f"INCOMPLETE DRAFT: {validation.rejected_records_count} malformed CSV record(s) were detected and "
            "could not be safely parsed. Do not treat this draft as a final complete assessment report until "
            "the source CSV is corrected."
        )

    basic_info_rows = [
        ("Target Owner", metadata.target_owner),
        ("Target Custodian", metadata.target_custodian),
        ("Target Name", metadata.target_name),
        ("Target Type", metadata.target_type),
        ("Target IP", metadata.target_ip),
        ("Target URL", metadata.target_url),
        ("Assessment Type", metadata.assessment_type),
        ("Assessment Date", metadata.assessment_date),
        ("Credentials Used", metadata.credentials_used),
    ]

    severity_summary_rows = [
        ("Critical", str(stats.critical_count)),
        ("High", str(stats.high_count)),
        ("Medium", str(stats.medium_count)),
        ("Low", str(stats.low_count)),
    ]
    if stats.unknown_severity_count > 0:
        severity_summary_rows.append(
            ("Unknown / Unexpected", str(stats.unknown_severity_count))
        )
    severity_summary_rows.append(("TOTAL", str(stats.total_findings)))

    technology_footprint_rows = [
        [
            metadata.target_name,
            metadata.web_server_cdn,
            metadata.languages,
            metadata.platform_cms,
        ]
    ]
    tech_note = (
        f"Additional Technology Footprint Notes: {metadata.technology_footprint}"
        if metadata.technology_footprint != DEFAULT_PLACEHOLDER
        else None
    )

    consolidated_table_rows: list[list[str]] = []
    detailed_sections: list[DetailedFindingSection] = []

    for idx, finding in enumerate(sorted_findings, start=1):
        num = finding.report_number if finding.report_number is not None else idx
        sev_display = finding.display_severity
        finding_name_clean = finding.display_name
        consolidated_table_rows.append(
            [
                str(num),
                finding_name_clean,
                sev_display,
                finding.display_location,
                finding.display_cvss,
            ]
        )

        evidence_items: list[tuple[str, str]] = []
        evidence_fields = [
            ("Affected Parameters", finding.affected_params),
            ("Application Source Location", finding.location_appsource),
            ("Vulnerable Lines", finding.vulnerable_lines),
            ("Injected Data / Payload", finding.injected_data),
            ("Matched Signature", finding.matched_signature),
            ("Vulnerable Code", finding.vulnerable_code),
            ("Analyst / User Notes", finding.user_notes),
        ]
        for label, raw_val in evidence_fields:
            if is_present(raw_val):
                cleaned_val = sanitize_evidence_value(label, raw_val)
                if cleaned_val:
                    evidence_items.append((label, cleaned_val))

        for extra_col, extra_val in finding.extra_fields.items():
            if is_present(extra_val):
                col_clean = clean_table_cell(extra_col, fallback="", allow_technical=False)
                val_clean = sanitize_evidence_value(col_clean or "Additional Field", extra_val)
                if col_clean and val_clean:
                    evidence_items.append((f"Additional Field ({col_clean})", val_clean))

        ctx_note = (
            ai_content.finding_contextual_notes.get(num)
            if ai_content is not None
            else None
        )
        if ctx_note:
            ctx_note = clean_prose_text(ctx_note) or None

        cwe_clean = clean_table_cell(finding.ref_cwe, fallback=DEFAULT_PLACEHOLDER, allow_technical=True)
        cve_clean = clean_table_cell(finding.ref_cve, fallback=DEFAULT_PLACEHOLDER, allow_technical=True)
        impact_clean = (
            clean_prose_text(finding.description or "") if finding.has_description else DEFAULT_PLACEHOLDER
        ) or DEFAULT_PLACEHOLDER
        remediation_clean = (
            clean_prose_text(finding.solution or "") if finding.has_solution else DEFAULT_PLACEHOLDER
        ) or DEFAULT_PLACEHOLDER

        detailed_sections.append(
            DetailedFindingSection(
                heading=f"3.{num} {finding_name_clean} ({target_name}) [{sev_display}]",
                finding_uid=finding.finding_uid,
                report_number=num,
                severity_label=sev_display,
                location=finding.display_location,
                cvss_v3=strip_xml_control_chars(finding.display_cvss_detailed),
                cwe=cwe_clean,
                cve=cve_clean,
                contextual_note=ctx_note,
                impact=impact_clean,
                remediation=remediation_clean,
                technical_evidence=evidence_items,
            )
        )

    exec_paragraphs = _build_executive_summary(metadata, stats, validation)
    ai_exec = None
    if ai_content is not None and ai_content.executive_summary_paragraphs:
        ai_exec = ai_content.executive_summary_paragraphs
    elif groq_narratives and groq_narratives.used_groq and groq_narratives.executive_summary_paragraphs:
        ai_exec = groq_narratives.executive_summary_paragraphs

    if ai_exec:
        exec_paragraphs = [clean_prose_text(p) for p in ai_exec if clean_prose_text(p)]
        if validation.is_incomplete_draft:
            exec_paragraphs.append(
                f"INCOMPLETE DRAFT NOTICE: {validation.rejected_records_count} structurally malformed CSV record(s) "
                "could not be safely parsed into vulnerability entries and require manual inspection of the source CSV."
            )

    findings_section_intro = (
        "The table below presents all vulnerability findings identified in the supplied assessment dataset, "
        "ordered by original severity classification and source record sequence."
    )

    priority_rules_block = (
        "• Critical and High: Immediate remediation.\n"
        "• Medium: Within 30 days.\n"
        "• Low: Next hardening cycle."
    )
    recommendations_intro = (
        "Remediation actions are prioritized according to the original severity classifications to guide structured risk reduction:\n"
        + priority_rules_block
    )

    recommendation_rows: list[list[str]] = []
    for rec in recommendations:
        endpoints_text = "\n".join(
            clean_table_cell(ep, fallback=DEFAULT_PLACEHOLDER, allow_technical=True)
            for ep in rec.affected_endpoints
        )
        action_clean = (
            rec.remediation_action
            if rec.is_missing_remediation
            else (clean_prose_text(rec.remediation_action) or "No remediation was supplied in the assessment input.")
        )
        recommendation_rows.append(
            [
                rec.priority,
                action_clean,
                endpoints_text,
            ]
        )

    technical_support_text = (
        f"{support_note}\n"
        f"Issuing Authority: {issuing_authority}\n"
        f"Reference No: {metadata.reference_number}\n"
        f"Support Email: {support_email}\n"
        f"Portal: {support_portal}"
    )

    if ai_content is not None:
        gen_mode = ai_content.mode_label
    elif groq_narratives and groq_narratives.used_groq:
        gen_mode = f"Groq-Assisted Executive Summary ({groq_narratives.model_name}) + Deterministic Report"
    else:
        gen_mode = "Deterministic Local-Only"

    return ReportDocumentModel(
        organization_name=org_name,
        government=government,
        program=program,
        issuing_authority=issuing_authority,
        report_title="SECURITY ASSESSMENT REPORT",
        target_name=target_name,
        generation_mode=gen_mode,
        is_incomplete_draft=validation.is_incomplete_draft,
        incomplete_draft_notice=incomplete_notice,
        cover_metadata_rows=cover_metadata_rows,
        important_note=important_note,
        executive_summary_paragraphs=exec_paragraphs,
        basic_info_rows=basic_info_rows,
        severity_summary_rows=severity_summary_rows,
        technology_footprint_rows=technology_footprint_rows,
        technology_footprint_note=tech_note,
        findings_section_intro=findings_section_intro,
        consolidated_table_rows=consolidated_table_rows,
        detailed_sections=detailed_sections,
        recommendations_intro=recommendations_intro,
        recommendation_rows=recommendation_rows,
        technical_support_text=technical_support_text,
        reference_number=metadata.reference_number,
        classification=metadata.classification,
    )
