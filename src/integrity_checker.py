"""Data integrity and completeness verification across the entire reporting pipeline."""

from __future__ import annotations

from collections import Counter

from src.data_models import (
    AnalysisStatistics,
    CompletenessReport,
    ConsolidatedRecommendation,
    CsvReadResult,
    ValidationResult,
    VulnerabilityFinding,
)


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
