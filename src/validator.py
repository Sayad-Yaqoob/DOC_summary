"""Dataset validation and structured finding conversion.

Never discards duplicate-looking records and never silently drops malformed records.
Never logs sensitive finding contents in warnings or error messages.
"""

from __future__ import annotations

from collections import defaultdict

from src.data_models import (
    CORE_RECOMMENDED_COLUMNS,
    CsvReadResult,
    DuplicateGroup,
    ValidationResult,
    VulnerabilityFinding,
    is_present,
    normalize_severity,
)


def _derive_finding_uid(check_id: Optional[str], source_row_number: int, seen_uids: set[str]) -> str:
    """Create a deterministic unique identifier anchored to check_id and/or CSV row."""
    if is_present(check_id):
        candidate = f"{check_id.strip()}#row-{source_row_number}"
        # Keep clean check_id when unique, disambiguate with row number if repeated
        clean_id = check_id.strip()
        if clean_id not in seen_uids:
            seen_uids.add(clean_id)
            return clean_id
        seen_uids.add(candidate)
        return candidate
    fallback = f"row-{source_row_number}"
    seen_uids.add(fallback)
    return fallback


def validate_and_build_findings(
    csv_result: CsvReadResult,
    allow_incomplete_draft: bool = False,
) -> tuple[list[VulnerabilityFinding], ValidationResult]:
    """Validate CSV read results, build structured findings, and detect duplicates/gaps."""
    warnings: list[str] = list(csv_result.read_warnings)
    errors: list[str] = []

    if csv_result.is_empty_file:
        errors.append("Input CSV file is empty or contains no header row.")
        return [], ValidationResult(
            is_valid=False,
            missing_columns=csv_result.missing_columns,
            unexpected_columns=csv_result.unexpected_columns,
            duplicate_headers=csv_result.duplicate_headers,
            total_rows_read=0,
            accepted_records_count=0,
            rejected_records_count=0,
            empty_rows_count=0,
            warnings=warnings,
            errors=errors,
        )

    if csv_result.duplicate_headers:
        errors.append(
            "Duplicate CSV header columns detected: "
            + ", ".join(csv_result.duplicate_headers)
        )

    if csv_result.missing_columns:
        missing_core = [c for c in CORE_RECOMMENDED_COLUMNS if c in csv_result.missing_columns]
        if missing_core:
            warnings.append(
                f"Core expected column(s) absent from CSV schema: {', '.join(missing_core)}. "
                "Absent columns are distinct from empty values and will be marked as not supplied."
            )
        missing_non_core = [c for c in csv_result.missing_columns if c not in CORE_RECOMMENDED_COLUMNS]
        if missing_non_core:
            warnings.append(
                f"Optional expected column(s) absent from CSV schema: {', '.join(missing_non_core)}."
            )

    if csv_result.unexpected_columns:
        warnings.append(
            f"Unexpected additional column(s) present in CSV: {', '.join(csv_result.unexpected_columns)}."
        )

    if csv_result.empty_rows_count > 0:
        warnings.append(
            f"Detected {csv_result.empty_rows_count} completely empty CSV row(s) "
            f"(record positions: {', '.join(map(str, csv_result.empty_row_numbers[:20]))}"
            + ("..." if len(csv_result.empty_row_numbers) > 20 else "")
            + ")."
        )

    has_malformed = len(csv_result.malformed_records) > 0
    if has_malformed:
        row_refs = ", ".join(
            f"record {m.source_row_number} (line {m.csv_line_number})"
            for m in csv_result.malformed_records[:10]
        )
        msg = (
            f"Detected {len(csv_result.malformed_records)} structurally malformed CSV record(s): "
            f"{row_refs}."
        )
        if allow_incomplete_draft:
            warnings.append(msg + " Proceeding in incomplete-draft mode.")
        else:
            errors.append(
                msg + " Resolve malformed rows or enable --allow-incomplete-draft to produce a marked draft."
            )

    findings: list[VulnerabilityFinding] = []
    seen_uids: set[str] = set()

    findings_missing_name: list[int] = []
    findings_missing_severity: list[int] = []
    findings_unexpected_severity: list[int] = []
    findings_missing_location: list[int] = []
    findings_missing_description: list[int] = []
    findings_missing_solution: list[int] = []
    findings_missing_cvss: list[int] = []
    findings_missing_check_id: list[int] = []

    exact_key_groups: dict[tuple[str, str, str, str], list[VulnerabilityFinding]] = defaultdict(list)
    desc_key_groups: dict[tuple[str, str], list[VulnerabilityFinding]] = defaultdict(list)

    for rec in csv_result.records:
        rv = rec.raw_values
        sev_norm, sev_rank, sev_expected = normalize_severity(rv.get("severity"))
        check_id = rv.get("check_id")
        uid = _derive_finding_uid(check_id, rec.source_row_number, seen_uids)

        finding = VulnerabilityFinding(
            finding_uid=uid,
            source_row_number=rec.source_row_number,
            csv_line_number=rec.csv_line_number,
            check_name=rv.get("check_name"),
            severity_original=rv.get("severity"),
            location=rv.get("location"),
            location_appsource=rv.get("location_appsource"),
            affected_params=rv.get("affected_params"),
            vulnerable_lines=rv.get("vulnerable_lines"),
            injected_data=rv.get("injected_data"),
            matched_signature=rv.get("matched_signature"),
            check_id=check_id,
            ignore_id=rv.get("ignore_id"),
            track_id=rv.get("track_id"),
            description=rv.get("description"),
            solution=rv.get("solution"),
            vulnerable_code=rv.get("vulnerable_code"),
            user_notes=rv.get("user_notes"),
            severity_4step=rv.get("severity_4step"),
            cvss3_vector=rv.get("cvss3_vector"),
            cvss3_score=rv.get("cvss3_score"),
            cvss3_base_score=rv.get("cvss3_base_score"),
            cvss3_severity=rv.get("cvss3_severity"),
            ref_cwe=rv.get("ref_cwe"),
            ref_cve=rv.get("ref_cve"),
            extra_fields=rec.extra_columns,
            severity_normalized=sev_norm,  # type: ignore[arg-type]
            severity_rank=sev_rank,
            severity_is_expected=sev_expected,
        )
        findings.append(finding)

        if not is_present(finding.check_name):
            findings_missing_name.append(rec.source_row_number)
        if not is_present(finding.severity_original):
            findings_missing_severity.append(rec.source_row_number)
        elif not finding.severity_is_expected:
            findings_unexpected_severity.append(rec.source_row_number)
        if not is_present(finding.location):
            findings_missing_location.append(rec.source_row_number)
        if not finding.has_description:
            findings_missing_description.append(rec.source_row_number)
        if not finding.has_solution:
            findings_missing_solution.append(rec.source_row_number)
        if not finding.has_cvss:
            findings_missing_cvss.append(rec.source_row_number)
        if not is_present(finding.check_id):
            findings_missing_check_id.append(rec.source_row_number)

        # Duplicate-looking detection (strictly non-destructive: flag and retain all)
        norm_name = (finding.check_name or "").strip().lower()
        norm_sev = finding.severity_normalized
        norm_loc = (finding.location or "").strip().lower()
        norm_params = (finding.affected_params or "").strip().lower()
        norm_desc = " ".join((finding.description or "").split()).lower()

        if norm_name:
            exact_key_groups[(norm_name, norm_sev, norm_loc, norm_params)].append(finding)
            if norm_desc:
                desc_key_groups[(norm_name, norm_desc)].append(finding)

    duplicate_groups: list[DuplicateGroup] = []
    flagged_uid_sets: set[tuple[str, ...]] = set()

    for _, group in exact_key_groups.items():
        if len(group) > 1:
            uids = tuple(f.finding_uid for f in group)
            flagged_uid_sets.add(uids)
            duplicate_groups.append(
                DuplicateGroup(
                    match_type="identical_name_severity_location_params",
                    finding_uids=list(uids),
                    source_rows=[f.source_row_number for f in group],
                )
            )

    for _, group in desc_key_groups.items():
        if len(group) > 1:
            uids = tuple(f.finding_uid for f in group)
            if uids not in flagged_uid_sets:
                duplicate_groups.append(
                    DuplicateGroup(
                        match_type="identical_name_and_description",
                        finding_uids=list(uids),
                        source_rows=[f.source_row_number for f in group],
                    )
                )

    if findings_missing_name:
        warnings.append(f"{len(findings_missing_name)} finding(s) are missing 'check_name'.")
    if findings_missing_severity:
        warnings.append(f"{len(findings_missing_severity)} finding(s) are missing 'severity'.")
    if findings_unexpected_severity:
        warnings.append(
            f"{len(findings_unexpected_severity)} finding(s) have unexpected 'severity' values "
            "(grouped under Unknown/Unexpected and preserved)."
        )
    if findings_missing_description:
        warnings.append(f"{len(findings_missing_description)} finding(s) are missing 'description'.")
    if findings_missing_solution:
        warnings.append(f"{len(findings_missing_solution)} finding(s) are missing 'solution'.")
    if findings_missing_cvss:
        warnings.append(f"{len(findings_missing_cvss)} finding(s) are missing CVSS v3 information.")
    if duplicate_groups:
        warnings.append(
            f"Flagged {len(duplicate_groups)} potential duplicate finding group(s) for review; all findings retained."
        )

    is_valid = len(errors) == 0
    is_incomplete_draft = has_malformed and allow_incomplete_draft

    validation = ValidationResult(
        is_valid=is_valid,
        is_incomplete_draft=is_incomplete_draft,
        has_malformed_records=has_malformed,
        missing_columns=csv_result.missing_columns,
        unexpected_columns=csv_result.unexpected_columns,
        duplicate_headers=csv_result.duplicate_headers,
        total_rows_read=csv_result.total_rows_read,
        accepted_records_count=len(findings),
        rejected_records_count=len(csv_result.malformed_records),
        empty_rows_count=csv_result.empty_rows_count,
        findings_missing_name=findings_missing_name,
        findings_missing_severity=findings_missing_severity,
        findings_unexpected_severity=findings_unexpected_severity,
        findings_missing_location=findings_missing_location,
        findings_missing_description=findings_missing_description,
        findings_missing_solution=findings_missing_solution,
        findings_missing_cvss=findings_missing_cvss,
        findings_missing_check_id=findings_missing_check_id,
        duplicate_groups=duplicate_groups,
        warnings=warnings,
        errors=errors,
    )
    return findings, validation
