"""Deterministic vulnerability analysis, sorting, and statistics."""

from __future__ import annotations

from collections import Counter
import pandas as pd

from src.data_models import (
    AnalysisStatistics,
    VulnerabilityFinding,
    clean_display,
)


def sort_findings(findings: list[VulnerabilityFinding]) -> list[VulnerabilityFinding]:
    """Sort findings by severity rank (Critical..Low..Unknown) then original CSV row order.

    Returns new VulnerabilityFinding copies with sequential 1-based report_number assigned.
    Original severity and CVSS values are never altered.
    """
    ordered = sorted(findings, key=lambda f: (f.severity_rank, f.source_row_number))
    result: list[VulnerabilityFinding] = []
    for idx, finding in enumerate(ordered, start=1):
        result.append(finding.model_copy(update={"report_number": idx}))
    return result


def analyze_findings(sorted_findings: list[VulnerabilityFinding]) -> AnalysisStatistics:
    """Calculate deterministic statistics and reconcile counts using Pandas."""
    total = len(sorted_findings)
    if total == 0:
        return AnalysisStatistics(
            total_findings=0,
            reconciled=True,
        )

    df = pd.DataFrame(
        [
            {
                "severity_normalized": f.severity_normalized,
                "severity_original": f.severity_original,
                "severity_is_expected": f.severity_is_expected,
                "severity_rank": f.severity_rank,
                "has_description": f.has_description,
                "has_solution": f.has_solution,
                "has_cvss": f.has_cvss,
                "display_name": f.display_name,
            }
            for f in sorted_findings
        ]
    )

    sev_counts = df["severity_normalized"].value_counts().to_dict()
    critical_count = int(sev_counts.get("Critical", 0))
    high_count = int(sev_counts.get("High", 0))
    medium_count = int(sev_counts.get("Medium", 0))
    low_count = int(sev_counts.get("Low", 0))
    unknown_count = int(sev_counts.get("Unknown", 0))

    unknown_labels_counter: Counter[str] = Counter()
    for f in sorted_findings:
        if not f.severity_is_expected:
            label = clean_display(f.severity_original, "<Missing>")
            unknown_labels_counter[label] += 1

    missing_description_count = int((~df["has_description"]).sum())
    missing_solution_count = int((~df["has_solution"]).sum())
    missing_cvss_count = int((~df["has_cvss"]).sum())

    reconciled = (
        critical_count + high_count + medium_count + low_count + unknown_count
    ) == total

    # Identify highest severity tier present and all distinct finding names at that tier
    min_rank = int(df["severity_rank"].min())
    highest_tier_findings = [f for f in sorted_findings if f.severity_rank == min_rank]
    highest_severity_label = highest_tier_findings[0].display_severity if highest_tier_findings else None
    if highest_tier_findings and highest_tier_findings[0].severity_is_expected:
        highest_severity_label = highest_tier_findings[0].severity_normalized

    seen_names: set[str] = set()
    highest_names: list[str] = []
    for f in highest_tier_findings:
        name = f.display_name
        if name not in seen_names:
            seen_names.add(name)
            highest_names.append(name)

    return AnalysisStatistics(
        total_findings=total,
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        unknown_severity_count=unknown_count,
        unknown_severity_labels=dict(unknown_labels_counter),
        missing_description_count=missing_description_count,
        missing_solution_count=missing_solution_count,
        missing_cvss_count=missing_cvss_count,
        highest_severity_present=highest_severity_label,
        highest_severity_findings=highest_names,
        reconciled=reconciled,
    )
