"""Deterministic recommendation grouping preserving exact remediation text and traceability."""

from __future__ import annotations

from collections import OrderedDict

from src.data_models import ConsolidatedRecommendation, VulnerabilityFinding
from src.text_sanitizer import clean_prose_text

MISSING_REMEDIATION_TEXT = "No remediation was supplied in the assessment input."


def map_priority(severity_normalized: str) -> tuple[str, int]:
    """Map severity tier to PKCERT remediation timeline priority."""
    mapping = {
        "Critical": ("Immediate", 1),
        "High": ("Immediate", 1),
        "Medium": ("Within 30 days", 2),
        "Low": ("Next hardening cycle", 3),
        "Unknown": ("Review required", 4),
    }
    return mapping.get(severity_normalized, ("Review required", 4))


def _canonical_solution_key(text: str) -> str:
    """Normalize only whitespace for exact-equivalence grouping."""
    return " ".join(text.split())


def build_recommendations(
    sorted_findings: list[VulnerabilityFinding],
) -> list[ConsolidatedRecommendation]:
    """Group genuinely identical remediation actions within the same priority tier.

    - Preserves original remediation wording.
    - Retains every affected endpoint and finding reference.
    - Explicitly flags findings missing remediation rather than omitting them.
    """
    groups: OrderedDict[tuple[int, str, str, bool], dict] = OrderedDict()

    for idx, finding in enumerate(sorted_findings, start=1):
        report_num = finding.report_number if finding.report_number is not None else idx
        priority_label, priority_rank = map_priority(finding.severity_normalized)
        endpoint = finding.display_location

        if finding.has_solution:
            raw_solution = clean_prose_text(finding.solution or "")
            canon_key = _canonical_solution_key(raw_solution)
            is_missing = False
        else:
            raw_solution = MISSING_REMEDIATION_TEXT
            canon_key = "__MISSING_REMEDIATION__"
            is_missing = True

        group_key = (priority_rank, priority_label, canon_key, is_missing)
        if group_key not in groups:
            groups[group_key] = {
                "priority": priority_label,
                "priority_rank": priority_rank,
                "remediation_action": raw_solution,
                "is_missing_remediation": is_missing,
                "affected_endpoints": [],
                "finding_numbers": [],
                "finding_uids": [],
            }

        entry = groups[group_key]
        entry["finding_numbers"].append(report_num)
        entry["finding_uids"].append(finding.finding_uid)
        endpoint_with_ref = f"[#{report_num}] {endpoint}"
        entry["affected_endpoints"].append(endpoint_with_ref)

    recommendations = [ConsolidatedRecommendation(**g) for g in groups.values()]
    recommendations.sort(key=lambda r: (r.priority_rank, min(r.finding_numbers)))
    return recommendations
