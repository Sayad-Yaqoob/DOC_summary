"""CLI entrypoint and end-to-end local PKCERT report generation pipeline."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Optional

# Ensure direct execution (`python src/main.py`) resolves `src.*` imports cleanly.
if __package__ is None or __package__ == "":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pydantic import BaseModel, Field

from src.ai.base_provider import AIProviderError, AIReportRequest, ProviderType
from src.ai.provider_manager import ProviderManager
from src.analyzer import analyze_findings, sort_findings
from src.chart_generator import generate_severity_chart
from src.csv_reader import read_assessment_csv
from src.data_models import (
    AnalysisStatistics,
    AssessmentMetadata,
    CompletenessReport,
    ValidationResult,
)
from src.docx_generator import generate_docx
from src.integrity_checker import (
    DocumentVerificationResult,
    verify_completeness,
    verify_generated_documents,
)
from src.pdf_generator import PdfGenerationResult, find_libreoffice_executable, generate_pdf
from src.paths import get_bundle_root, get_runtime_root, is_frozen, resolve_resource_path
from src.privacy_guard import (
    assert_local_only_compliant,
    build_privacy_disclosure_text,
    sanitize_filename_component,
)
from src.recommendation_engine import build_recommendations
from src.report_content import build_report_model
from src.validator import validate_and_build_findings


ProgressCallback = Callable[[int, str], None]


class PipelineResult(BaseModel):
    """Structured summary returned by the local report generation pipeline."""

    success: bool
    provider_used: ProviderType = "deterministic"
    generation_mode: str = "Deterministic Local-Only"
    groq_fallback_notices: list[str] = Field(default_factory=list)
    docx_path: Optional[str] = None
    pdf_result: Optional[PdfGenerationResult] = None
    validation_summary_path: Optional[str] = None
    validation: ValidationResult
    statistics: AnalysisStatistics
    completeness: Optional[CompletenessReport] = None
    document_verification: Optional[DocumentVerificationResult] = None
    error_message: Optional[str] = None


def load_settings(settings_path: str | Path) -> dict[str, Any]:
    path = Path(settings_path)
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def load_metadata(metadata_path: Optional[str | Path]) -> AssessmentMetadata:
    if metadata_path is None:
        return AssessmentMetadata()
    path = Path(metadata_path)
    if not path.is_file():
        raise FileNotFoundError(f"Metadata JSON file not found: {path.name}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Metadata JSON root must be an object.")
    return AssessmentMetadata.from_dict(data)


def resolve_logo_path(settings: dict[str, Any], project_root: Path) -> Optional[Path]:
    assets_cfg = settings.get("assets", {})
    candidates = [
        assets_cfg.get("logo_path", "assets/logo.png"),
        assets_cfg.get("fallback_logo_path", "logo.png"),
        "assets/logo.png",
        "logo.png",
    ]
    bundle_root = get_bundle_root()
    for rel in candidates:
        p = Path(rel)
        if p.is_absolute():
            if p.is_file():
                return p
            continue
        for base in (project_root, bundle_root):
            candidate = base / p
            if candidate.is_file():
                return candidate
    return None


def build_output_stem(
    metadata: AssessmentMetadata,
    csv_path: Path,
    custom_filename: Optional[str] = None,
) -> str:
    if custom_filename and custom_filename.strip():
        raw_stem = Path(custom_filename.strip()).stem
        return sanitize_filename_component(raw_stem, fallback="PKCERT_Security_Assessment_Report")
    parts = ["PKCERT_Security_Assessment_Report"]
    if metadata.target_name != "Not provided":
        parts.append(sanitize_filename_component(metadata.target_name))
    else:
        parts.append(sanitize_filename_component(csv_path.stem))
    if metadata.assessment_date != "Not provided":
        parts.append(sanitize_filename_component(metadata.assessment_date))
    return "_".join(parts)


def _resolve_unique_stem(out_dir: Path, base_stem: str) -> str:
    candidate = base_stem
    counter = 2
    while (
        (out_dir / f"{candidate}.docx").exists()
        or (out_dir / f"{candidate}.pdf").exists()
        or (out_dir / f"{candidate}_validation_summary.json").exists()
    ):
        candidate = f"{base_stem}_v{counter}"
        counter += 1
    return candidate


def _emit_progress(cb: Optional[ProgressCallback], step: int, message: str) -> None:
    if cb is not None:
        cb(step, message)


def run_pipeline(
    csv_path: str | Path,
    metadata: Optional[AssessmentMetadata] = None,
    output_dir: str | Path = "output",
    settings_path: str | Path = "config/settings.json",
    pdf_backend: Optional[str] = None,
    output_format: Optional[str] = None,
    allow_incomplete_draft: bool = False,
    overwrite: bool = False,
    output_filename: Optional[str] = None,
    collision_policy: Optional[str] = None,
    project_root: Optional[Path] = None,
    provider: Optional[ProviderType] = None,
    use_groq: bool = False,
    groq_privacy_consent: bool = False,
    groq_client_factory: Optional[Callable[..., Any]] = None,
    ollama_base_url: Optional[str] = None,
    ollama_model: Optional[str] = None,
    ollama_http_factory: Optional[Callable[..., Any]] = None,
    progress_callback: Optional[ProgressCallback] = None,
) -> PipelineResult:
    """Execute the full CSV -> validation -> analysis -> narrative -> DOCX/PDF -> integrity pipeline."""
    root = project_root or get_runtime_root()
    settings_file = resolve_resource_path(settings_path, runtime_root=root)
    settings = load_settings(settings_file)
    assert_local_only_compliant(settings)

    fmt = (output_format or "both").strip().lower()
    if fmt not in ("both", "docx", "pdf"):
        raise ValueError(f"Unsupported output format: {output_format}")
    want_docx = fmt in ("both", "docx")
    effective_pdf_backend = "none" if fmt == "docx" else pdf_backend
    if fmt == "pdf" and (effective_pdf_backend or "").lower() == "none":
        effective_pdf_backend = "reportlab"
    configured_pdf_backend = (effective_pdf_backend or settings.get("pdf", {}).get("backend", "auto")).lower()
    want_pdf = configured_pdf_backend != "none"

    meta = metadata or AssessmentMetadata()
    in_csv = Path(csv_path)

    _emit_progress(progress_callback, 1, "Reading CSV...")
    csv_result = read_assessment_csv(in_csv)

    _emit_progress(progress_callback, 2, "Validating findings...")
    findings, validation = validate_and_build_findings(
        csv_result, allow_incomplete_draft=allow_incomplete_draft
    )

    if not validation.is_valid:
        return PipelineResult(
            success=False,
            validation=validation,
            statistics=AnalysisStatistics(),
            error_message="; ".join(validation.errors),
        )

    _emit_progress(progress_callback, 3, "Processing assessment data...")
    sorted_findings = sort_findings(findings)
    stats = analyze_findings(sorted_findings)
    recommendations = build_recommendations(sorted_findings)

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = build_output_stem(meta, in_csv, custom_filename=output_filename)
    if validation.is_incomplete_draft and not stem.endswith("_INCOMPLETE_DRAFT"):
        stem = f"{stem}_INCOMPLETE_DRAFT"

    policy = (collision_policy or ("overwrite" if overwrite else "fail")).lower()
    if policy not in ("fail", "overwrite", "auto_increment"):
        raise ValueError(f"Unsupported collision policy: {policy}")

    if policy == "auto_increment":
        stem = _resolve_unique_stem(out_dir, stem)

    docx_path = out_dir / f"{stem}.docx"
    pdf_path = out_dir / f"{stem}.pdf"
    val_summary_path = out_dir / f"{stem}_validation_summary.json"

    if policy == "fail":
        check_targets = [p for p, enabled in ((docx_path, want_docx), (pdf_path, want_pdf)) if enabled]
        existing = [p.name for p in check_targets if p.exists()]
        if existing:
            return PipelineResult(
                success=False,
                validation=validation,
                statistics=stats,
                error_message=(
                    f"Output file(s) already exist ({', '.join(existing)}). "
                    "Choose a different output filename, use --overwrite, or use auto-increment."
                ),
            )

    selected_provider: ProviderType = provider or ("groq" if use_groq else "deterministic")

    _emit_progress(progress_callback, 4, "Preparing report content...")
    manager = ProviderManager(
        project_root=root,
        settings=settings,
        ollama_base_url=ollama_base_url,
        ollama_model=ollama_model,
        ollama_http_factory=ollama_http_factory,
        groq_client_factory=groq_client_factory,
    )
    ai_content = manager.generate_content(
        selected_provider,
        AIReportRequest(
            metadata=meta,
            sorted_findings=sorted_findings,
            stats=stats,
            recommendations=recommendations,
            privacy_consent_confirmed=groq_privacy_consent,
        ),
    )

    model = build_report_model(
        metadata=meta,
        sorted_findings=sorted_findings,
        stats=stats,
        recommendations=recommendations,
        validation=validation,
        settings=settings,
        ai_content=ai_content,
    )

    logo_path = resolve_logo_path(settings, root)
    report_defaults = settings.get("report_defaults", {})
    include_chart = report_defaults.get("include_severity_chart", True)
    min_chart_findings = int(report_defaults.get("min_findings_for_chart", 2))

    try:
        generated_docx: Optional[Path] = None
        with tempfile.TemporaryDirectory() as tmp_dir:
            chart_path: Optional[Path] = None
            if include_chart:
                chart_path = generate_severity_chart(
                    stats=stats,
                    output_image_path=Path(tmp_dir) / "severity_distribution.png",
                    min_findings_for_chart=min_chart_findings,
                )

            if want_docx:
                _emit_progress(progress_callback, 5, "Generating DOCX...")
                generated_docx = generate_docx(
                    model=model,
                    output_path=docx_path,
                    logo_path=logo_path,
                    chart_path=chart_path,
                )
            elif want_pdf and configured_pdf_backend in ("auto", "libreoffice"):
                _emit_progress(progress_callback, 5, "Preparing document layout...")
                generated_docx = generate_docx(
                    model=model,
                    output_path=Path(tmp_dir) / f"{stem}.docx",
                    logo_path=logo_path,
                    chart_path=chart_path,
                )
            else:
                _emit_progress(progress_callback, 5, "Preparing PDF layout...")

            # Verify model counts match expected findings
            if (
                len(model.consolidated_table_rows) != stats.total_findings
                or len(model.detailed_sections) != stats.total_findings
            ):
                raise RuntimeError("Internal report model mismatch detected during generation.")

            if want_pdf:
                _emit_progress(progress_callback, 6, "Generating PDF...")
                pdf_res = generate_pdf(
                    model=model,
                    docx_path=generated_docx or docx_path,
                    output_pdf_path=pdf_path,
                    logo_path=logo_path,
                    chart_path=chart_path,
                    pdf_settings=settings.get("pdf", {}),
                    backend_override=effective_pdf_backend,
                )
            else:
                _emit_progress(progress_callback, 6, "Skipping PDF (DOCX-only selected)...")
                lo_avail = find_libreoffice_executable(settings.get("pdf", {}).get("libreoffice_paths")) is not None
                pdf_res = PdfGenerationResult(
                    generated=False,
                    backend_used="none",
                    libreoffice_available=lo_avail,
                    message="PDF generation skipped (DOCX-only format selected).",
                )
    except PermissionError as exc:
        locked_name = Path(exc.filename).name if exc.filename else "output file"
        return PipelineResult(
            success=False,
            provider_used=ai_content.provider_used,
            generation_mode=model.generation_mode,
            validation=validation,
            statistics=stats,
            error_message=(
                f"Cannot write '{locked_name}' because it is currently open in another program "
                "(such as WPS Writer or a PDF viewer). Close the file or use Auto-increment / a new filename."
            ),
        )

    _emit_progress(progress_callback, 7, "Verifying document integrity...")
    completeness = verify_completeness(
        csv_result=csv_result,
        validation=validation,
        prepared_findings=sorted_findings,
        stats=stats,
        summary_table_findings=sorted_findings,
        detailed_analysis_findings=sorted_findings,
        recommendations=recommendations,
    )
    if not completeness.passed:
        return PipelineResult(
            success=False,
            provider_used=ai_content.provider_used,
            generation_mode=model.generation_mode,
            groq_fallback_notices=ai_content.fallback_notices,
            validation=validation,
            statistics=stats,
            completeness=completeness,
            error_message="Completeness verification failed; refusing to report success.",
        )

    saved_docx = generated_docx if want_docx else None
    doc_verification = verify_generated_documents(
        docx_path=saved_docx,
        pdf_path=pdf_res.pdf_path if (pdf_res.generated and pdf_res.pdf_path) else None,
        model=model,
        expected_findings=sorted_findings,
    )
    if not doc_verification.passed:
        return PipelineResult(
            success=False,
            provider_used=ai_content.provider_used,
            generation_mode=model.generation_mode,
            groq_fallback_notices=ai_content.fallback_notices,
            validation=validation,
            statistics=stats,
            completeness=completeness,
            document_verification=doc_verification,
            error_message="Document integrity verification failed: " + "; ".join(doc_verification.errors),
        )

    fallback_notices = ai_content.fallback_notices

    # Save privacy-safe validation & completeness summary JSON locally
    summary_payload = {
        "input_file": csv_result.file_name,
        "encoding_used": csv_result.encoding_used,
        "had_bom": csv_result.had_bom,
        "provider_used": ai_content.provider_used,
        "generation_mode": model.generation_mode,
        "output_format": fmt,
        "groq_fallback_notices": fallback_notices,
        "validation": validation.model_dump(),
        "statistics": stats.model_dump(exclude={"highest_severity_findings"}),
        "completeness": completeness.model_dump(),
        "document_verification": doc_verification.model_dump(),
        "outputs": {
            "docx": str(saved_docx) if saved_docx else None,
            "pdf_generated": pdf_res.generated,
            "pdf_backend": pdf_res.backend_used,
            "pdf_path": pdf_res.pdf_path,
            "pdf_message": pdf_res.message,
        },
    }
    val_summary_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    return PipelineResult(
        success=True,
        provider_used=ai_content.provider_used,
        generation_mode=model.generation_mode,
        groq_fallback_notices=fallback_notices,
        docx_path=str(saved_docx) if saved_docx else None,
        pdf_result=pdf_res,
        validation_summary_path=str(val_summary_path),
        validation=validation,
        statistics=stats,
        completeness=completeness,
        document_verification=doc_verification,
    )


def _prompt_interactive_metadata() -> AssessmentMetadata:
    print("\nEnter Assessment Metadata (press Enter to use default 'Not provided'):")
    prompts = [
        ("target_owner", "Target Owner", "Not provided"),
        ("target_custodian", "Target Custodian", "Not provided"),
        ("target_name", "Target Name", "Not provided"),
        ("target_type", "Target Type (e.g. Web Application)", "Not provided"),
        ("target_ip", "Target IP", "Not provided"),
        ("target_url", "Target URL", "Not provided"),
        ("assessment_type", "Assessment Type", "Not provided"),
        ("assessment_date", "Assessment Date (YYYY-MM-DD)", "Not provided"),
        ("credentials_used", "Credentials Used", "Not provided"),
        ("web_server_cdn", "Web Server / CDN", "Not provided"),
        ("languages", "Languages", "Not provided"),
        ("platform_cms", "Platform / CMS", "Not provided"),
        ("technology_footprint", "Additional Technology Footprint", "Not provided"),
        ("date_of_issuance", "Date of Issuance (YYYY-MM-DD)", "Not provided"),
        ("document_version", "Document Version", "1.0"),
        ("reference_number", "Reference No", "Not provided"),
        ("classification", "Classification", "CONFIDENTIAL"),
    ]
    collected: dict[str, str] = {}
    for key, label, default_val in prompts:
        raw = input(f"  {label} [{default_val}]: ").strip()
        collected[key] = raw if raw else default_val
    return AssessmentMetadata.from_dict(collected)


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="PKCERT Cybersecurity Assessment Report Automation System (Local-Only)"
    )
    parser.add_argument("--csv", help="Path to the expert-reviewed vulnerability CSV file.")
    parser.add_argument("--metadata", help="Path to the assessment metadata JSON file.")
    parser.add_argument("--output-dir", default="output", help="Local output directory (default: output).")
    parser.add_argument(
        "--settings",
        default="config/settings.json",
        help="Path to application settings JSON (default: config/settings.json).",
    )
    parser.add_argument(
        "--format",
        choices=["both", "docx", "pdf"],
        default="both",
        help="Output report format(s): both DOCX & PDF (default), docx only, or pdf only.",
    )
    parser.add_argument(
        "--pdf-backend",
        choices=["auto", "libreoffice", "reportlab", "none"],
        default=None,
        help="PDF generation backend (default: from settings.json).",
    )
    parser.add_argument(
        "--allow-incomplete-draft",
        action="store_true",
        help="Generate a clearly marked INCOMPLETE DRAFT when malformed CSV rows are detected.",
    )
    parser.add_argument(
        "--output-name",
        default=None,
        help="Optional custom base filename (without extension) for generated DOCX/PDF reports.",
    )
    parser.add_argument(
        "--collision-policy",
        choices=["fail", "overwrite", "auto_increment"],
        default=None,
        help="How to handle existing files with the same name (default: fail, or overwrite if --overwrite is set).",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting existing report files with the same output filename.",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Interactively prompt for CSV path and assessment metadata.",
    )
    parser.add_argument(
        "--provider",
        choices=["deterministic", "ollama", "groq"],
        default=None,
        help="AI provider mode: deterministic (no AI), ollama (local), or groq (cloud aggregate-only).",
    )
    parser.add_argument(
        "--ollama-url",
        default=None,
        help="Local Ollama base URL (loopback only, default: http://127.0.0.1:11434).",
    )
    parser.add_argument(
        "--ollama-model",
        default=None,
        help="Ollama model tag installed locally (e.g., llama3.1:8b, llama3.2, or 'auto').",
    )
    parser.add_argument(
        "--list-ollama-models",
        action="store_true",
        help="List locally installed Ollama models from the configured loopback service and exit.",
    )
    parser.add_argument(
        "--use-groq",
        action="store_true",
        help="Shortcut for --provider groq (requires GROQ_API_KEY in .env and privacy consent).",
    )
    parser.add_argument(
        "--groq-consent",
        action="store_true",
        help="Confirm privacy disclosure for transmitting scoped assessment categories to Groq.",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Launch the lightweight Tkinter desktop application.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)

    if args.gui or (is_frozen() and argv is None and len(sys.argv) <= 1):
        from src.ui import launch_ui

        launch_ui()
        return 0

    if args.list_ollama_models:
        root = get_runtime_root()
        settings = load_settings(resolve_resource_path(args.settings, runtime_root=root))
        status = ProviderManager(
            root,
            settings,
            ollama_base_url=args.ollama_url,
            ollama_model=args.ollama_model or "auto",
        ).check_provider("ollama")
        print(status.status_message)
        if status.available_models:
            print("Installed Ollama models:")
            for m in status.available_models:
                print(f"  - {m}")
        elif status.guidance:
            print(status.guidance)
        return 0 if status.available_models else 1

    csv_path = args.csv
    if args.interactive and not csv_path:
        csv_path = input("Path to vulnerability CSV file: ").strip().strip('"')
    if not csv_path:
        print("Error: --csv is required (or pass --interactive or --gui).", file=sys.stderr)
        return 2

    if args.interactive and not args.metadata:
        metadata = _prompt_interactive_metadata()
    else:
        metadata = load_metadata(args.metadata)

    selected_provider: ProviderType = args.provider or ("groq" if args.use_groq else "deterministic")
    groq_consent = bool(args.groq_consent)

    if selected_provider == "groq" and not groq_consent:
        root = get_runtime_root()
        settings = load_settings(resolve_resource_path(args.settings, runtime_root=root))
        cfg_status = ProviderManager(root, settings).check_provider("groq")
        if not cfg_status.configured:
            print(f"Groq Configuration Error: {cfg_status.status_message}", file=sys.stderr)
            return 1
        print("\n" + build_privacy_disclosure_text("groq") + "\n")
        if sys.stdin.isatty():
            ans = input("Do you explicitly consent to send these approved aggregate statistics to Groq? [y/N]: ").strip().lower()
            groq_consent = ans in ("y", "yes")
        if not groq_consent:
            print("Cancelled: Groq transmission was not confirmed.", file=sys.stderr)
            return 1

    while True:
        try:
            result = run_pipeline(
                csv_path=csv_path,
                metadata=metadata,
                output_dir=args.output_dir,
                settings_path=args.settings,
                pdf_backend=args.pdf_backend,
                output_format=args.format,
                allow_incomplete_draft=args.allow_incomplete_draft,
                overwrite=args.overwrite,
                output_filename=args.output_name,
                collision_policy=args.collision_policy,
                provider=selected_provider,
                groq_privacy_consent=groq_consent,
                ollama_base_url=args.ollama_url,
                ollama_model=args.ollama_model,
            )
            break
        except AIProviderError as exc:
            print(f"\nProvider Error ({selected_provider}): {exc}", file=sys.stderr)
            if sys.stdin.isatty():
                choice = input("Choose [r] Retry, [d] Switch to Deterministic Local-Only, or [a] Abort: ").strip().lower()
                if choice == "r":
                    continue
                if choice == "d":
                    selected_provider = "deterministic"
                    groq_consent = False
                    continue
            return 1
        except Exception as exc:
            print(f"Execution failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1

    print(f"\n=== PKCERT Report Generation Summary ({result.generation_mode}) ===")
    if result.groq_fallback_notices:
        print("Groq Validation / Fallback Notices:")
        for notice in result.groq_fallback_notices:
            print(f"  - {notice}")
    if result.validation.warnings:
        print("Validation Warnings:")
        for w in result.validation.warnings:
            print(f"  - {w}")

    if not result.success:
        print("Validation / Pipeline Errors:")
        for e in result.validation.errors:
            print(f"  - {e}")
        if result.error_message and result.error_message not in result.validation.errors:
            print(f"  - {result.error_message}")
        return 1

    comp = result.completeness
    assert comp is not None
    print("Statistics:")
    print(
        f"  Total={result.statistics.total_findings} | Critical={result.statistics.critical_count} | "
        f"High={result.statistics.high_count} | Medium={result.statistics.medium_count} | "
        f"Low={result.statistics.low_count} | Unknown={result.statistics.unknown_severity_count}"
    )
    print("Completeness Verification:")
    print(
        f"  Passed={comp.passed} | CSV Rows Read={comp.csv_records_read} | "
        f"Accepted={comp.accepted_records} | Empty Skipped={comp.empty_rows_skipped} | "
        f"Malformed={comp.rejected_malformed_records}"
    )
    print(
        f"  Summary Table={comp.findings_in_summary_table} | Detailed Analysis={comp.findings_in_detailed_analysis} | "
        f"Recommendations Accounted={comp.findings_accounted_in_recommendations}"
    )
    print("Generated Files:")
    if result.docx_path:
        print(f"  DOCX: {result.docx_path}")
    else:
        print("  DOCX: Not generated (PDF-only format selected)")
    if result.pdf_result:
        if result.pdf_result.generated:
            print(f"  PDF ({result.pdf_result.backend_used}): {result.pdf_result.pdf_path}")
        else:
            print(f"  PDF: Not generated ({result.pdf_result.message})")
    print(f"  Validation Summary: {result.validation_summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
