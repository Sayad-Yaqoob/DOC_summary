"""Lightweight Windows Tkinter desktop interface for PKCERT report generation."""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Optional

# Ensure direct execution (`python src/ui.py`) resolves `src.*` imports cleanly.
if __package__ is None or __package__ == "":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.data_models import AssessmentMetadata
from src.groq_narrator import GroqIntegrationError, check_groq_configuration
from src.main import PipelineResult, load_metadata, load_settings, run_pipeline
from src.privacy_guard import build_privacy_disclosure_text

APP_TITLE = "PKCERT Cybersecurity Assessment Report Generator"
PKCERT_GREEN = "#1B4332"
PKCERT_GREEN_DARK = "#143326"
BG_LIGHT = "#F8FAFC"
TEXT_DARK = "#1F2937"
TEXT_MUTED = "#4B5563"

COLLISION_LABELS = {
    "Auto-increment (_v2, _v3) — Recommended": "auto_increment",
    "Overwrite existing files": "overwrite",
    "Fail if file exists": "fail",
}
COLLISION_REVERSE = {v: k for k, v in COLLISION_LABELS.items()}


def open_local_path(target_path: str | Path) -> None:
    """Open a local file or folder with the OS default handler (e.g., WPS Writer / PDF viewer)."""
    path = Path(target_path)
    if not path.exists():
        raise FileNotFoundError(f"Target path does not exist: {path.name}")
    if sys.platform.startswith("win"):
        os.startfile(str(path))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


class ReportGeneratorApp:
    """Tkinter desktop UI coordinating background worker generation and safe UI updates."""

    def __init__(
        self,
        root: tk.Tk,
        project_root: Optional[Path] = None,
        pipeline_runner: Callable[..., PipelineResult] = run_pipeline,
        path_opener: Callable[[str | Path], None] = open_local_path,
    ) -> None:
        self.root = root
        self.project_root = project_root or Path(__file__).resolve().parent.parent
        self.pipeline_runner = pipeline_runner
        self.path_opener = path_opener
        self.settings_path = self.project_root / "config" / "settings.json"

        self.event_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.worker_thread: Optional[threading.Thread] = None
        self.is_running = False
        self.last_result: Optional[PipelineResult] = None
        self.last_output_dir: Optional[Path] = None
        self._consented_for_session = False
        self._metadata_form_dirty = False

        self.csv_var = tk.StringVar()
        self.metadata_var = tk.StringVar()
        self.output_dir_var = tk.StringVar(value=str(self.project_root / "output"))
        self.output_filename_var = tk.StringVar()
        self.collision_label_var = tk.StringVar(
            value=COLLISION_REVERSE["auto_increment"]
        )
        self.pdf_enabled_var = tk.BooleanVar(value=True)
        self.use_groq_var = tk.BooleanVar(value=False)
        self.overwrite_var = tk.BooleanVar(value=False)
        self.allow_draft_var = tk.BooleanVar(value=False)
        self.api_status_var = tk.StringVar()
        self.stage_var = tk.StringVar(value="Ready (Local-Only Deterministic Mode)")

        # Interactive Assessment Metadata form variables
        defaults = AssessmentMetadata()
        self.meta_vars: dict[str, tk.StringVar] = {}
        for field_name in AssessmentMetadata.model_fields:
            default_val = getattr(defaults, field_name)
            initial = "" if default_val == "Not provided" else str(default_val)
            var = tk.StringVar(value=initial)
            var.trace_add("write", lambda *_: self._mark_metadata_dirty())
            self.meta_vars[field_name] = var

        self._build_ui()
        self.refresh_api_status()

    def _mark_metadata_dirty(self) -> None:
        self._metadata_form_dirty = True

    def _build_ui(self) -> None:
        self.root.title(APP_TITLE)
        self.root.geometry("820x720")
        self.root.minsize(740, 640)
        self.root.configure(bg=BG_LIGHT)

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TFrame", background=BG_LIGHT)
        style.configure("TLabel", background=BG_LIGHT, foreground=TEXT_DARK, font=("Segoe UI", 9))
        style.configure("Header.TLabel", background=PKCERT_GREEN, foreground="#FFFFFF", font=("Segoe UI", 12, "bold"))
        style.configure("SubHeader.TLabel", background=PKCERT_GREEN, foreground="#D1FAE5", font=("Segoe UI", 9))
        style.configure("Section.TLabelframe", background=BG_LIGHT)
        style.configure("Section.TLabelframe.Label", background=BG_LIGHT, foreground=PKCERT_GREEN, font=("Segoe UI", 9, "bold"))
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"))

        # Top Institutional Banner
        banner = tk.Frame(self.root, bg=PKCERT_GREEN, padx=16, pady=12)
        banner.pack(fill="x")
        ttk.Label(banner, text=APP_TITLE, style="Header.TLabel").pack(anchor="w")
        ttk.Label(
            banner,
            text="Local-First PKCERT Assessment Reporting • Editable DOCX (WPS Writer / Word) & Local PDF",
            style="SubHeader.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=12, pady=10)

        tab_main = ttk.Frame(notebook, padding=10)
        tab_meta = ttk.Frame(notebook, padding=10)
        notebook.add(tab_main, text="  1. Report Setup & Generate  ")
        notebook.add(tab_meta, text="  2. Assessment Metadata (Optional)  ")

        # ==================== TAB 1: SETUP & GENERATE ====================
        io_frame = ttk.LabelFrame(tab_main, text="Input, File Naming & Storage", padding=10, style="Section.TLabelframe")
        io_frame.pack(fill="x", pady=(0, 8))
        io_frame.columnconfigure(1, weight=1)

        ttk.Label(io_frame, text="Findings CSV File*:").grid(row=0, column=0, sticky="w", pady=3)
        ttk.Entry(io_frame, textvariable=self.csv_var).grid(row=0, column=1, sticky="ew", padx=8, pady=3)
        ttk.Button(io_frame, text="Browse...", command=self._browse_csv).grid(row=0, column=2, pady=3)

        ttk.Label(io_frame, text="Metadata JSON (Optional):").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(io_frame, textvariable=self.metadata_var).grid(row=1, column=1, sticky="ew", padx=8, pady=3)
        ttk.Button(io_frame, text="Browse...", command=self._browse_metadata).grid(row=1, column=2, pady=3)

        ttk.Label(io_frame, text="Output Directory*:").grid(row=2, column=0, sticky="w", pady=3)
        ttk.Entry(io_frame, textvariable=self.output_dir_var).grid(row=2, column=1, sticky="ew", padx=8, pady=3)
        ttk.Button(io_frame, text="Browse...", command=self._browse_output_dir).grid(row=2, column=2, pady=3)

        ttk.Label(io_frame, text="Custom Output Name (Optional):").grid(row=3, column=0, sticky="w", pady=3)
        ttk.Entry(io_frame, textvariable=self.output_filename_var).grid(row=3, column=1, sticky="ew", padx=8, pady=3)
        ttk.Label(io_frame, text="(blank = auto)", foreground=TEXT_MUTED).grid(row=3, column=2, sticky="w")

        ttk.Label(io_frame, text="If File Already Exists:").grid(row=4, column=0, sticky="w", pady=3)
        collision_cb = ttk.Combobox(
            io_frame,
            textvariable=self.collision_label_var,
            values=list(COLLISION_LABELS.keys()),
            state="readonly",
        )
        collision_cb.grid(row=4, column=1, sticky="ew", padx=8, pady=3)

        opt_row = ttk.Frame(io_frame)
        opt_row.grid(row=5, column=0, columnspan=3, sticky="w", pady=(6, 0))
        ttk.Checkbutton(opt_row, text="Generate local PDF (ReportLab)", variable=self.pdf_enabled_var).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(opt_row, text="Overwrite existing files", variable=self.overwrite_var).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(opt_row, text="Allow incomplete draft on malformed CSV", variable=self.allow_draft_var).pack(side="left")

        # 2. Groq Mode
        ai_frame = ttk.LabelFrame(tab_main, text="Executive Summary Mode (Groq Optional, Aggregate-Only)", padding=10, style="Section.TLabelframe")
        ai_frame.pack(fill="x", pady=(0, 8))
        ai_frame.columnconfigure(0, weight=1)

        ttk.Checkbutton(
            ai_frame,
            text="Enable Groq Executive Summary (transmits aggregate counts/categories ONLY; requires explicit consent)",
            variable=self.use_groq_var,
            command=self._on_toggle_groq,
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 6))

        status_row = ttk.Frame(ai_frame)
        status_row.grid(row=1, column=0, columnspan=2, sticky="ew")
        status_row.columnconfigure(0, weight=1)
        ttk.Label(status_row, textvariable=self.api_status_var, foreground=TEXT_MUTED, wraplength=600).grid(row=0, column=0, sticky="w")
        ttk.Button(status_row, text="Refresh API Status", command=self.refresh_api_status).grid(row=0, column=1, padx=(8, 0))

        # 3. Generation Controls & Progress
        ctrl_frame = ttk.LabelFrame(tab_main, text="Generation Status", padding=10, style="Section.TLabelframe")
        ctrl_frame.pack(fill="x", pady=(0, 8))
        ctrl_frame.columnconfigure(0, weight=1)

        self.generate_btn = ttk.Button(
            ctrl_frame,
            text="Generate Report",
            style="Accent.TButton",
            command=self.on_generate_clicked,
        )
        self.generate_btn.grid(row=0, column=0, sticky="w", pady=(0, 6))

        self.progress_bar = ttk.Progressbar(ctrl_frame, mode="determinate", maximum=7, value=0)
        self.progress_bar.grid(row=1, column=0, sticky="ew", pady=(0, 4))
        ttk.Label(ctrl_frame, textvariable=self.stage_var).grid(row=2, column=0, sticky="w")

        # 4. Completion & Deliverables Panel
        self.result_frame = ttk.LabelFrame(tab_main, text="Completion & Deliverables", padding=10, style="Section.TLabelframe")
        self.result_frame.pack(fill="both", expand=True)
        self.result_frame.columnconfigure(1, weight=1)

        self.comp_status_var = tk.StringVar(value="No report generated yet.")
        self.comp_mode_var = tk.StringVar(value="-")
        self.comp_docx_var = tk.StringVar(value="-")
        self.comp_pdf_var = tk.StringVar(value="-")
        self.comp_outdir_var = tk.StringVar(value="-")
        self.comp_integrity_var = tk.StringVar(value="-")

        rows_info = [
            ("Status:", self.comp_status_var),
            ("Generation Mode:", self.comp_mode_var),
            ("DOCX File:", self.comp_docx_var),
            ("PDF File:", self.comp_pdf_var),
            ("Output Directory:", self.comp_outdir_var),
            ("Validation / Integrity:", self.comp_integrity_var),
        ]
        for r_idx, (lbl, var) in enumerate(rows_info):
            ttk.Label(self.result_frame, text=lbl, font=("Segoe UI", 9, "bold")).grid(row=r_idx, column=0, sticky="nw", pady=2)
            ttk.Label(self.result_frame, textvariable=var, wraplength=560).grid(row=r_idx, column=1, sticky="w", padx=8, pady=2)

        btn_row = ttk.Frame(self.result_frame)
        btn_row.grid(row=len(rows_info), column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.open_docx_btn = ttk.Button(btn_row, text="Open DOCX", command=self.open_docx, state="disabled")
        self.open_docx_btn.pack(side="left", padx=(0, 8))
        self.open_pdf_btn = ttk.Button(btn_row, text="Open PDF", command=self.open_pdf, state="disabled")
        self.open_pdf_btn.pack(side="left", padx=(0, 8))
        self.open_dir_btn = ttk.Button(btn_row, text="Open Output Folder", command=self.open_output_folder, state="disabled")
        self.open_dir_btn.pack(side="left")

        # ==================== TAB 2: METADATA FORM ====================
        ttk.Label(
            tab_meta,
            text="Optional assessment metadata. Blank fields automatically render as 'Not provided' (never fabricated).",
            foreground=TEXT_MUTED,
        ).pack(anchor="w", pady=(0, 8))

        meta_grid = ttk.Frame(tab_meta)
        meta_grid.pack(fill="both", expand=True)
        meta_grid.columnconfigure(1, weight=1)
        meta_grid.columnconfigure(3, weight=1)

        meta_fields = [
            ("target_name", "Target Name"),
            ("target_type", "Target Type"),
            ("target_owner", "Target Owner"),
            ("target_custodian", "Target Custodian"),
            ("target_ip", "Target IP"),
            ("target_url", "Target URL"),
            ("assessment_type", "Assessment Type"),
            ("assessment_date", "Assessment Date"),
            ("credentials_used", "Credentials Used"),
            ("web_server_cdn", "Web Server / CDN"),
            ("languages", "Languages"),
            ("platform_cms", "Platform / CMS"),
            ("technology_footprint", "Technology Footprint"),
            ("date_of_issuance", "Date of Issuance"),
            ("document_version", "Document Version"),
            ("reference_number", "Reference No"),
            ("classification", "Classification"),
        ]
        for idx, (key, label) in enumerate(meta_fields):
            r = idx // 2
            c_base = (idx % 2) * 2
            ttk.Label(meta_grid, text=f"{label}:").grid(row=r, column=c_base, sticky="w", padx=(0, 6), pady=4)
            ttk.Entry(meta_grid, textvariable=self.meta_vars[key]).grid(row=r, column=c_base + 1, sticky="ew", padx=(0, 14), pady=4)

        meta_btns = ttk.Frame(tab_meta)
        meta_btns.pack(fill="x", pady=(12, 0))
        ttk.Button(meta_btns, text="Load Metadata from JSON...", command=self._browse_metadata).pack(side="left", padx=(0, 8))
        ttk.Button(meta_btns, text="Save Metadata as JSON...", command=self._save_metadata_json).pack(side="left", padx=(0, 8))
        ttk.Button(meta_btns, text="Reset Form", command=self._reset_metadata_form).pack(side="left")

    def _populate_metadata_form(self, meta: AssessmentMetadata) -> None:
        for field_name in AssessmentMetadata.model_fields:
            val = getattr(meta, field_name)
            self.meta_vars[field_name].set("" if val == "Not provided" else str(val))
        self._metadata_form_dirty = False

    def _collect_metadata_from_form(self) -> AssessmentMetadata:
        raw = {k: v.get().strip() for k, v in self.meta_vars.items()}
        return AssessmentMetadata.from_dict(raw)

    def _save_metadata_json(self) -> None:
        target = filedialog.asksaveasfilename(
            title="Save Assessment Metadata JSON",
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            initialdir=str(self.project_root / "config"),
        )
        if not target:
            return
        meta = self._collect_metadata_from_form()
        Path(target).write_text(json.dumps(meta.model_dump(), indent=2), encoding="utf-8")
        self.metadata_var.set(target)
        messagebox.showinfo("Metadata Saved", f"Saved assessment metadata to:\n{target}", parent=self.root)

    def _reset_metadata_form(self) -> None:
        self.metadata_var.set("")
        self._populate_metadata_form(AssessmentMetadata())

    def _browse_csv(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select Vulnerability CSV File",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if selected:
            self.csv_var.set(selected)

    def _browse_metadata(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select Assessment Metadata JSON (Optional)",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if selected:
            self.metadata_var.set(selected)
            try:
                loaded = load_metadata(selected)
                self._populate_metadata_form(loaded)
            except Exception as exc:
                messagebox.showerror("Invalid Metadata File", f"Could not load metadata JSON: {exc}", parent=self.root)

    def _browse_output_dir(self) -> None:
        selected = filedialog.askdirectory(title="Select Output Directory")
        if selected:
            self.output_dir_var.set(selected)

    def _on_toggle_groq(self) -> None:
        if not self.use_groq_var.get():
            self._consented_for_session = False
            if not self.is_running:
                self.stage_var.set("Ready (Local-Only Deterministic Mode)")
        else:
            self.refresh_api_status()
            if not self.is_running:
                self.stage_var.set("Ready (Groq Executive Summary — consent required before transmission)")

    def refresh_api_status(self) -> None:
        settings = load_settings(self.settings_path)
        status = check_groq_configuration(self.project_root, settings)
        self.api_status_var.set(f"Groq API Status: {status.status_message}")

    def _reset_completion_panel(self) -> None:
        self.last_result = None
        self.last_output_dir = None
        self.comp_status_var.set("Processing...")
        self.comp_mode_var.set("-")
        self.comp_docx_var.set("-")
        self.comp_pdf_var.set("-")
        self.comp_outdir_var.set("-")
        self.comp_integrity_var.set("-")
        self.open_docx_btn.config(state="disabled")
        self.open_pdf_btn.config(state="disabled")
        self.open_dir_btn.config(state="disabled")

    def _confirm_groq_privacy_consent(self) -> bool:
        if self._consented_for_session:
            return True
        disclosure = build_privacy_disclosure_text() + "\n\nDo you consent to transmit these approved aggregate statistics to Groq?"
        accepted = messagebox.askyesno("Groq External API Privacy Disclosure", disclosure, parent=self.root)
        if accepted:
            self._consented_for_session = True
        return bool(accepted)

    def on_generate_clicked(self) -> None:
        if self.is_running:
            return

        csv_raw = self.csv_var.get().strip()
        if not csv_raw or not Path(csv_raw).is_file():
            messagebox.showerror("Invalid Input", "Please select a valid findings CSV file.", parent=self.root)
            return

        out_raw = self.output_dir_var.get().strip()
        if not out_raw:
            messagebox.showerror("Invalid Output Directory", "Please select a valid output directory.", parent=self.root)
            return
        out_path = Path(out_raw)
        if out_path.exists() and not out_path.is_dir():
            messagebox.showerror("Invalid Output Directory", "Selected output path is a file, not a directory.", parent=self.root)
            return

        meta_raw = self.metadata_var.get().strip()
        try:
            if meta_raw and not self._metadata_form_dirty:
                metadata = load_metadata(meta_raw)
            elif self._metadata_form_dirty:
                metadata = self._collect_metadata_from_form()
            else:
                metadata = load_metadata(None)
        except Exception as exc:
            messagebox.showerror("Invalid Metadata File", f"Could not load metadata JSON: {exc}", parent=self.root)
            return

        use_groq = bool(self.use_groq_var.get())
        groq_consent = False
        if use_groq:
            settings = load_settings(self.settings_path)
            cfg_status = check_groq_configuration(self.project_root, settings)
            if not cfg_status.configured:
                use_local = messagebox.askyesno(
                    "Groq API Not Configured",
                    f"{cfg_status.status_message}\n\n"
                    "Would you like to run in Deterministic Local-Only Mode instead?\n"
                    "(Click 'No' to cancel and configure .env first.)",
                    parent=self.root,
                )
                if not use_local:
                    return
                use_groq = False
                self.use_groq_var.set(False)
            else:
                if not self._confirm_groq_privacy_consent():
                    self.stage_var.set("Cancelled: Groq privacy consent was not granted.")
                    return
                groq_consent = True

        self._start_generation_worker(
            csv_path=Path(csv_raw),
            metadata=metadata,
            output_dir=out_path,
            use_groq=use_groq,
            groq_privacy_consent=groq_consent,
        )

    def _start_generation_worker(
        self,
        csv_path: Path,
        metadata: Any,
        output_dir: Path,
        use_groq: bool,
        groq_privacy_consent: bool,
    ) -> None:
        self.is_running = True
        self.generate_btn.config(state="disabled")
        self.progress_bar["value"] = 0
        self.stage_var.set("Starting report generation...")
        self._reset_completion_panel()

        allow_draft = bool(self.allow_draft_var.get())
        overwrite = bool(self.overwrite_var.get())
        custom_name = self.output_filename_var.get().strip() or None
        selected_policy = COLLISION_LABELS.get(self.collision_label_var.get(), "auto_increment")
        effective_policy = "overwrite" if overwrite else selected_policy
        pdf_backend = "reportlab" if self.pdf_enabled_var.get() else "none"

        def _progress(step: int, msg: str) -> None:
            self.event_queue.put(("progress", (step, msg)))

        def _worker() -> None:
            try:
                result = self.pipeline_runner(
                    csv_path=csv_path,
                    metadata=metadata,
                    output_dir=output_dir,
                    settings_path=self.settings_path,
                    pdf_backend=pdf_backend,
                    allow_incomplete_draft=allow_draft,
                    overwrite=overwrite,
                    output_filename=custom_name,
                    collision_policy=effective_policy,
                    project_root=self.project_root,
                    use_groq=use_groq,
                    groq_privacy_consent=groq_privacy_consent,
                    progress_callback=_progress,
                )
                self.event_queue.put(("done", (result, output_dir)))
            except GroqIntegrationError as exc:
                self.event_queue.put(("groq_error", (str(exc), csv_path, metadata, output_dir, groq_privacy_consent)))
            except Exception as exc:
                self.event_queue.put(("error", f"{type(exc).__name__}: {exc}"))

        self.worker_thread = threading.Thread(target=_worker, daemon=True)
        self.worker_thread.start()
        self.root.after(80, self._poll_queue)

    def _poll_queue(self) -> None:
        keep_polling = True
        try:
            while True:
                kind, payload = self.event_queue.get_nowait()
                if kind == "progress":
                    step, msg = payload
                    self.progress_bar["value"] = step
                    self.stage_var.set(f"Stage {step}/7: {msg}")
                elif kind == "done":
                    result, out_dir = payload
                    keep_polling = False
                    self._handle_pipeline_done(result, out_dir)
                    break
                elif kind == "groq_error":
                    err_msg, csv_path, metadata, out_dir, consent = payload
                    keep_polling = False
                    self._handle_groq_failure(err_msg, csv_path, metadata, out_dir, consent)
                    break
                elif kind == "error":
                    keep_polling = False
                    self._handle_fatal_error(payload)
                    break
        except queue.Empty:
            pass

        if keep_polling and self.is_running:
            self.root.after(80, self._poll_queue)

    def _handle_groq_failure(
        self,
        err_msg: str,
        csv_path: Path,
        metadata: Any,
        out_dir: Path,
        consent: bool,
    ) -> None:
        self.is_running = False
        self.generate_btn.config(state="normal")
        self.progress_bar["value"] = 0
        self.stage_var.set("Groq request failed — waiting for user decision.")

        choice = self._ask_groq_recovery_dialog(err_msg)
        if choice == "retry":
            self._start_generation_worker(csv_path, metadata, out_dir, use_groq=True, groq_privacy_consent=consent)
        elif choice == "local":
            self.use_groq_var.set(False)
            self._start_generation_worker(csv_path, metadata, out_dir, use_groq=False, groq_privacy_consent=False)
        else:
            self.comp_status_var.set("Cancelled after Groq error (no report generated).")
            self.stage_var.set("Cancelled.")

    def _ask_groq_recovery_dialog(self, err_msg: str) -> str:
        """Ask user explicitly whether to Retry Groq, Continue Local-Only, or Cancel."""
        dialog = tk.Toplevel(self.root)
        dialog.title("Groq Unavailable")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        result_choice = {"value": "cancel"}

        frame = ttk.Frame(dialog, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text="Groq LLM generation could not be completed:",
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w")
        ttk.Label(frame, text=err_msg, wraplength=440, foreground="#991B1B").pack(anchor="w", pady=(6, 12))
        ttk.Label(
            frame,
            text="How would you like to proceed? (The application never switches modes silently.)",
            wraplength=440,
        ).pack(anchor="w", pady=(0, 12))

        btns = ttk.Frame(frame)
        btns.pack(fill="x")

        def _pick(val: str) -> None:
            result_choice["value"] = val
            dialog.destroy()

        ttk.Button(btns, text="Retry Groq", command=lambda: _pick("retry")).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Continue Local-Only", command=lambda: _pick("local")).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Cancel", command=lambda: _pick("cancel")).pack(side="right")

        dialog.wait_window()
        return result_choice["value"]

    def _handle_fatal_error(self, message: str) -> None:
        self.is_running = False
        self.generate_btn.config(state="normal")
        self.progress_bar["value"] = 0
        self.stage_var.set("Generation failed.")
        self.comp_status_var.set(f"Failed: {message}")
        messagebox.showerror("Report Generation Failed", message, parent=self.root)

    def _handle_pipeline_done(self, result: PipelineResult, out_dir: Path) -> None:
        self.is_running = False
        self.generate_btn.config(state="normal")

        if not result.success or not result.completeness or not result.completeness.passed:
            self.progress_bar["value"] = 0
            err = result.error_message or "; ".join(result.validation.errors) or "Validation or integrity verification failed."
            self.stage_var.set("Validation / Integrity failed.")
            self.comp_status_var.set(f"Not completed: {err}")
            messagebox.showerror("Validation / Integrity Failure", err, parent=self.root)
            return

        self.progress_bar["value"] = 7
        self.stage_var.set("Completed and verified.")
        self.last_result = result
        self.last_output_dir = Path(result.docx_path).parent if result.docx_path else out_dir

        docx_name = Path(result.docx_path).name if result.docx_path else "-"
        pdf_name = (
            Path(result.pdf_result.pdf_path).name
            if (result.pdf_result and result.pdf_result.generated and result.pdf_result.pdf_path)
            else "Not generated"
        )

        comp = result.completeness
        integrity_txt = (
            f"PASSED — {comp.findings_in_summary_table}/{comp.accepted_records} findings reconciled"
        )
        if result.groq_fallback_notices:
            integrity_txt += f" ({len(result.groq_fallback_notices)} Groq fallback notice(s))"

        self.comp_status_var.set("Report generation completed.")
        self.comp_mode_var.set(result.generation_mode)
        self.comp_docx_var.set(docx_name)
        self.comp_pdf_var.set(pdf_name)
        self.comp_outdir_var.set(str(self.last_output_dir))
        self.comp_integrity_var.set(integrity_txt)

        if result.docx_path and Path(result.docx_path).is_file():
            self.open_docx_btn.config(state="normal")
        if result.pdf_result and result.pdf_result.generated and result.pdf_result.pdf_path and Path(result.pdf_result.pdf_path).is_file():
            self.open_pdf_btn.config(state="normal")
        if self.last_output_dir and self.last_output_dir.is_dir():
            self.open_dir_btn.config(state="normal")

    def open_docx(self) -> None:
        if self.last_result and self.last_result.docx_path:
            self.path_opener(self.last_result.docx_path)

    def open_pdf(self) -> None:
        if self.last_result and self.last_result.pdf_result and self.last_result.pdf_result.pdf_path:
            self.path_opener(self.last_result.pdf_result.pdf_path)

    def open_output_folder(self) -> None:
        if self.last_output_dir:
            self.path_opener(self.last_output_dir)


def launch_ui() -> None:
    """Launch the PKCERT Tkinter desktop application."""
    root = tk.Tk()
    ReportGeneratorApp(root)
    root.mainloop()


if __name__ == "__main__":
    launch_ui()
