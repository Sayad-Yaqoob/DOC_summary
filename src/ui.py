"""Lightweight 4-stage Windows Tkinter desktop interface for PKCERT report generation."""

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

from src.ai.base_provider import AIProviderError, ProviderStatus, ProviderType
from src.ai.privacy_policy import build_privacy_disclosure_text
from src.ai.provider_manager import ProviderManager
from src.data_models import AssessmentMetadata
from src.main import PipelineResult, load_metadata, load_settings, run_pipeline
from src.paths import get_runtime_root, resolve_resource_path

DEFAULT_OLLAMA_MODEL_CHOICES: tuple[str, ...] = (
    "auto",
    "llama3.1:8b",
    "llama3.2",
    "llama3.1",
    "qwen2.5:7b",
    "mistral",
)

APP_TITLE = "PKCERT Cybersecurity Assessment Report Generator"
PKCERT_GREEN = "#1B4332"
BG_LIGHT = "#F8FAFC"
TEXT_DARK = "#1F2937"
TEXT_MUTED = "#4B5563"

COLLISION_LABELS = {
    "Auto-increment (_v2, _v3) — Recommended": "auto_increment",
    "Overwrite existing files": "overwrite",
    "Fail if file exists": "fail",
}
COLLISION_REVERSE = {v: k for k, v in COLLISION_LABELS.items()}

PROVIDER_DESCRIPTIONS: dict[ProviderType, str] = {
    "deterministic": (
        "Deterministic Python (No AI): Entire report generated locally using predefined rules and templates. "
        "Zero network calls."
    ),
    "ollama": (
        "Ollama (Local AI): Local AI inference via loopback service (127.0.0.1). Assessment content stays "
        "on this machine; requires running Ollama and an installed model."
    ),
    "groq": (
        "Groq (Cloud AI): Hosted AI for Executive Summary only. Requires API key and explicit consent; "
        "transmits ONLY aggregate counts and generic category counts."
    ),
}


class _Tooltip:
    """Lightweight hover tooltip for Tkinter widgets."""

    def __init__(self, widget: tk.Widget, text: str) -> None:
        self.widget = widget
        self.text = text
        self._tip_win: Optional[tk.Toplevel] = None
        widget.bind("<Enter>", self._show)
        widget.bind("<Leave>", self._hide)

    def _show(self, _event=None) -> None:
        if self._tip_win is not None:
            return
        x = self.widget.winfo_rootx() + 18
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 4
        win = tk.Toplevel(self.widget)
        win.wm_overrideredirect(True)
        win.wm_geometry(f"+{x}+{y}")
        lbl = tk.Label(
            win,
            text=self.text,
            background="#1F2937",
            foreground="#F9FAFB",
            relief="solid",
            borderwidth=1,
            padx=8,
            pady=4,
            wraplength=320,
            justify="left",
            font=("Segoe UI", 8),
        )
        lbl.pack()
        self._tip_win = win

    def _hide(self, _event=None) -> None:
        if self._tip_win is not None:
            self._tip_win.destroy()
            self._tip_win = None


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
    """4-Stage Tkinter desktop UI coordinating background worker generation and safe UI updates."""

    def __init__(
        self,
        root: tk.Tk,
        project_root: Optional[Path] = None,
        pipeline_runner: Callable[..., PipelineResult] = run_pipeline,
        path_opener: Callable[[str | Path], None] = open_local_path,
        provider_checker: Optional[Callable[..., ProviderStatus]] = None,
    ) -> None:
        self.root = root
        self.project_root = project_root or get_runtime_root()
        self.pipeline_runner = pipeline_runner
        self.path_opener = path_opener
        self.provider_checker = provider_checker
        self.settings_path = resolve_resource_path("config/settings.json", runtime_root=self.project_root)

        self.event_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.model_refresh_queue: queue.Queue[list[str]] = queue.Queue()
        self.worker_thread: Optional[threading.Thread] = None
        self.is_running = False
        self.last_result: Optional[PipelineResult] = None
        self.last_output_dir: Optional[Path] = None
        self._metadata_form_dirty = False
        self._syncing_provider = False

        settings = load_settings(self.settings_path)
        ollama_cfg = settings.get("ai", {}).get("ollama", {})

        # Stage 1 vars
        self.csv_var = tk.StringVar()
        self.metadata_var = tk.StringVar()
        self.output_dir_var = tk.StringVar(value=str(self.project_root / "output"))
        self.input_feedback_var = tk.StringVar(
            value="Select a vulnerability CSV file (UTF-8 / BOM / cp1252, 22-column PKCERT schema)."
        )

        # Stage 2 vars (provider_var + backward-compatible use_groq_var kept in sync)
        self.provider_var = tk.StringVar(value="deterministic")
        self.use_groq_var = tk.BooleanVar(value=False)
        self.ollama_url_var = tk.StringVar(value=str(ollama_cfg.get("base_url", "http://127.0.0.1:11434")))
        self.ollama_model_var = tk.StringVar(value=str(ollama_cfg.get("model", "auto")))
        self.ollama_model_choices: list[str] = list(DEFAULT_OLLAMA_MODEL_CHOICES)
        if self.ollama_model_var.get().strip() and self.ollama_model_var.get().strip() not in self.ollama_model_choices:
            self.ollama_model_choices.insert(1, self.ollama_model_var.get().strip())
        self.provider_desc_var = tk.StringVar(value=PROVIDER_DESCRIPTIONS["deterministic"])
        self.api_status_var = tk.StringVar()

        # Stage 3 vars
        self.output_filename_var = tk.StringVar()
        self.collision_label_var = tk.StringVar(value=COLLISION_REVERSE["auto_increment"])
        self.docx_enabled_var = tk.BooleanVar(value=True)
        self.pdf_enabled_var = tk.BooleanVar(value=True)
        self.overwrite_var = tk.BooleanVar(value=False)
        self.allow_draft_var = tk.BooleanVar(value=False)

        # Stage 4 vars
        self.stage_var = tk.StringVar(value="Ready — Select CSV input and AI mode to begin.")
        self.comp_status_var = tk.StringVar(value="No report generated yet.")
        self.comp_provider_var = tk.StringVar(value="-")
        self.comp_count_var = tk.StringVar(value="-")
        self.comp_docx_var = tk.StringVar(value="-")
        self.comp_pdf_var = tk.StringVar(value="-")
        self.comp_outdir_var = tk.StringVar(value="-")
        self.comp_integrity_var = tk.StringVar(value="-")
        # Alias preserved for existing UI assertions
        self.comp_mode_var = self.comp_provider_var

        # Interactive Assessment Metadata form variables
        defaults = AssessmentMetadata()
        self.meta_vars: dict[str, tk.StringVar] = {}
        for field_name in AssessmentMetadata.model_fields:
            default_val = getattr(defaults, field_name)
            initial = "" if default_val == "Not provided" else str(default_val)
            var = tk.StringVar(value=initial)
            var.trace_add("write", lambda *_: self._mark_metadata_dirty())
            self.meta_vars[field_name] = var

        self.csv_var.trace_add("write", lambda *_: self._update_input_feedback())
        self.use_groq_var.trace_add("write", lambda *_: self._sync_from_use_groq())
        self.provider_var.trace_add("write", lambda *_: self._sync_from_provider())

        self._build_ui()
        self.refresh_api_status()

    def _mark_metadata_dirty(self) -> None:
        self._metadata_form_dirty = True

    def _sync_from_use_groq(self) -> None:
        if self._syncing_provider:
            return
        self._syncing_provider = True
        try:
            if self.use_groq_var.get():
                self.provider_var.set("groq")
            elif self.provider_var.get() == "groq":
                self.provider_var.set("deterministic")
            self._on_provider_changed()
        finally:
            self._syncing_provider = False

    def _sync_from_provider(self) -> None:
        if self._syncing_provider:
            return
        self._syncing_provider = True
        try:
            self.use_groq_var.set(self.provider_var.get() == "groq")
            self._on_provider_changed()
        finally:
            self._syncing_provider = False

    def _update_input_feedback(self) -> None:
        raw = self.csv_var.get().strip()
        if not raw:
            self.input_feedback_var.set(
                "Select a vulnerability CSV file (UTF-8 / BOM / cp1252, 22-column PKCERT schema)."
            )
            return
        p = Path(raw)
        if p.is_file():
            size_kb = max(1, p.stat().st_size // 1024)
            self.input_feedback_var.set(f"Valid CSV file selected: {p.name} ({size_kb} KB)")
        else:
            self.input_feedback_var.set("CSV file not found at specified path — check selection.")

    def _build_ui(self) -> None:
        self.root.title(APP_TITLE)
        self.root.geometry("880x780")
        self.root.minsize(780, 680)
        self.root.configure(bg=BG_LIGHT)
        try:
            logo_file = resolve_resource_path("assets/logo.png", runtime_root=self.project_root)
            if not logo_file.is_file():
                logo_file = resolve_resource_path("logo.png", runtime_root=self.project_root)
            if logo_file.is_file():
                self._icon_image = tk.PhotoImage(file=str(logo_file))
                self.root.iconphoto(True, self._icon_image)
        except Exception:
            pass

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

        banner = tk.Frame(self.root, bg=PKCERT_GREEN, padx=16, pady=10)
        banner.pack(fill="x")
        ttk.Label(banner, text=APP_TITLE, style="Header.TLabel").pack(anchor="w")
        ttk.Label(
            banner,
            text="4-Stage Workflow • Local Ollama / Aggregate-Only Groq / Deterministic Python • WPS-Compatible DOCX & Local PDF",
            style="SubHeader.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=10, pady=8)

        tab_main = ttk.Frame(notebook, padding=8)
        tab_meta = ttk.Frame(notebook, padding=10)
        tab_adv = ttk.Frame(notebook, padding=10)
        notebook.add(tab_main, text="  Report Generator  ")
        notebook.add(tab_meta, text="  Assessment Metadata (Optional)  ")
        notebook.add(tab_adv, text="  Advanced & Ollama Settings  ")

        # ==================== STAGE 1: ASSESSMENT INPUT ====================
        s1 = ttk.LabelFrame(tab_main, text="Stage 1: Assessment Input", padding=8, style="Section.TLabelframe")
        s1.pack(fill="x", pady=(0, 6))
        s1.columnconfigure(1, weight=1)

        ttk.Label(s1, text="Findings CSV File*:").grid(row=0, column=0, sticky="w", pady=2)
        csv_entry = ttk.Entry(s1, textvariable=self.csv_var)
        csv_entry.grid(row=0, column=1, sticky="ew", padx=8, pady=2)
        csv_btn = ttk.Button(s1, text="Browse...", command=self._browse_csv)
        csv_btn.grid(row=0, column=2, pady=2)
        _Tooltip(csv_btn, "Select the expert-reviewed vulnerability assessment CSV file (22-column PKCERT format).")

        ttk.Label(s1, text="Metadata JSON (Optional):").grid(row=1, column=0, sticky="w", pady=2)
        ttk.Entry(s1, textvariable=self.metadata_var).grid(row=1, column=1, sticky="ew", padx=8, pady=2)
        meta_btn = ttk.Button(s1, text="Browse...", command=self._browse_metadata)
        meta_btn.grid(row=1, column=2, pady=2)
        _Tooltip(meta_btn, "Optional JSON file with target owner, URL, date, and reference number. Or edit fields directly in the Metadata tab.")

        ttk.Label(s1, text="Output Directory*:").grid(row=2, column=0, sticky="w", pady=2)
        ttk.Entry(s1, textvariable=self.output_dir_var).grid(row=2, column=1, sticky="ew", padx=8, pady=2)
        out_btn = ttk.Button(s1, text="Browse...", command=self._browse_output_dir)
        out_btn.grid(row=2, column=2, pady=2)
        _Tooltip(out_btn, "Local folder where generated DOCX, PDF, and validation summary files will be saved.")

        ttk.Label(s1, textvariable=self.input_feedback_var, foreground=TEXT_MUTED).grid(
            row=3, column=0, columnspan=3, sticky="w", pady=(3, 0)
        )

        # ==================== STAGE 2: AI PROVIDER ====================
        s2 = ttk.LabelFrame(tab_main, text="Stage 2: AI Provider", padding=8, style="Section.TLabelframe")
        s2.pack(fill="x", pady=(0, 6))
        s2.columnconfigure(0, weight=1)

        radio_row = ttk.Frame(s2)
        radio_row.grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 4))

        rb_det = ttk.Radiobutton(
            radio_row,
            text="Deterministic Python (No AI)",
            value="deterministic",
            variable=self.provider_var,
        )
        rb_det.pack(side="left", padx=(0, 14))
        _Tooltip(rb_det, "No AI model or network access. Entire report built deterministically in Python.")

        rb_oll = ttk.Radiobutton(
            radio_row,
            text="Ollama (Local AI)",
            value="ollama",
            variable=self.provider_var,
        )
        rb_oll.pack(side="left", padx=(0, 14))
        _Tooltip(rb_oll, "Local AI inference via loopback Ollama service (127.0.0.1). Assessment data never leaves your PC.")

        rb_grq = ttk.Radiobutton(
            radio_row,
            text="Groq (Cloud AI — Aggregate Only)",
            value="groq",
            variable=self.provider_var,
        )
        rb_grq.pack(side="left")
        _Tooltip(rb_grq, "Cloud AI for Executive Summary only. Sends ONLY aggregate counts/percentages & generic category counts after explicit consent.")

        ttk.Label(s2, textvariable=self.provider_desc_var, foreground=TEXT_DARK, wraplength=790).grid(
            row=1, column=0, columnspan=2, sticky="w", pady=(0, 4)
        )

        ollama_row = ttk.Frame(s2)
        ollama_row.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        ttk.Label(ollama_row, text="Ollama Model:").pack(side="left", padx=(0, 6))
        self.ollama_model_combo = ttk.Combobox(
            ollama_row,
            textvariable=self.ollama_model_var,
            values=self.ollama_model_choices,
            width=26,
        )
        self.ollama_model_combo.pack(side="left", padx=(0, 8))
        _Tooltip(
            self.ollama_model_combo,
            "Select 'auto' to pick an installed local model, choose a tag (e.g. llama3.1:8b), or type any installed Ollama tag.",
        )
        self.refresh_models_btn = ttk.Button(
            ollama_row,
            text="Refresh Models",
            command=self.on_refresh_ollama_models_clicked,
        )
        self.refresh_models_btn.pack(side="left")
        _Tooltip(self.refresh_models_btn, "Query local Ollama (/api/tags) and populate installed models.")

        status_row = ttk.Frame(s2)
        status_row.grid(row=3, column=0, columnspan=2, sticky="ew")
        status_row.columnconfigure(0, weight=1)
        ttk.Label(status_row, textvariable=self.api_status_var, foreground=TEXT_MUTED, wraplength=640).grid(row=0, column=0, sticky="w")
        test_btn = ttk.Button(status_row, text="Test Connection", command=self.on_test_connection_clicked)
        test_btn.grid(row=0, column=1, padx=(8, 0))
        _Tooltip(test_btn, "Check availability and configured model for the selected provider without sending assessment data.")

        # ==================== STAGE 3: REPORT CONFIGURATION ====================
        s3 = ttk.LabelFrame(tab_main, text="Stage 3: Report Configuration", padding=8, style="Section.TLabelframe")
        s3.pack(fill="x", pady=(0, 6))
        s3.columnconfigure(1, weight=1)
        s3.columnconfigure(3, weight=1)

        ttk.Label(s3, text="Custom Output Name:").grid(row=0, column=0, sticky="w", pady=2)
        name_entry = ttk.Entry(s3, textvariable=self.output_filename_var)
        name_entry.grid(row=0, column=1, sticky="ew", padx=8, pady=2)
        _Tooltip(name_entry, "Optional custom filename (without .docx/.pdf). Leave blank for automatic PKCERT naming.")

        ttk.Label(s3, text="If Exists:").grid(row=0, column=2, sticky="w", pady=2)
        collision_cb = ttk.Combobox(
            s3,
            textvariable=self.collision_label_var,
            values=list(COLLISION_LABELS.keys()),
            state="readonly",
            width=34,
        )
        collision_cb.grid(row=0, column=3, sticky="ew", padx=(8, 0), pady=2)

        fmt_row = ttk.Frame(s3)
        fmt_row.grid(row=1, column=0, columnspan=4, sticky="w", pady=(4, 0))
        ttk.Label(fmt_row, text="Output Formats:").pack(side="left", padx=(0, 8))
        ttk.Checkbutton(fmt_row, text="Editable DOCX (Word / WPS)", variable=self.docx_enabled_var).pack(side="left", padx=(0, 14))
        ttk.Checkbutton(fmt_row, text="Local PDF (ReportLab)", variable=self.pdf_enabled_var).pack(side="left", padx=(0, 16))
        ttk.Checkbutton(fmt_row, text="Overwrite existing files", variable=self.overwrite_var).pack(side="left")

        # ==================== STAGE 4: GENERATION AND RESULTS ====================
        s4 = ttk.LabelFrame(tab_main, text="Stage 4: Generation and Results", padding=8, style="Section.TLabelframe")
        s4.pack(fill="both", expand=True)
        s4.columnconfigure(1, weight=1)

        top_ctrl = ttk.Frame(s4)
        top_ctrl.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        top_ctrl.columnconfigure(1, weight=1)

        self.generate_btn = ttk.Button(
            top_ctrl,
            text="Generate Report",
            style="Accent.TButton",
            command=self.on_generate_clicked,
        )
        self.generate_btn.grid(row=0, column=0, sticky="w", padx=(0, 12))

        self.progress_bar = ttk.Progressbar(top_ctrl, mode="determinate", maximum=7, value=0)
        self.progress_bar.grid(row=0, column=1, sticky="ew")

        ttk.Label(s4, textvariable=self.stage_var).grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 6))

        rows_info = [
            ("Status:", self.comp_status_var),
            ("Selected Provider / Mode:", self.comp_provider_var),
            ("Finding Count:", self.comp_count_var),
            ("DOCX File:", self.comp_docx_var),
            ("PDF File:", self.comp_pdf_var),
            ("Output Directory:", self.comp_outdir_var),
            ("Validation / Integrity:", self.comp_integrity_var),
        ]
        for r_idx, (lbl, var) in enumerate(rows_info, start=2):
            ttk.Label(s4, text=lbl, font=("Segoe UI", 9, "bold")).grid(row=r_idx, column=0, sticky="nw", pady=1)
            ttk.Label(s4, textvariable=var, wraplength=600).grid(row=r_idx, column=1, sticky="w", padx=8, pady=1)

        btn_row = ttk.Frame(s4)
        btn_row.grid(row=len(rows_info) + 2, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self.open_docx_btn = ttk.Button(btn_row, text="Open DOCX", command=self.open_docx, state="disabled")
        self.open_docx_btn.pack(side="left", padx=(0, 8))
        self.open_pdf_btn = ttk.Button(btn_row, text="Open PDF", command=self.open_pdf, state="disabled")
        self.open_pdf_btn.pack(side="left", padx=(0, 8))
        self.open_dir_btn = ttk.Button(btn_row, text="Open Output Folder", command=self.open_output_folder, state="disabled")
        self.open_dir_btn.pack(side="left")

        # ==================== TAB 2: METADATA FORM ====================
        ttk.Label(
            tab_meta,
            text="Optional assessment metadata. Blank fields render as 'Not provided' (never fabricated).",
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

        # ==================== TAB 3: ADVANCED & OLLAMA SETTINGS ====================
        adv_ollama = ttk.LabelFrame(tab_adv, text="Local Ollama Configuration (Loopback Only)", padding=10, style="Section.TLabelframe")
        adv_ollama.pack(fill="x", pady=(0, 10))
        adv_ollama.columnconfigure(1, weight=1)

        ttk.Label(adv_ollama, text="Ollama Base URL:").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(adv_ollama, textvariable=self.ollama_url_var).grid(row=0, column=1, sticky="ew", padx=8, pady=4)
        ttk.Label(adv_ollama, text="Ollama Model Tag:").grid(row=1, column=0, sticky="w", pady=4)
        self.adv_ollama_model_combo = ttk.Combobox(
            adv_ollama,
            textvariable=self.ollama_model_var,
            values=self.ollama_model_choices,
        )
        self.adv_ollama_model_combo.grid(row=1, column=1, sticky="ew", padx=8, pady=4)
        ttk.Label(
            adv_ollama,
            text="Remote Ollama hosts are blocked by default. Ensure `ollama serve` is running locally and select 'auto' or an installed model tag (e.g., llama3.1:8b, llama3.2).",
            foreground=TEXT_MUTED,
            wraplength=760,
        ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(4, 0))

        adv_csv = ttk.LabelFrame(tab_adv, text="CSV Handling Options", padding=10, style="Section.TLabelframe")
        adv_csv.pack(fill="x")
        ttk.Checkbutton(
            adv_csv,
            text="Allow generating a clearly marked INCOMPLETE DRAFT when malformed CSV rows are detected",
            variable=self.allow_draft_var,
        ).pack(anchor="w")

    def _selected_provider(self) -> ProviderType:
        val = self.provider_var.get()
        if val in ("deterministic", "ollama", "groq"):
            return val  # type: ignore[return-value]
        return "deterministic"

    def _update_ollama_model_choices(self, installed_models: list[str]) -> None:
        merged: list[str] = ["auto"]
        for m in installed_models:
            if m and m not in merged:
                merged.append(m)
        for preset in DEFAULT_OLLAMA_MODEL_CHOICES:
            if preset not in merged:
                merged.append(preset)
        self.ollama_model_choices = merged
        if hasattr(self, "ollama_model_combo"):
            self.ollama_model_combo["values"] = merged
        if hasattr(self, "adv_ollama_model_combo"):
            self.adv_ollama_model_combo["values"] = merged

    def _on_provider_changed(self) -> None:
        provider = self._selected_provider()
        self.provider_desc_var.set(PROVIDER_DESCRIPTIONS[provider])
        if hasattr(self, "ollama_model_combo"):
            state = "normal" if provider == "ollama" else "disabled"
            self.ollama_model_combo.config(state=state)
        if hasattr(self, "refresh_models_btn"):
            self.refresh_models_btn.config(state="normal" if provider == "ollama" else "disabled")
        self.refresh_api_status()
        if provider == "ollama" and self.provider_checker is None:
            self._refresh_ollama_models_async()
        if not self.is_running:
            if provider == "deterministic":
                self.stage_var.set("Ready (Deterministic Python — zero AI, zero network calls)")
            elif provider == "ollama":
                self.stage_var.set("Ready (Ollama Local AI — select model or 'auto', then click 'Test Connection')")
            else:
                self.stage_var.set("Ready (Groq Cloud AI — aggregate-only Executive Summary; consent required)")

    def _refresh_ollama_models_async(self) -> None:
        url = self.ollama_url_var.get().strip() or None

        def _worker() -> None:
            try:
                settings = load_settings(self.settings_path)
                mgr = ProviderManager(
                    project_root=self.project_root,
                    settings=settings,
                    ollama_base_url=url,
                    ollama_model="auto",
                )
                st = mgr.check_provider("ollama")
                self.model_refresh_queue.put(list(st.available_models))
            except Exception:
                self.model_refresh_queue.put([])

        threading.Thread(target=_worker, daemon=True).start()
        self.root.after(100, self._poll_model_refresh)

    def _poll_model_refresh(self) -> None:
        try:
            models = self.model_refresh_queue.get_nowait()
        except queue.Empty:
            self.root.after(100, self._poll_model_refresh)
            return
        if models:
            self._update_ollama_model_choices(models)
            if self._selected_provider() == "ollama":
                self.api_status_var.set(
                    f"Ollama Local Models Detected: {', '.join(models)} (active selection: {self.ollama_model_var.get().strip() or 'auto'})"
                )

    def on_refresh_ollama_models_clicked(self) -> None:
        if self.is_running:
            return
        self.api_status_var.set("Querying local Ollama for installed models...")
        url = self.ollama_url_var.get().strip() or None
        mdl = self.ollama_model_var.get().strip() or "auto"

        def _worker() -> None:
            try:
                settings = load_settings(self.settings_path)
                if self.provider_checker is not None:
                    st = self.provider_checker(
                        "ollama",
                        project_root=self.project_root,
                        settings=settings,
                        ollama_base_url=url,
                        ollama_model=mdl,
                    )
                else:
                    mgr = ProviderManager(
                        project_root=self.project_root,
                        settings=settings,
                        ollama_base_url=url,
                        ollama_model=mdl,
                    )
                    st = mgr.check_provider("ollama")
                self.event_queue.put(("models_list", st))
            except Exception as exc:
                self.event_queue.put(("conn_err", f"{type(exc).__name__}: {exc}"))

        threading.Thread(target=_worker, daemon=True).start()
        self.root.after(80, self._poll_conn_test)

    def _check_provider_sync(self, provider: ProviderType) -> ProviderStatus:
        settings = load_settings(self.settings_path)
        if self.provider_checker is not None:
            return self.provider_checker(
                provider,
                project_root=self.project_root,
                settings=settings,
                ollama_base_url=self.ollama_url_var.get().strip() or None,
                ollama_model=self.ollama_model_var.get().strip() or None,
            )
        mgr = ProviderManager(
            project_root=self.project_root,
            settings=settings,
            ollama_base_url=self.ollama_url_var.get().strip() or None,
            ollama_model=self.ollama_model_var.get().strip() or None,
        )
        return mgr.check_provider(provider)

    def refresh_api_status(self) -> None:
        """Non-blocking status check for deterministic/groq, safe local summary for ollama."""
        provider = self._selected_provider()
        if hasattr(self, "ollama_model_combo"):
            self.ollama_model_combo.config(state="normal" if provider == "ollama" else "disabled")
        if hasattr(self, "refresh_models_btn"):
            self.refresh_models_btn.config(state="normal" if provider == "ollama" else "disabled")
        if provider == "ollama":
            url = self.ollama_url_var.get().strip() or "http://127.0.0.1:11434"
            mdl = self.ollama_model_var.get().strip() or "auto"
            mdl_note = "auto (picks installed local model)" if mdl.lower() == "auto" else mdl
            self.api_status_var.set(
                f"Ollama Config: {url} | Model: {mdl_note} (click 'Refresh Models' or 'Test Connection')"
            )
            return
        status = self._check_provider_sync(provider)
        prefix = "Provider Status" if provider == "deterministic" else "Groq API Status"
        self.api_status_var.set(f"{prefix}: {status.status_message}")

    def on_test_connection_clicked(self) -> None:
        if self.is_running:
            return
        provider = self._selected_provider()
        url = self.ollama_url_var.get().strip() or None
        mdl = self.ollama_model_var.get().strip() or None
        self.api_status_var.set(f"Testing {provider} connection...")

        def _check_worker() -> None:
            try:
                settings = load_settings(self.settings_path)
                if self.provider_checker is not None:
                    st = self.provider_checker(
                        provider,
                        project_root=self.project_root,
                        settings=settings,
                        ollama_base_url=url,
                        ollama_model=mdl,
                    )
                else:
                    mgr = ProviderManager(
                        project_root=self.project_root,
                        settings=settings,
                        ollama_base_url=url,
                        ollama_model=mdl,
                    )
                    st = mgr.check_provider(provider)
                self.event_queue.put(("conn_test", st))
            except Exception as exc:
                self.event_queue.put(("conn_err", f"{type(exc).__name__}: {exc}"))

        threading.Thread(target=_check_worker, daemon=True).start()
        self.root.after(80, self._poll_conn_test)

    def _poll_conn_test(self) -> None:
        try:
            while True:
                kind, payload = self.event_queue.get_nowait()
                if kind == "conn_test":
                    st: ProviderStatus = payload
                    if st.available_models:
                        self._update_ollama_model_choices(st.available_models)
                    msg = st.status_message + (f" — {st.guidance}" if st.guidance else "")
                    self.api_status_var.set(f"{st.provider.title()} Status: {msg}")
                    if st.available:
                        messagebox.showinfo("Connection Check Passed", msg, parent=self.root)
                    else:
                        messagebox.showwarning("Provider Not Ready", msg, parent=self.root)
                    return
                if kind == "models_list":
                    st = payload
                    if st.available_models:
                        self._update_ollama_model_choices(st.available_models)
                        self.api_status_var.set(
                            f"Detected Ollama models: {', '.join(st.available_models)}"
                        )
                    else:
                        msg = st.status_message + (f" — {st.guidance}" if st.guidance else "")
                        self.api_status_var.set(f"Ollama Status: {msg}")
                        messagebox.showwarning("Ollama Models", msg, parent=self.root)
                    return
                if kind == "conn_err":
                    self.api_status_var.set(f"Connection test failed: {payload}")
                    messagebox.showerror("Connection Check Failed", str(payload), parent=self.root)
                    return
        except queue.Empty:
            self.root.after(80, self._poll_conn_test)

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

    def _reset_completion_panel(self) -> None:
        self.last_result = None
        self.last_output_dir = None
        self.comp_status_var.set("Processing...")
        self.comp_provider_var.set("-")
        self.comp_count_var.set("-")
        self.comp_docx_var.set("-")
        self.comp_pdf_var.set("-")
        self.comp_outdir_var.set("-")
        self.comp_integrity_var.set("-")
        self.open_docx_btn.config(state="disabled")
        self.open_pdf_btn.config(state="disabled")
        self.open_dir_btn.config(state="disabled")

    def _confirm_groq_privacy_consent(self) -> bool:
        """Always obtain fresh explicit confirmation for each Groq assessment run."""
        disclosure = (
            build_privacy_disclosure_text("groq")
            + "\n\nDo you consent to transmit these approved aggregate statistics to Groq for this assessment?"
        )
        return bool(
            messagebox.askyesno("Groq External API Privacy Disclosure", disclosure, parent=self.root)
        )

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

        if not self.docx_enabled_var.get() and not self.pdf_enabled_var.get():
            messagebox.showerror(
                "No Output Format Selected",
                "Please select at least one output format (Editable DOCX and/or Local PDF).",
                parent=self.root,
            )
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

        provider = self._selected_provider()
        groq_consent = False
        if provider == "groq":
            cfg_status = self._check_provider_sync("groq")
            if not cfg_status.configured:
                use_local = messagebox.askyesno(
                    "Groq API Not Configured",
                    f"{cfg_status.status_message}\n\n"
                    "Would you like to switch to Deterministic Python (Local-Only) instead?\n"
                    "(Click 'No' to cancel and configure .env first.)",
                    parent=self.root,
                )
                if not use_local:
                    return
                provider = "deterministic"
                self.provider_var.set("deterministic")
            else:
                if not self._confirm_groq_privacy_consent():
                    self.stage_var.set("Cancelled: Groq privacy consent was not granted.")
                    return
                groq_consent = True

        self._start_generation_worker(
            csv_path=Path(csv_raw),
            metadata=metadata,
            output_dir=out_path,
            provider=provider,
            groq_privacy_consent=groq_consent,
        )

    def _start_generation_worker(
        self,
        csv_path: Path,
        metadata: Any,
        output_dir: Path,
        provider: ProviderType,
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
        want_docx = bool(self.docx_enabled_var.get())
        want_pdf = bool(self.pdf_enabled_var.get())
        if want_docx and want_pdf:
            output_format = "both"
        elif want_docx:
            output_format = "docx"
        else:
            output_format = "pdf"
        pdf_backend = "reportlab" if want_pdf else "none"
        ollama_url = self.ollama_url_var.get().strip() or None
        ollama_model = self.ollama_model_var.get().strip() or None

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
                    output_format=output_format,
                    allow_incomplete_draft=allow_draft,
                    overwrite=overwrite,
                    output_filename=custom_name,
                    collision_policy=effective_policy,
                    project_root=self.project_root,
                    provider=provider,
                    use_groq=(provider == "groq"),
                    groq_privacy_consent=groq_privacy_consent,
                    ollama_base_url=ollama_url,
                    ollama_model=ollama_model,
                    progress_callback=_progress,
                )
                self.event_queue.put(("done", (result, output_dir)))
            except AIProviderError as exc:
                self.event_queue.put(("provider_error", (provider, str(exc), csv_path, metadata, output_dir, groq_privacy_consent)))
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
                elif kind == "provider_error":
                    failed_provider, err_msg, csv_path, metadata, out_dir, consent = payload
                    keep_polling = False
                    self._handle_provider_failure(failed_provider, err_msg, csv_path, metadata, out_dir, consent)
                    break
                elif kind == "error":
                    keep_polling = False
                    self._handle_fatal_error(payload)
                    break
        except queue.Empty:
            pass

        if keep_polling and self.is_running:
            self.root.after(80, self._poll_queue)

    def _handle_provider_failure(
        self,
        failed_provider: ProviderType,
        err_msg: str,
        csv_path: Path,
        metadata: Any,
        out_dir: Path,
        consent: bool,
    ) -> None:
        self.is_running = False
        self.generate_btn.config(state="normal")
        self.progress_bar["value"] = 0
        self.stage_var.set(f"{failed_provider.title()} provider failed — waiting for user decision.")
        self._last_failed_provider = failed_provider

        choice = self._ask_groq_recovery_dialog(err_msg)
        if choice == "retry":
            self._start_generation_worker(csv_path, metadata, out_dir, provider=failed_provider, groq_privacy_consent=consent)
        elif choice == "local":
            self.provider_var.set("deterministic")
            self._start_generation_worker(csv_path, metadata, out_dir, provider="deterministic", groq_privacy_consent=False)
        elif choice == "ollama" and failed_provider != "ollama":
            self.provider_var.set("ollama")
            self._start_generation_worker(csv_path, metadata, out_dir, provider="ollama", groq_privacy_consent=False)
        else:
            self.comp_status_var.set(f"Cancelled after {failed_provider} error (no report generated).")
            self.stage_var.set("Cancelled.")

    def _ask_groq_recovery_dialog(self, err_msg: str, failed_provider: Optional[str] = None) -> str:
        """Ask user explicitly whether to Retry, Switch to Deterministic Local-Only, or Cancel."""
        prov_label = failed_provider or getattr(self, "_last_failed_provider", "groq")
        dialog = tk.Toplevel(self.root)
        dialog.title(f"{prov_label.title()} Provider Unavailable")
        dialog.transient(self.root)
        dialog.grab_set()
        dialog.resizable(False, False)

        result_choice = {"value": "cancel"}

        frame = ttk.Frame(dialog, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text=f"{prov_label.title()} AI generation could not be completed:",
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w")
        ttk.Label(frame, text=err_msg, wraplength=460, foreground="#991B1B").pack(anchor="w", pady=(6, 12))
        ttk.Label(
            frame,
            text="How would you like to proceed? (The application never switches providers silently.)",
            wraplength=460,
        ).pack(anchor="w", pady=(0, 12))

        btns = ttk.Frame(frame)
        btns.pack(fill="x")

        def _pick(val: str) -> None:
            result_choice["value"] = val
            dialog.destroy()

        ttk.Button(btns, text=f"Retry {prov_label.title()}", command=lambda: _pick("retry")).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Switch to Deterministic Python", command=lambda: _pick("local")).pack(side="left", padx=(0, 8))
        if prov_label != "ollama":
            ttk.Button(btns, text="Switch to Ollama (Local)", command=lambda: _pick("ollama")).pack(side="left", padx=(0, 8))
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

        doc_ok = result.document_verification.passed if result.document_verification is not None else True
        if not result.success or not result.completeness or not result.completeness.passed or not doc_ok:
            self.progress_bar["value"] = 0
            err = result.error_message or "; ".join(result.validation.errors) or "Validation or integrity verification failed."
            self.stage_var.set("Validation / Integrity failed.")
            self.comp_status_var.set(f"Not completed: {err}")
            messagebox.showerror("Validation / Integrity Failure", err, parent=self.root)
            return

        self.progress_bar["value"] = 7
        self.stage_var.set("Completed and verified.")
        self.last_result = result
        if result.docx_path:
            self.last_output_dir = Path(result.docx_path).parent
        elif result.pdf_result and result.pdf_result.pdf_path:
            self.last_output_dir = Path(result.pdf_result.pdf_path).parent
        else:
            self.last_output_dir = out_dir

        docx_name = Path(result.docx_path).name if result.docx_path else "Not generated"
        pdf_name = (
            Path(result.pdf_result.pdf_path).name
            if (result.pdf_result and result.pdf_result.generated and result.pdf_result.pdf_path)
            else "Not generated"
        )

        verified_formats: list[str] = []
        if result.docx_path:
            verified_formats.append("DOCX")
        if result.pdf_result and result.pdf_result.generated:
            verified_formats.append("PDF")
        formats_label = " & ".join(verified_formats) if verified_formats else "Output"

        comp = result.completeness
        integrity_txt = (
            f"PASSED — {comp.findings_in_summary_table}/{comp.accepted_records} findings reconciled; {formats_label} verified"
        )
        if result.groq_fallback_notices:
            integrity_txt += f" ({len(result.groq_fallback_notices)} fallback notice(s))"

        self.comp_status_var.set("Report generation completed.")
        self.comp_provider_var.set(result.generation_mode)
        self.comp_count_var.set(
            f"{result.statistics.total_findings} total "
            f"(Critical: {result.statistics.critical_count}, High: {result.statistics.high_count}, "
            f"Medium: {result.statistics.medium_count}, Low: {result.statistics.low_count})"
        )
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
