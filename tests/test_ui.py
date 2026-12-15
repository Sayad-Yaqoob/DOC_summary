"""Tests for the lightweight Tkinter desktop interface."""

from __future__ import annotations

import time
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

import pytest

from src.ai.base_provider import ProviderStatus, ProviderUnavailableError
from src.groq_narrator import GroqNetworkError
from src.main import run_pipeline
from src.ui import APP_TITLE, ReportGeneratorApp

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def _pump_until(root: tk.Tk, condition, timeout_sec: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        root.update()
        if condition():
            return
        time.sleep(0.02)
    raise AssertionError("Timed out waiting for UI background operation.")


def test_ui_non_blocking_generation_and_open_actions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(
        messagebox,
        "showerror",
        lambda title, msg, **kw: pytest.fail(f"Unexpected error dialog: {title}: {msg}"),
    )
    root = tk.Tk()
    root.withdraw()
    opened_paths: list[Path] = []
    stages_seen: list[int] = []

    def _runner(**kwargs):
        cb = kwargs.pop("progress_callback", None)

        def _wrapped_cb(step: int, msg: str) -> None:
            stages_seen.append(step)
            if cb:
                cb(step, msg)
            time.sleep(0.01)

        return run_pipeline(**kwargs, progress_callback=_wrapped_cb)

    try:
        app = ReportGeneratorApp(
            root,
            project_root=PROJECT_ROOT,
            pipeline_runner=_runner,
            path_opener=lambda p: opened_paths.append(Path(p)),
        )
        assert root.title() == APP_TITLE

        out_dir = tmp_path / "ui_out"
        app.csv_var.set(str(FIXTURES_DIR / "synthetic_sample_assessment.csv"))
        app.metadata_var.set(str(FIXTURES_DIR / "synthetic_metadata.json"))
        app.output_dir_var.set(str(out_dir))
        app.use_groq_var.set(False)

        app.on_generate_clicked()
        assert app.is_running is True
        _pump_until(root, lambda: not app.is_running)

        assert stages_seen == [1, 2, 3, 4, 5, 6, 7]
        assert app.comp_status_var.get() == "Report generation completed."
        assert str(app.open_docx_btn["state"]) == "normal"
        assert str(app.open_pdf_btn["state"]) == "normal"
        assert str(app.open_dir_btn["state"]) == "normal"

        app.open_docx()
        app.open_pdf()
        app.open_output_folder()

        assert len(opened_paths) == 3
        assert opened_paths[0] == Path(app.last_result.docx_path)
        assert opened_paths[1] == Path(app.last_result.pdf_result.pdf_path)
        assert opened_paths[2] == out_dir
        assert opened_paths[0].is_file()
        assert opened_paths[1].is_file()
    finally:
        root.destroy()


def test_ui_requires_privacy_consent_for_groq(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config" / "settings.json").write_text(
        (PROJECT_ROOT / "config" / "settings.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("GROQ_API_KEY=gsk_test_ui_123\n", encoding="utf-8")

    root = tk.Tk()
    root.withdraw()
    runner_called = {"count": 0}

    def _runner(**kwargs):
        runner_called["count"] += 1
        raise AssertionError("Pipeline should not run without privacy consent.")

    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **kw: False)

    try:
        app = ReportGeneratorApp(root, project_root=tmp_path, pipeline_runner=_runner)
        app.csv_var.set(str(FIXTURES_DIR / "synthetic_xss_single.csv"))
        app.output_dir_var.set(str(tmp_path / "out"))
        app.use_groq_var.set(True)

        app.on_generate_clicked()
        assert runner_called["count"] == 0
        assert app.is_running is False
        assert "consent" in app.stage_var.get().lower()
    finally:
        root.destroy()


def test_ui_groq_error_asks_user_before_local_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    (tmp_path / "config").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config" / "settings.json").write_text(
        (PROJECT_ROOT / "config" / "settings.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text("GROQ_API_KEY=gsk_test_ui_123\n", encoding="utf-8")

    root = tk.Tk()
    root.withdraw()
    calls: list[bool] = []

    def _runner(**kwargs):
        calls.append(bool(kwargs.get("use_groq")))
        if kwargs.get("use_groq"):
            raise GroqNetworkError("Simulated network outage.")
        return run_pipeline(**kwargs)

    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **kw: True)

    try:
        app = ReportGeneratorApp(root, project_root=tmp_path, pipeline_runner=_runner)
        monkeypatch.setattr(app, "_ask_groq_recovery_dialog", lambda msg: "local")

        app.csv_var.set(str(FIXTURES_DIR / "synthetic_xss_single.csv"))
        app.metadata_var.set(str(FIXTURES_DIR / "synthetic_metadata.json"))
        app.output_dir_var.set(str(tmp_path / "out"))
        app.use_groq_var.set(True)

        app.on_generate_clicked()
        _pump_until(root, lambda: not app.is_running and app.last_result is not None)

        assert calls == [True, False]
        assert app.last_result is not None and app.last_result.success is True
        assert app.use_groq_var.get() is False
    finally:
        root.destroy()


def test_ui_custom_filename_auto_increment_and_metadata_form(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(
        messagebox,
        "showerror",
        lambda title, msg, **kw: pytest.fail(f"Unexpected error dialog: {title}: {msg}"),
    )
    root = tk.Tk()
    root.withdraw()

    try:
        app = ReportGeneratorApp(
            root,
            project_root=PROJECT_ROOT,
            pipeline_runner=run_pipeline,
            path_opener=lambda p: None,
        )
        out_dir = tmp_path / "ui_custom"
        app.csv_var.set(str(FIXTURES_DIR / "synthetic_xss_single.csv"))
        app.output_dir_var.set(str(out_dir))
        app.output_filename_var.set("Supervisor_Review_Report")
        app.meta_vars["target_name"].set("Form Edited Portal")
        app.meta_vars["reference_number"].set("PKCERT-FORM-007")

        app.on_generate_clicked()
        _pump_until(root, lambda: not app.is_running)
        assert app.last_result is not None and app.last_result.success is True
        assert Path(app.last_result.docx_path).name == "Supervisor_Review_Report.docx"

        # Second run with same custom name auto-increments to _v2 cleanly
        app.on_generate_clicked()
        _pump_until(root, lambda: not app.is_running)
        assert app.last_result is not None and app.last_result.success is True
        assert Path(app.last_result.docx_path).name == "Supervisor_Review_Report_v2.docx"
    finally:
        root.destroy()


def test_ui_ollama_test_connection_and_explicit_provider_switch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(messagebox, "showinfo", lambda *a, **kw: None)
    monkeypatch.setattr(messagebox, "showwarning", lambda *a, **kw: None)
    root = tk.Tk()
    root.withdraw()

    def _mock_checker(provider, **kwargs):
        return ProviderStatus(
            provider=provider,
            available=True,
            configured=True,
            model="llama3.2:latest",
            endpoint_or_mode="http://127.0.0.1:11434",
            requires_consent=False,
            is_local=True,
            status_message="Connected to local Ollama (http://127.0.0.1:11434); detected model 'llama3.2:latest'.",
        )

    calls: list[str] = []

    def _mock_runner(**kwargs):
        prov = kwargs.get("provider", "deterministic")
        calls.append(prov)
        if prov == "ollama":
            raise ProviderUnavailableError("Ollama service not running.")
        return run_pipeline(**kwargs)

    try:
        app = ReportGeneratorApp(
            root,
            project_root=PROJECT_ROOT,
            pipeline_runner=_mock_runner,
            provider_checker=_mock_checker,
        )
        app.provider_var.set("ollama")
        app.on_test_connection_clicked()
        _pump_until(root, lambda: "llama3.2:latest" in app.api_status_var.get())

        # Now run generation where Ollama fails -> user explicitly chooses Deterministic ('local')
        monkeypatch.setattr(app, "_ask_groq_recovery_dialog", lambda msg, **kw: "local")
        app.csv_var.set(str(FIXTURES_DIR / "synthetic_xss_single.csv"))
        app.output_dir_var.set(str(tmp_path / "ui_oll"))
        app.on_generate_clicked()
        _pump_until(root, lambda: not app.is_running and app.last_result is not None)

        assert calls == ["ollama", "deterministic"]
        assert app.provider_var.get() == "deterministic"
        assert app.last_result is not None and app.last_result.success is True
    finally:
        root.destroy()


def test_ui_docx_only_format_and_ollama_model_refresh(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(messagebox, "showerror", lambda *a, **kw: pytest.fail(f"Unexpected error: {a}"))
    root = tk.Tk()
    root.withdraw()

    def _mock_checker(provider, **kwargs):
        return ProviderStatus(
            provider=provider,
            available=True,
            configured=True,
            model="llama3.1:8b",
            endpoint_or_mode="http://127.0.0.1:11434",
            requires_consent=False,
            is_local=True,
            status_message="Connected",
            available_models=["llama3.1:8b", "qwen2.5:7b"],
        )

    try:
        app = ReportGeneratorApp(
            root,
            project_root=PROJECT_ROOT,
            pipeline_runner=run_pipeline,
            path_opener=lambda p: None,
            provider_checker=_mock_checker,
        )
        app.provider_var.set("ollama")
        app.on_refresh_ollama_models_clicked()
        _pump_until(root, lambda: "llama3.1:8b" in app.api_status_var.get())
        assert "llama3.1:8b" in list(app.ollama_model_combo["values"])

        # Switch back to deterministic and generate DOCX-only output
        app.provider_var.set("deterministic")
        app.docx_enabled_var.set(True)
        app.pdf_enabled_var.set(False)
        app.csv_var.set(str(FIXTURES_DIR / "synthetic_xss_single.csv"))
        app.output_dir_var.set(str(tmp_path / "ui_docx_only"))
        app.on_generate_clicked()
        _pump_until(root, lambda: not app.is_running and app.last_result is not None)

        assert app.last_result is not None and app.last_result.success is True
        assert app.last_result.docx_path and Path(app.last_result.docx_path).is_file()
        assert app.last_result.pdf_result and app.last_result.pdf_result.generated is False
        assert "DOCX verified" in app.comp_integrity_var.get()
        assert str(app.open_docx_btn["state"]) == "normal"
        assert str(app.open_pdf_btn["state"]) == "disabled"
    finally:
        root.destroy()
