"""Tests for local Ollama HTTP adapter, loopback enforcement, and mocked inference."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from docx import Document

from src.ai.base_provider import (
    ProviderConfigurationError,
    ProviderModelNotFoundError,
    ProviderUnavailableError,
)
from src.ai.ollama_provider import OllamaProvider
from src.ai.privacy_policy import PrivacyViolationError, validate_ollama_base_url
from src.main import load_metadata, load_settings, run_pipeline

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


class _MockHTTPResponse:
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = status_code
        self._payload = payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            req = httpx.Request("POST", "http://127.0.0.1:11434")
            resp = httpx.Response(self.status_code, request=req)
            raise httpx.HTTPStatusError(f"HTTP {self.status_code}", request=req, response=resp)

    def json(self) -> Any:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class _MockHTTPClient:
    def __init__(self, get_handler, post_handler=None) -> None:
        self._get_handler = get_handler
        self._post_handler = post_handler

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def get(self, url: str):
        return self._get_handler(url)

    def post(self, url: str, json: dict[str, Any]):
        if self._post_handler is None:
            raise AssertionError("Unexpected POST request.")
        return self._post_handler(url, json)


def test_ollama_config_loads_from_dotenv_and_blocks_remote_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    (tmp_path / ".env").write_text(
        "OLLAMA_BASE_URL=http://localhost:11434\nOLLAMA_MODEL=qwen2.5:7b\n",
        encoding="utf-8",
    )
    settings = load_settings(PROJECT_ROOT / "config" / "settings.json")

    def _get(url: str):
        return _MockHTTPResponse(200, {"models": [{"name": "qwen2.5:7b"}]})

    provider = OllamaProvider(
        project_root=tmp_path,
        settings=settings,
        http_client_factory=lambda **kw: _MockHTTPClient(_get),
    )
    status = provider.check_availability()
    assert status.available is True
    assert status.model == "qwen2.5:7b"
    assert status.endpoint_or_mode == "http://localhost:11434"

    # Remote host must be rejected by privacy policy
    with pytest.raises(PrivacyViolationError):
        validate_ollama_base_url("http://192.168.1.50:11434", allow_remote_host=False)
    with pytest.raises(PrivacyViolationError):
        validate_ollama_base_url("https://cloud-ollama.example.com", allow_remote_host=False)

    remote_provider = OllamaProvider(
        project_root=tmp_path,
        settings=settings,
        base_url_override="http://10.0.0.5:11434",
    )
    bad_status = remote_provider.check_availability()
    assert bad_status.available is False
    assert bad_status.configured is False
    assert "loopback" in bad_status.status_message.lower()


def test_ollama_connection_failure_and_missing_model_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    settings = load_settings(PROJECT_ROOT / "config" / "settings.json")

    # 1. Service not running (ConnectError)
    def _conn_err(url: str):
        raise httpx.ConnectError("Connection refused")

    offline = OllamaProvider(
        project_root=tmp_path,
        settings=settings,
        http_client_factory=lambda **kw: _MockHTTPClient(_conn_err),
    )
    st_off = offline.check_availability()
    assert st_off.available is False
    assert "ollama serve" in (st_off.guidance or "")

    with pytest.raises(ProviderUnavailableError):
        run_pipeline(
            csv_path=FIXTURES_DIR / "synthetic_xss_single.csv",
            metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
            output_dir=tmp_path / "out_off",
            settings_path=PROJECT_ROOT / "config" / "settings.json",
            project_root=tmp_path,
            provider="ollama",
            ollama_http_factory=lambda **kw: _MockHTTPClient(_conn_err),
        )

    # 2. Service running, but configured model is missing
    def _missing_model(url: str):
        return _MockHTTPResponse(200, {"models": [{"name": "other-model:latest"}]})

    missing = OllamaProvider(
        project_root=tmp_path,
        settings=settings,
        model_override="llama3.2",
        http_client_factory=lambda **kw: _MockHTTPClient(_missing_model),
    )
    st_miss = missing.check_availability()
    assert st_miss.available is False
    assert "ollama pull llama3.2" in (st_miss.guidance or "")

    with pytest.raises(ProviderModelNotFoundError):
        run_pipeline(
            csv_path=FIXTURES_DIR / "synthetic_xss_single.csv",
            metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
            output_dir=tmp_path / "out_miss",
            settings_path=PROJECT_ROOT / "config" / "settings.json",
            project_root=tmp_path,
            provider="ollama",
            ollama_model="llama3.2",
            ollama_http_factory=lambda **kw: _MockHTTPClient(_missing_model),
        )


def test_ollama_valid_structured_inference_and_pipeline_integration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)

    def _get(url: str):
        return _MockHTTPResponse(200, {"models": [{"name": "llama3.2:latest"}]})

    def _post(url: str, body: dict[str, Any]):
        user_json = json.loads(body["messages"][1]["content"])
        if "statistics" in user_json:
            reply = {
                "executive_summary_paragraphs": [
                    "Local Ollama Executive Summary: Analysis recorded 5 findings comprising 1 Critical (20%), 1 High (20%), 2 Medium (40%), and 1 Low (20%) item.",
                    "Remediation should prioritize Critical and High items first.",
                ]
            }
        else:
            reply = {
                "findings": [
                    {
                        "report_number": item["report_number"],
                        "contextual_note": f"Local Ollama contextual note for finding {item['report_number']}.",
                    }
                    for item in user_json["findings"]
                ]
            }
        return _MockHTTPResponse(200, {"message": {"content": json.dumps(reply)}})

    res = run_pipeline(
        csv_path=FIXTURES_DIR / "synthetic_sample_assessment.csv",
        metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
        output_dir=tmp_path / "out_ok",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=PROJECT_ROOT,
        provider="ollama",
        ollama_model="llama3.2",
        ollama_http_factory=lambda **kw: _MockHTTPClient(_get, _post),
    )

    assert res.success is True
    assert res.provider_used == "ollama"
    assert "Ollama Local" in res.generation_mode
    assert res.completeness is not None and res.completeness.passed is True
    assert res.document_verification is not None and res.document_verification.passed is True

    doc = Document(res.docx_path)
    doc_text = "\n".join(p.text for p in doc.paragraphs)
    assert "Local Ollama Executive Summary" in doc_text
    assert "Local Ollama contextual note for finding 1." in doc_text


def test_ollama_malformed_response_triggers_deterministic_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)

    def _get(url: str):
        return _MockHTTPResponse(200, {"models": [{"name": "llama3.2:latest"}]})

    def _bad_post(url: str, body: dict[str, Any]):
        # Violates contract: includes markdown code fence & wrong count
        return _MockHTTPResponse(
            200,
            {"message": {"content": '{"executive_summary_paragraphs": ["```bash\\necho 99\\n```"]}'}},
        )

    res = run_pipeline(
        csv_path=FIXTURES_DIR / "synthetic_xss_single.csv",
        metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
        output_dir=tmp_path / "out_bad",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=PROJECT_ROOT,
        provider="ollama",
        ollama_model="llama3.2",
        ollama_http_factory=lambda **kw: _MockHTTPClient(_get, _bad_post),
    )

    assert res.success is True
    assert len(res.groq_fallback_notices) >= 1
    doc = Document(res.docx_path)
    doc_text = "\n".join(p.text for p in doc.paragraphs)
    assert "total of 1 finding" in doc_text
    assert "```" not in doc_text


def test_ollama_auto_selects_llama31_8b_when_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    settings = load_settings(PROJECT_ROOT / "config" / "settings.json")

    def _get(url: str):
        return _MockHTTPResponse(200, {"models": [{"name": "llama3.1:8b"}]})

    provider_auto = OllamaProvider(
        project_root=tmp_path,
        settings=settings,
        model_override="auto",
        http_client_factory=lambda **kw: _MockHTTPClient(_get),
    )
    status = provider_auto.check_availability()
    assert status.available is True
    assert status.model == "llama3.1:8b"
    assert status.available_models == ["llama3.1:8b"]

    # Space-separated or base tag also resolves cleanly to llama3.1:8b
    provider_space = OllamaProvider(
        project_root=tmp_path,
        settings=settings,
        model_override="llama3.1 8b",
        http_client_factory=lambda **kw: _MockHTTPClient(_get),
    )
    assert provider_space.check_availability().model == "llama3.1:8b"
