"""Tests for strict aggregate-only Groq Executive Summary integration and privacy enforcement."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import groq
import httpx
import pytest
from docx import Document

from src.groq_narrator import (
    GroqAuthenticationError,
    GroqConfigurationError,
    GroqConsentError,
    GroqNetworkError,
    GroqRateLimitError,
    check_groq_configuration,
)
from src.main import load_metadata, load_settings, run_pipeline
from src.privacy_guard import (
    APPROVED_GROQ_ALLOWLIST,
    PrivacyViolationError,
    validate_outbound_groq_payload,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


class _MockCompletions:
    def __init__(self, handler):
        self._handler = handler

    def create(self, **kwargs):
        return self._handler(**kwargs)


class _MockGroqClient:
    def __init__(self, handler):
        self.chat = SimpleNamespace(completions=_MockCompletions(handler))


def _make_completion(payload: dict[str, Any]):
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(payload)))]
    )


def test_local_only_works_without_groq_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    res = run_pipeline(
        csv_path=FIXTURES_DIR / "synthetic_xss_single.csv",
        metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
        output_dir=tmp_path / "out",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=tmp_path,
        use_groq=False,
    )
    assert res.success is True
    assert res.generation_mode == "Deterministic Local-Only"
    assert res.completeness is not None and res.completeness.passed is True


def test_groq_config_loads_from_dotenv_without_exposing_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GROQ_API_KEY", "your_api_key_here")
    secret = "gsk_synthetic_secret_key_999"
    (tmp_path / ".env").write_text(f'GROQ_API_KEY="{secret}"\n', encoding="utf-8")
    settings = load_settings(PROJECT_ROOT / "config" / "settings.json")

    status = check_groq_configuration(tmp_path, settings)
    assert status.configured is True
    assert status.env_file_exists is True
    assert status.model == settings["privacy"]["groq"]["model"]
    assert secret not in status.status_message


def test_missing_or_placeholder_groq_key_produces_clear_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    (tmp_path / ".env").write_text("GROQ_API_KEY=your_api_key_here\n", encoding="utf-8")

    with pytest.raises(GroqConfigurationError):
        run_pipeline(
            csv_path=FIXTURES_DIR / "synthetic_xss_single.csv",
            metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
            output_dir=tmp_path / "out",
            settings_path=PROJECT_ROOT / "config" / "settings.json",
            project_root=tmp_path,
            use_groq=True,
            groq_privacy_consent=True,
        )


def test_privacy_consent_required_before_external_transmission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    (tmp_path / ".env").write_text("GROQ_API_KEY=gsk_test_123\n", encoding="utf-8")
    called = {"count": 0}

    def _factory(**kwargs):
        called["count"] += 1
        return _MockGroqClient(lambda **kw: _make_completion({}))

    with pytest.raises(GroqConsentError):
        run_pipeline(
            csv_path=FIXTURES_DIR / "synthetic_xss_single.csv",
            metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
            output_dir=tmp_path / "out",
            settings_path=PROJECT_ROOT / "config" / "settings.json",
            project_root=tmp_path,
            use_groq=True,
            groq_privacy_consent=False,
            groq_client_factory=_factory,
        )
    assert called["count"] == 0


def test_outbound_payload_validator_rejects_unexpected_and_sensitive_fields() -> None:
    valid_payload = {
        "total_findings": 5,
        "severity_distribution": {"critical": 1, "high": 1, "medium": 2, "low": 1, "unknown": 0},
        "severity_percentages": {"critical": 20.0, "high": 20.0, "medium": 40.0, "low": 20.0, "unknown": 0.0},
        "vulnerability_categories": {"cross_site_scripting": 1, "security_misconfiguration": 2, "other": 2},
    }
    validated = validate_outbound_groq_payload(valid_payload)
    assert validated.total_findings == 5

    # Unexpected top-level field
    bad_top = dict(valid_payload, target_url="https://secret.example.invalid")
    with pytest.raises(PrivacyViolationError):
        validate_outbound_groq_payload(bad_top)

    # Unexpected nested vulnerability category (e.g. leaking raw finding name)
    bad_cat = dict(valid_payload)
    bad_cat["vulnerability_categories"] = {"SQL Injection on /api/v1/records": 5}
    with pytest.raises(PrivacyViolationError):
        validate_outbound_groq_payload(bad_cat)

    # Mismatched count reconciliation
    bad_sum = dict(valid_payload, total_findings=99)
    with pytest.raises(PrivacyViolationError):
        validate_outbound_groq_payload(bad_sum)


def test_valid_mocked_groq_receives_only_aggregate_allowlist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    api_key_val = "gsk_test_secret_abc"
    (tmp_path / ".env").write_text(f"GROQ_API_KEY={api_key_val}\n", encoding="utf-8")
    captured_user_prompts: list[str] = []

    def _handler(**kwargs):
        user_msg = kwargs["messages"][1]["content"]
        captured_user_prompts.append(user_msg)
        return _make_completion(
            {
                "executive_summary_paragraphs": [
                    "Aggregate Executive Summary: The assessment recorded a total of 5 findings, "
                    "comprising 1 Critical (20%), 1 High (20%), 2 Medium (40%), and 1 Low (20%) severity items.",
                    "Prioritizing remediation by severity tier will address the highest-impact exposures first.",
                ]
            }
        )

    res = run_pipeline(
        csv_path=FIXTURES_DIR / "synthetic_sample_assessment.csv",
        metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
        output_dir=tmp_path / "out",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=tmp_path,
        use_groq=True,
        groq_privacy_consent=True,
        groq_client_factory=lambda **kw: _MockGroqClient(_handler),
    )

    assert res.success is True
    assert "Groq-Assisted" in res.generation_mode
    assert res.completeness is not None and res.completeness.passed is True
    assert res.groq_fallback_notices == []
    assert len(captured_user_prompts) == 1

    sent_obj = json.loads(captured_user_prompts[0])
    assert set(sent_obj.keys()) == APPROVED_GROQ_ALLOWLIST
    assert sent_obj["total_findings"] == 5
    assert sent_obj["severity_distribution"] == {
        "critical": 1,
        "high": 1,
        "medium": 2,
        "low": 1,
        "unknown": 0,
    }
    assert sent_obj["severity_percentages"] == {
        "critical": 20.0,
        "high": 20.0,
        "medium": 40.0,
        "low": 20.0,
        "unknown": 0.0,
    }

    # Verify zero sensitive or identifying data reached Groq
    combined_sent = captured_user_prompts[0]
    for forbidden in (
        "https://portal.example.invalid",
        "192.0.2.10",
        "101' OR '1'='1",
        "<script>alert('XSS')</script>",
        "$_GET['citizen_id']",
        "CHK-SQLI-001",
        "TRK-2001",
        "Synthetic Public Sector Department",
        "Synthetic Citizen Portal",
        "SQL Injection in Citizen Record Lookup",
        "CVSS:3.1",
        "CWE-89",
        api_key_val,
    ):
        assert forbidden not in combined_sent

    doc = Document(res.docx_path)
    doc_text = "\n".join(p.text for p in doc.paragraphs)
    assert "Aggregate Executive Summary" in doc_text

    summary_text = Path(res.validation_summary_path).read_text(encoding="utf-8")
    assert api_key_val not in summary_text


@pytest.mark.parametrize(
    "bad_response",
    [
        # Factually inconsistent total count
        {"executive_summary_paragraphs": ["This assessment identified 99 critical findings across all assets."]},
        # Factually inconsistent severity count
        {"executive_summary_paragraphs": ["A total of 1 finding was identified, including 5 Critical issues."]},
        # Hallucinated URL / CVE / specific unsupported claim
        {"executive_summary_paragraphs": ["1 finding was found on https://evil.example.invalid via CVE-2026-9999."]},
        # Malformed JSON schema
        {"wrong_key": "value"},
    ],
)
def test_inconsistent_or_malformed_groq_response_triggers_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_response: dict[str, Any]
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    (tmp_path / ".env").write_text("GROQ_API_KEY=gsk_test_123\n", encoding="utf-8")

    res = run_pipeline(
        csv_path=FIXTURES_DIR / "synthetic_xss_single.csv",
        metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
        output_dir=tmp_path / "out",
        settings_path=PROJECT_ROOT / "config" / "settings.json",
        project_root=tmp_path,
        use_groq=True,
        groq_privacy_consent=True,
        groq_client_factory=lambda **kw: _MockGroqClient(lambda **k: _make_completion(bad_response)),
    )

    assert res.success is True
    assert res.generation_mode == "Deterministic Local-Only"
    assert res.completeness is not None and res.completeness.passed is True
    assert len(res.groq_fallback_notices) == 1

    doc = Document(res.docx_path)
    doc_text = "\n".join(p.text for p in doc.paragraphs)
    assert "total of 1 finding" in doc_text


@pytest.mark.parametrize(
    ("exc_factory", "expected_cls"),
    [
        (
            lambda: groq.AuthenticationError(
                "Unauthorized",
                response=httpx.Response(401, request=httpx.Request("POST", "https://api.groq.com")),
                body=None,
            ),
            GroqAuthenticationError,
        ),
        (
            lambda: groq.RateLimitError(
                "Rate limited",
                response=httpx.Response(429, request=httpx.Request("POST", "https://api.groq.com")),
                body=None,
            ),
            GroqRateLimitError,
        ),
        (
            lambda: groq.APIConnectionError(request=httpx.Request("POST", "https://api.groq.com")),
            GroqNetworkError,
        ),
    ],
)
def test_groq_service_errors_do_not_silently_switch_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc_factory,
    expected_cls,
) -> None:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    (tmp_path / ".env").write_text("GROQ_API_KEY=gsk_test_123\n", encoding="utf-8")

    def _err_handler(**kwargs):
        raise exc_factory()

    with pytest.raises(expected_cls):
        run_pipeline(
            csv_path=FIXTURES_DIR / "synthetic_xss_single.csv",
            metadata=load_metadata(FIXTURES_DIR / "synthetic_metadata.json"),
            output_dir=tmp_path / "out",
            settings_path=PROJECT_ROOT / "config" / "settings.json",
            project_root=tmp_path,
            use_groq=True,
            groq_privacy_consent=True,
            groq_client_factory=lambda **kw: _MockGroqClient(_err_handler),
        )
