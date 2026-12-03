"""Hosted Groq AI provider with strict aggregate-only privacy enforcement."""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Optional

import groq
from dotenv import dotenv_values, load_dotenv

from src.ai.base_provider import (
    AIReportContent,
    AIReportRequest,
    BaseAIProvider,
    ProviderAuthenticationError,
    ProviderConfigurationError,
    ProviderConsentError,
    ProviderNetworkError,
    ProviderRateLimitError,
    ProviderResponseError,
    ProviderStatus,
    ProviderType,
)
from src.ai.content_validator import validate_executive_summary_contract
from src.ai.privacy_policy import OutboundGroqPayload, validate_outbound_groq_payload
from src.data_models import AnalysisStatistics, VulnerabilityFinding

DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
DEFAULT_FALLBACK_MODELS: tuple[str, ...] = (
    "openai/gpt-oss-120b",
    "qwen/qwen3.8-27b",
    "llama-3.3-70b-versatile",
)
PLACEHOLDER_KEYS = {"", "your_api_key_here", "replace_with_your_key", "changeme"}


def _clean_key_value(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    cleaned = str(raw).strip().strip('"').strip("'").strip()
    if cleaned.lower() in PLACEHOLDER_KEYS:
        return None
    return cleaned


def resolve_groq_api_key(project_root: Path) -> tuple[Optional[str], bool]:
    """Load .env from project_root and resolve a valid GROQ_API_KEY."""
    env_path = project_root / ".env"
    env_exists = env_path.is_file()
    file_key: Optional[str] = None
    if env_exists:
        load_dotenv(dotenv_path=env_path, override=False)
        vals = dotenv_values(env_path)
        file_key = _clean_key_value(vals.get("GROQ_API_KEY"))

    env_key = _clean_key_value(os.environ.get("GROQ_API_KEY"))
    return (env_key or file_key), env_exists


def _classify_generic_category(finding: VulnerabilityFinding) -> str:
    """Map a finding locally into a closed taxonomy of generic non-identifying categories."""
    name = (finding.check_name or "").lower()
    cwe = (finding.ref_cwe or "").upper()

    if "xss" in name or "cross-site scripting" in name or "CWE-79" in cwe:
        return "cross_site_scripting"
    if "sql" in name or "injection" in name or "xxe" in name or "ssti" in name or any(
        c in cwe for c in ("CWE-89", "CWE-78", "CWE-77", "CWE-94")
    ):
        return "sql_and_code_injection"
    if any(k in name for k in ("header", "csp", "hsts", "cors", "x-frame", "misconfig", "directory listing")) or any(
        c in cwe for c in ("CWE-693", "CWE-16", "CWE-942")
    ):
        return "security_misconfiguration"
    if any(k in name for k in ("disclosure", "banner", "version", "exposure", "stack trace")) or any(
        c in cwe for c in ("CWE-200", "CWE-209")
    ):
        return "information_disclosure"
    if any(k in name for k in ("auth", "login", "password", "session", "cookie", "csrf", "jwt")) or any(
        c in cwe for c in ("CWE-287", "CWE-352", "CWE-384")
    ):
        return "authentication_and_session"
    if any(k in name for k in ("access control", "idor", "privilege", "traversal", "authorization")) or any(
        c in cwe for c in ("CWE-22", "CWE-284", "CWE-639")
    ):
        return "access_control"
    if any(k in name for k in ("tls", "ssl", "cipher", "certificate", "crypto", "hash")) or any(
        c in cwe for c in ("CWE-310", "CWE-326", "CWE-327")
    ):
        return "cryptographic_issues"
    if any(k in name for k in ("redirect", "ssrf", "upload", "validation")) or any(
        c in cwe for c in ("CWE-20", "CWE-601", "CWE-918")
    ):
        return "input_validation_and_redirect"
    return "other"


def build_aggregate_groq_payload(
    sorted_findings: list[VulnerabilityFinding],
    stats: AnalysisStatistics,
) -> OutboundGroqPayload:
    """Build and strictly validate aggregate, non-identifying statistics from Python ground truth."""
    total = stats.total_findings
    if total > 0:
        pct = {
            "critical": round(stats.critical_count * 100.0 / total, 1),
            "high": round(stats.high_count * 100.0 / total, 1),
            "medium": round(stats.medium_count * 100.0 / total, 1),
            "low": round(stats.low_count * 100.0 / total, 1),
            "unknown": round(stats.unknown_severity_count * 100.0 / total, 1),
        }
    else:
        pct = {"critical": 0.0, "high": 0.0, "medium": 0.0, "low": 0.0, "unknown": 0.0}

    cat_counts: Counter[str] = Counter(_classify_generic_category(f) for f in sorted_findings)
    categories = {"other": 0} if total == 0 else {k: int(v) for k, v in sorted(cat_counts.items()) if v > 0}

    raw_payload = {
        "total_findings": int(total),
        "severity_distribution": {
            "critical": int(stats.critical_count),
            "high": int(stats.high_count),
            "medium": int(stats.medium_count),
            "low": int(stats.low_count),
            "unknown": int(stats.unknown_severity_count),
        },
        "severity_percentages": pct,
        "vulnerability_categories": categories,
    }
    return validate_outbound_groq_payload(raw_payload)


def _extract_json_dict(text: str) -> dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", raw, re.DOTALL)
        if match:
            try:
                parsed = json.loads(match.group(0))
                return parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                return {}
        return {}


class GroqProvider(BaseAIProvider):
    """Hosted Groq provider limited strictly to aggregate-only Executive Summary writing."""

    provider_type: ProviderType = "groq"
    is_local: bool = False
    requires_consent: bool = True

    def __init__(
        self,
        project_root: Path,
        settings: dict[str, Any],
        client_factory: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.project_root = project_root
        self.settings = settings
        self.client_factory = client_factory

    def _groq_cfg(self) -> dict[str, Any]:
        return self.settings.get("privacy", {}).get("groq", {})

    def check_availability(self) -> ProviderStatus:
        groq_cfg = self._groq_cfg()
        model = str(groq_cfg.get("model") or DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL
        api_key, env_exists = resolve_groq_api_key(self.project_root)
        env_path = self.project_root / ".env"

        if not api_key:
            msg = (
                f"Not configured (.env file not found at {env_path}; copy .env.example to .env and set GROQ_API_KEY)"
                if not env_exists
                else f"Not configured (GROQ_API_KEY is missing or still set to placeholder in {env_path})"
            )
            return ProviderStatus(
                provider="groq",
                available=False,
                configured=False,
                model=model,
                endpoint_or_mode="Groq Cloud API (Aggregate-Only)",
                requires_consent=True,
                is_local=False,
                status_message=msg,
                guidance="Add GROQ_API_KEY to .env to enable Groq Cloud Executive Summary generation.",
            )

        source_note = f".env at {env_path}" if env_path.is_file() else "environment variable"
        return ProviderStatus(
            provider="groq",
            available=True,
            configured=True,
            model=model,
            endpoint_or_mode="Groq Cloud API (Aggregate-Only)",
            requires_consent=True,
            is_local=False,
            status_message=f"Configured (GROQ_API_KEY loaded from {source_note}; model: {model})",
        )

    def _call_groq_json(
        self,
        client: Any,
        model: str,
        fallback_models: list[str],
        temperature: float,
        system_prompt: str,
        validated_payload: OutboundGroqPayload,
    ) -> tuple[dict[str, Any], str]:
        candidates: list[str] = []
        for m in [model, *fallback_models]:
            if m and m not in candidates:
                candidates.append(m)

        last_api_error: Optional[Exception] = None
        for idx, candidate_model in enumerate(candidates):
            try:
                try:
                    completion = client.chat.completions.create(
                        model=candidate_model,
                        temperature=temperature,
                        response_format={"type": "json_object"},
                        messages=[
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": json.dumps(validated_payload.model_dump(), ensure_ascii=False)},
                        ],
                    )
                except groq.BadRequestError:
                    completion = client.chat.completions.create(
                        model=candidate_model,
                        temperature=temperature,
                        messages=[
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": json.dumps(validated_payload.model_dump(), ensure_ascii=False)},
                        ],
                    )

                try:
                    content = completion.choices[0].message.content or ""
                except (AttributeError, IndexError):
                    raise ProviderResponseError("Groq API returned an unexpected empty response structure.") from None
                return _extract_json_dict(content), candidate_model
            except groq.AuthenticationError:
                raise ProviderAuthenticationError(
                    "Groq authentication failed. Verify that GROQ_API_KEY in .env is valid and active."
                ) from None
            except groq.RateLimitError:
                raise ProviderRateLimitError(
                    "Groq API rate limit reached. Please retry shortly or switch to Deterministic / Ollama mode."
                ) from None
            except (groq.APIConnectionError, groq.APITimeoutError):
                raise ProviderNetworkError(
                    "Unable to reach the Groq API due to a network or timeout error."
                ) from None
            except (groq.NotFoundError, groq.PermissionDeniedError) as exc:
                last_api_error = exc
                if idx < len(candidates) - 1:
                    continue
                break
            except groq.APIError as exc:
                status_code = getattr(exc, "status_code", None)
                detail = f"HTTP {status_code}" if status_code else type(exc).__name__
                raise ProviderResponseError(
                    f"Groq API returned an error ({detail}). Check model name '{candidate_model}' and account status."
                ) from None

        status_code = getattr(last_api_error, "status_code", None)
        detail = f"HTTP {status_code}" if status_code else "404"
        raise ProviderResponseError(
            f"None of the configured Groq models are accessible ({detail}). Update privacy.groq.model in config/settings.json."
        )

    def generate_report_content(self, request: AIReportRequest) -> AIReportContent:
        if not request.privacy_consent_confirmed:
            raise ProviderConsentError(
                "Explicit user confirmation of the Groq privacy disclosure is required before transmitting aggregate statistics."
            )

        status = self.check_availability()
        api_key, _ = resolve_groq_api_key(self.project_root)
        if not status.configured or not api_key:
            raise ProviderConfigurationError(status.status_message)

        groq_cfg = self._groq_cfg()
        fallback_models = list(groq_cfg.get("fallback_models") or DEFAULT_FALLBACK_MODELS)
        temperature = float(groq_cfg.get("temperature", 0.2))
        timeout_sec = float(groq_cfg.get("timeout_seconds", 45))

        # Construct & strictly validate aggregate-only payload BEFORE creating client or calling API
        validated_payload = build_aggregate_groq_payload(request.sorted_findings, request.stats)

        client = (
            self.client_factory(api_key=api_key, timeout=timeout_sec)
            if self.client_factory is not None
            else groq.Groq(api_key=api_key, timeout=timeout_sec)
        )

        system_prompt = (
            "You are a senior cybersecurity report writer drafting an Executive Summary from strictly aggregate metrics. "
            "CRITICAL RULES: "
            "1) Base your summary EXCLUSIVELY on total_findings, severity_distribution, severity_percentages, and vulnerability_categories. "
            "2) Include the exact total_findings number and accurately reflect the severity counts/percentages. "
            "3) NEVER invent organization names, target systems, scope, URLs, IPs, CWE/CVE identifiers, CVSS vectors, exploitation scenarios, or specific technical details not present in the JSON. "
            "4) Do not declare the assessed environment 'secure' or 'insecure'. "
            "5) Write 1 to 3 concise, formal paragraphs suitable for a government cybersecurity assessment report. "
            "Respond strictly as JSON: {\"executive_summary_paragraphs\": [\"paragraph 1\", \"paragraph 2\"]}"
        )

        raw_resp, model_used = self._call_groq_json(
            client,
            status.model,
            fallback_models,
            temperature,
            system_prompt,
            validated_payload,
        )
        validated_paragraphs = validate_executive_summary_contract(
            raw_resp,
            request.stats,
            validated_payload,
            strict_aggregate_only=True,
        )

        if validated_paragraphs is None:
            return AIReportContent(
                provider_used="deterministic",
                model_name=model_used,
                mode_label="Deterministic Local-Only",
                executive_summary_paragraphs=None,
                finding_contextual_notes={},
                fallback_notices=[
                    "Groq Executive Summary failed factual/contract validation; used deterministic local Executive Summary."
                ],
            )

        return AIReportContent(
            provider_used="groq",
            model_name=model_used,
            mode_label=f"Groq-Assisted Executive Summary ({model_used}) + Deterministic Report",
            executive_summary_paragraphs=validated_paragraphs,
            finding_contextual_notes={},
            fallback_notices=[],
        )
