"""Optional Groq Executive Summary generator with strict aggregate-only privacy.

Architecture guarantee:
- Groq receives ONLY approved aggregate statistics (total_findings, severity_distribution,
  severity_percentages, and generic non-identifying vulnerability_categories).
- Groq generates ONLY high-level Executive Summary paragraphs.
- Python performs all CSV parsing, analysis, CVSS handling, tables, DOCX/PDF generation,
  factual verification, and integrity checks locally.
- Never logs API keys, outgoing payloads, or sensitive assessment content.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Optional

import groq
from dotenv import dotenv_values, load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from src.data_models import AnalysisStatistics, VulnerabilityFinding
from src.privacy_guard import (
    OutboundGroqPayload,
    validate_outbound_groq_payload,
)

DEFAULT_GROQ_MODEL = "openai/gpt-oss-20b"
DEFAULT_FALLBACK_MODELS: tuple[str, ...] = (
    "openai/gpt-oss-120b",
    "qwen/qwen3.8-27b",
    "llama-3.3-70b-versatile",
)
PLACEHOLDER_KEYS = {"", "your_api_key_here", "replace_with_your_key", "changeme"}

_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_CVE_CWE_RE = re.compile(r"\b(?:CVE-\d{4}-\d+|CWE-\d+)\b", re.IGNORECASE)
_CVSS_VEC_RE = re.compile(r"CVSS:\d+\.\d+/", re.IGNORECASE)
_CODE_HINT_RE = re.compile(r"<script|\$_GET|\$_POST|SELECT\s+\*\s+FROM", re.IGNORECASE)


class GroqIntegrationError(RuntimeError):
    """Base error for Groq availability/configuration failures (never contains secrets)."""


class GroqConfigurationError(GroqIntegrationError):
    """Raised when GROQ_API_KEY is missing or still a placeholder."""


class GroqConsentError(GroqIntegrationError):
    """Raised when Groq is requested without explicit user privacy consent."""


class GroqAuthenticationError(GroqIntegrationError):
    """Raised when Groq rejects the configured API key."""


class GroqRateLimitError(GroqIntegrationError):
    """Raised when Groq rate limits the request."""


class GroqNetworkError(GroqIntegrationError):
    """Raised on Groq network, DNS, or timeout failure."""


class GroqServiceError(GroqIntegrationError):
    """Raised for other non-recoverable Groq API service failures."""


class GroqConfigStatus(BaseModel):
    """Safe configuration inspection status (never exposes the API key)."""

    configured: bool
    model: str
    env_file_exists: bool
    status_message: str


class GroqExecutiveSummaryResponse(BaseModel):
    """Validated structured response for high-level Executive Summary only."""

    model_config = ConfigDict(extra="forbid")

    executive_summary_paragraphs: list[str] = Field(min_length=1, max_length=4)


class GroqNarrativeResult(BaseModel):
    """Validated Groq Executive Summary output ready for ReportDocumentModel."""

    used_groq: bool = True
    model_name: str
    executive_summary_paragraphs: Optional[list[str]] = None
    fallback_notices: list[str] = Field(default_factory=list)


def get_groq_settings(settings: dict[str, Any]) -> dict[str, Any]:
    return settings.get("privacy", {}).get("groq", {})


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
    resolved = env_key or file_key
    return resolved, env_exists


def check_groq_configuration(project_root: Path, settings: dict[str, Any]) -> GroqConfigStatus:
    """Inspect Groq API key and model configuration safely without logging secrets."""
    groq_cfg = get_groq_settings(settings)
    model = str(groq_cfg.get("model") or DEFAULT_GROQ_MODEL).strip() or DEFAULT_GROQ_MODEL
    api_key, env_exists = resolve_groq_api_key(project_root)
    env_path = project_root / ".env"

    if not api_key:
        if not env_exists:
            msg = (
                f"Not configured (.env file not found at {env_path}; "
                "copy .env.example to .env and set GROQ_API_KEY)"
            )
        else:
            msg = (
                f"Not configured (GROQ_API_KEY is missing or still set to placeholder in {env_path})"
            )
        return GroqConfigStatus(
            configured=False,
            model=model,
            env_file_exists=env_exists,
            status_message=msg,
        )

    source_note = f".env at {env_path}" if env_path.is_file() else "environment variable"
    return GroqConfigStatus(
        configured=True,
        model=model,
        env_file_exists=env_exists,
        status_message=f"Configured (GROQ_API_KEY loaded from {source_note}; model: {model})",
    )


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
) -> dict[str, Any]:
    """Build strictly aggregate, non-identifying statistics from Python ground truth."""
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
    if total == 0:
        categories = {"other": 0}
    else:
        categories = {k: int(v) for k, v in sorted(cat_counts.items()) if v > 0}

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
    validated: OutboundGroqPayload = validate_outbound_groq_payload(raw_payload)
    return validated.model_dump()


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


def _call_groq_json(
    client: Any,
    model: str,
    fallback_models: list[str],
    temperature: float,
    system_prompt: str,
    validated_payload: OutboundGroqPayload,
) -> tuple[dict[str, Any], str]:
    """Execute a Groq chat completion request after final payload validation.

    Returns (parsed_json_dict, model_used). Retries across configured fallback_models
    only if a model returns NotFoundError (404) / PermissionDeniedError (403).
    """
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
                # Some reasoning/open models may reject response_format=json_object; retry plain text JSON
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
                raise GroqServiceError("Groq API returned an unexpected empty response structure.") from None
            return _extract_json_dict(content), candidate_model
        except groq.AuthenticationError:
            raise GroqAuthenticationError(
                "Groq authentication failed. Verify that GROQ_API_KEY in .env is valid and active."
            ) from None
        except groq.RateLimitError:
            raise GroqRateLimitError(
                "Groq API rate limit reached. Please retry shortly or continue in deterministic local-only mode."
            ) from None
        except (groq.APIConnectionError, groq.APITimeoutError):
            raise GroqNetworkError(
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
            raise GroqServiceError(
                f"Groq API returned an error ({detail}). Check model name '{candidate_model}' and account status."
            ) from None

    status_code = getattr(last_api_error, "status_code", None)
    detail = f"HTTP {status_code}" if status_code else "404"
    raise GroqServiceError(
        f"None of the configured Groq models are accessible ({detail}). Update privacy.groq.model in config/settings.json."
    )


def validate_executive_summary_response(
    raw_dict: dict[str, Any],
    stats: AnalysisStatistics,
    payload: OutboundGroqPayload,
) -> Optional[list[str]]:
    """Validate structure, numerical accuracy, and absence of hallucinated specifics."""
    try:
        parsed = GroqExecutiveSummaryResponse.model_validate(raw_dict)
    except ValidationError:
        return None

    paragraphs = [p.strip() for p in parsed.executive_summary_paragraphs if p.strip()]
    if not paragraphs or any(len(p) < 20 for p in paragraphs):
        return None

    joined = " ".join(paragraphs)

    # Must cite exact total findings
    if str(stats.total_findings) not in joined:
        return None

    # Reject unsupported specific technical claims (URLs, IPs, emails, CVEs, CWEs, CVSS vectors, code)
    for pattern in (_URL_RE, _IPV4_RE, _EMAIL_RE, _CVE_CWE_RE, _CVSS_VEC_RE, _CODE_HINT_RE):
        if pattern.search(joined):
            return None

    # Verify severity-associated integers match local statistics
    sev_expected = {
        "critical": stats.critical_count,
        "high": stats.high_count,
        "medium": stats.medium_count,
        "low": stats.low_count,
        "unknown": stats.unknown_severity_count,
    }
    for sev_word, expected_val in sev_expected.items():
        # Match "<num> critical" (avoid matching percentage like "20% critical")
        for m in re.finditer(rf"(?<![\d.])(\d+)(?!\s*%|\.\d)\s+{sev_word}\b", joined, re.IGNORECASE):
            if int(m.group(1)) != expected_val:
                return None

    # Build allowed numeric values set from local statistics
    allowed_ints: set[int] = {
        stats.total_findings,
        stats.critical_count,
        stats.high_count,
        stats.medium_count,
        stats.low_count,
        stats.unknown_severity_count,
        100,
    }
    for cat_cnt in payload.vulnerability_categories.values():
        allowed_ints.add(cat_cnt)

    pct_map = payload.severity_percentages.model_dump()
    allowed_pct_floats: set[float] = set(pct_map.values())
    for pv in pct_map.values():
        allowed_ints.add(int(pv))
        allowed_ints.add(int(round(pv)))

    # Validate percentages mentioned in text
    for m in re.finditer(r"\b(\d+(?:\.\d+)?)\s*%", joined):
        val = float(m.group(1))
        if not any(abs(val - allowed) <= 0.51 for allowed in (allowed_pct_floats | {100.0, 0.0})):
            return None

    # Validate finding/vulnerability counts cited next to finding nouns
    for m in re.finditer(
        r"\b(\d+)\s+(?:total\s+)?(?:findings?|vulnerabilit(?:y|ies)|issues?|exposures?)\b",
        joined,
        re.IGNORECASE,
    ):
        if int(m.group(1)) not in allowed_ints:
            return None

    # Reject any standalone numbers > 10 not grounded in local stats/percentages
    for m in re.finditer(r"\b(\d+(?:\.\d+)?)\b", joined):
        raw_num = m.group(1)
        if "." in raw_num:
            val_f = float(raw_num)
            if not any(abs(val_f - allowed) <= 0.11 for allowed in allowed_pct_floats):
                return None
        else:
            val_i = int(raw_num)
            if val_i > 10 and val_i not in allowed_ints:
                return None

    return paragraphs


def generate_groq_narratives(
    project_root: Path,
    settings: dict[str, Any],
    sorted_findings: list[VulnerabilityFinding],
    stats: AnalysisStatistics,
    privacy_consent_confirmed: bool,
    client_factory: Optional[Callable[..., Any]] = None,
) -> GroqNarrativeResult:
    """Generate a validated, aggregate-only Executive Summary using Groq.

    - Requires explicit privacy_consent_confirmed=True.
    - Constructs and validates OutboundGroqPayload strictly from the approved allowlist.
    - Raises GroqConfigurationError / Authentication / RateLimit / Network / ServiceError
      when Groq is unavailable (callers must never silently switch modes).
    - Rejects malformed or factually inconsistent LLM responses and falls back to
      the deterministic local Executive Summary.
    """
    if not privacy_consent_confirmed:
        raise GroqConsentError(
            "Explicit user confirmation of the Groq privacy disclosure is required before transmitting aggregate statistics."
        )

    cfg_status = check_groq_configuration(project_root, settings)
    api_key, _ = resolve_groq_api_key(project_root)
    if not cfg_status.configured or not api_key:
        raise GroqConfigurationError(cfg_status.status_message)

    groq_cfg = get_groq_settings(settings)
    model = cfg_status.model
    fallback_models = list(groq_cfg.get("fallback_models") or DEFAULT_FALLBACK_MODELS)
    temperature = float(groq_cfg.get("temperature", 0.2))
    timeout_sec = float(groq_cfg.get("timeout_seconds", 45))

    # Build and enforce strict outbound allowlist validation BEFORE creating/calling client
    payload_dict = build_aggregate_groq_payload(sorted_findings=sorted_findings, stats=stats)
    validated_payload = validate_outbound_groq_payload(payload_dict)

    client = (
        client_factory(api_key=api_key, timeout=timeout_sec)
        if client_factory is not None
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

    raw_resp, model_used = _call_groq_json(
        client, model, fallback_models, temperature, system_prompt, validated_payload
    )
    validated_paragraphs = validate_executive_summary_response(raw_resp, stats, validated_payload)

    if validated_paragraphs is None:
        return GroqNarrativeResult(
            used_groq=False,
            model_name=model_used,
            executive_summary_paragraphs=None,
            fallback_notices=[
                "Groq Executive Summary failed factual/schema validation; used deterministic local Executive Summary."
            ],
        )

    return GroqNarrativeResult(
        used_groq=True,
        model_name=model_used,
        executive_summary_paragraphs=validated_paragraphs,
        fallback_notices=[],
    )
