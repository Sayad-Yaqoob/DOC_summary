"""Local Ollama HTTP API adapter (loopback-only by default, zero auto-downloads)."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Callable, Optional

import httpx
from dotenv import dotenv_values, load_dotenv

from src.ai.base_provider import (
    AIReportContent,
    AIReportRequest,
    BaseAIProvider,
    ProviderConfigurationError,
    ProviderModelNotFoundError,
    ProviderNetworkError,
    ProviderResponseError,
    ProviderStatus,
    ProviderType,
    ProviderUnavailableError,
)
from src.ai.content_validator import (
    validate_executive_summary_contract,
    validate_finding_context_batch,
)
from src.ai.groq_provider import build_aggregate_groq_payload
from src.ai.privacy_policy import PrivacyViolationError, validate_ollama_base_url
from src.data_models import clean_display

DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "auto"
DEFAULT_PREFERRED_OLLAMA_MODELS: tuple[str, ...] = (
    "llama3.1:8b",
    "llama3.2",
    "llama3.1",
    "qwen2.5:7b",
    "mistral",
)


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


def _match_installed_model(
    configured_model: str,
    installed_names: list[str],
    preferred_models: Optional[list[str] | tuple[str, ...]] = None,
) -> Optional[str]:
    target = configured_model.strip()
    if not target or not installed_names:
        return None

    if target.lower() in ("auto", "auto-detect"):
        for pref in (preferred_models or DEFAULT_PREFERRED_OLLAMA_MODELS):
            matched = _match_installed_model(pref, installed_names)
            if matched:
                return matched
        return installed_names[0]

    # Normalize space-separated tag input like "llama3.1 8b" -> "llama3.1:8b"
    normalized_candidates = [target]
    if " " in target and ":" not in target:
        parts = target.split()
        if len(parts) == 2:
            normalized_candidates.append(f"{parts[0]}:{parts[1]}")

    for cand in normalized_candidates:
        for name in installed_names:
            if name == cand:
                return name
        cand_lower = cand.lower()
        for name in installed_names:
            if name.lower() == cand_lower:
                return name
        if ":" not in cand:
            cand_latest = f"{cand_lower}:latest"
            for name in installed_names:
                if name.lower() == cand_latest:
                    return name
            cand_prefix = f"{cand_lower}:"
            for name in installed_names:
                if name.lower().startswith(cand_prefix):
                    return name
    return None


class OllamaProvider(BaseAIProvider):
    """Local Ollama AI provider communicating over loopback HTTP (/api/tags, /api/chat)."""

    provider_type: ProviderType = "ollama"
    is_local: bool = True
    requires_consent: bool = False

    def __init__(
        self,
        project_root: Path,
        settings: dict[str, Any],
        base_url_override: Optional[str] = None,
        model_override: Optional[str] = None,
        http_client_factory: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.project_root = project_root
        self.settings = settings
        self.base_url_override = base_url_override
        self.model_override = model_override
        self.http_client_factory = http_client_factory

    def _resolve_config(self) -> tuple[str, str, float, float, bool]:
        env_path = self.project_root / ".env"
        env_vals: dict[str, Optional[str]] = {}
        if env_path.is_file():
            load_dotenv(dotenv_path=env_path, override=False)
            env_vals = dotenv_values(env_path)

        ollama_cfg = self.settings.get("ai", {}).get("ollama", {})
        base_url = (
            self.base_url_override
            or os.environ.get("OLLAMA_BASE_URL")
            or env_vals.get("OLLAMA_BASE_URL")
            or ollama_cfg.get("base_url")
            or DEFAULT_OLLAMA_BASE_URL
        )
        model = (
            self.model_override
            or os.environ.get("OLLAMA_MODEL")
            or env_vals.get("OLLAMA_MODEL")
            or ollama_cfg.get("model")
            or DEFAULT_OLLAMA_MODEL
        )
        temperature = float(ollama_cfg.get("temperature", 0.2))
        timeout_sec = float(ollama_cfg.get("timeout_seconds", 60))
        allow_remote = bool(ollama_cfg.get("allow_remote_host", False))
        return str(base_url).strip(), str(model).strip(), temperature, timeout_sec, allow_remote

    def _make_client(self, timeout_sec: float) -> Any:
        if self.http_client_factory is not None:
            return self.http_client_factory(timeout=timeout_sec)
        return httpx.Client(timeout=timeout_sec)

    def check_availability(self) -> ProviderStatus:
        raw_url, model, _, timeout_sec, allow_remote = self._resolve_config()
        try:
            base_url = validate_ollama_base_url(raw_url, allow_remote_host=allow_remote)
        except PrivacyViolationError as exc:
            return ProviderStatus(
                provider="ollama",
                available=False,
                configured=False,
                model=model,
                endpoint_or_mode=raw_url,
                requires_consent=False,
                is_local=True,
                status_message=str(exc),
                guidance="Configure OLLAMA_BASE_URL to http://127.0.0.1:11434 in .env or config/settings.json.",
            )

        if not model:
            return ProviderStatus(
                provider="ollama",
                available=False,
                configured=False,
                model="",
                endpoint_or_mode=base_url,
                requires_consent=False,
                is_local=True,
                status_message="Ollama model tag is not configured.",
                guidance="Set OLLAMA_MODEL in .env or ai.ollama.model in config/settings.json.",
            )

        try:
            with self._make_client(min(timeout_sec, 10.0)) as client:
                resp = client.get(f"{base_url}/api/tags")
                resp.raise_for_status()
                data = resp.json()
        except httpx.TimeoutException:
            return ProviderStatus(
                provider="ollama",
                available=False,
                configured=True,
                model=model,
                endpoint_or_mode=base_url,
                requires_consent=False,
                is_local=True,
                status_message=f"Timed out connecting to local Ollama at {base_url}.",
                guidance="Ensure the Ollama service is running (`ollama serve`) and responsive.",
            )
        except (httpx.ConnectError, httpx.HTTPError):
            return ProviderStatus(
                provider="ollama",
                available=False,
                configured=True,
                model=model,
                endpoint_or_mode=base_url,
                requires_consent=False,
                is_local=True,
                status_message=f"Ollama service is not reachable at {base_url}.",
                guidance="Install Ollama and start the local service (`ollama serve`).",
            )
        except ValueError:
            return ProviderStatus(
                provider="ollama",
                available=False,
                configured=True,
                model=model,
                endpoint_or_mode=base_url,
                requires_consent=False,
                is_local=True,
                status_message="Ollama returned invalid JSON from /api/tags.",
                guidance="Verify Ollama is running properly on the configured loopback port.",
            )

        installed_names = [
            str(item.get("name") or item.get("model") or "").strip()
            for item in (data.get("models") or [])
            if isinstance(item, dict) and str(item.get("name") or item.get("model") or "").strip()
        ]
        preferred = self.settings.get("ai", {}).get("ollama", {}).get("preferred_models")
        detected = _match_installed_model(model, installed_names, preferred_models=preferred)
        if not detected:
            if model.lower() in ("auto", "auto-detect"):
                return ProviderStatus(
                    provider="ollama",
                    available=False,
                    configured=True,
                    model=model,
                    endpoint_or_mode=base_url,
                    requires_consent=False,
                    is_local=True,
                    status_message=f"Ollama is running at {base_url}, but no models are installed locally.",
                    guidance="Pull a local model first, e.g.: ollama pull llama3.1:8b",
                    available_models=[],
                )
            avail_hint = (
                f" Installed model(s): {', '.join(installed_names)}."
                if installed_names
                else ""
            )
            return ProviderStatus(
                provider="ollama",
                available=False,
                configured=True,
                model=model,
                endpoint_or_mode=base_url,
                requires_consent=False,
                is_local=True,
                status_message=f"Ollama is running at {base_url}, but model '{model}' is not installed.",
                guidance=f"Download the model locally on the target machine with: ollama pull {model}.{avail_hint}",
                available_models=installed_names,
            )

        return ProviderStatus(
            provider="ollama",
            available=True,
            configured=True,
            model=detected,
            endpoint_or_mode=base_url,
            requires_consent=False,
            is_local=True,
            status_message=f"Connected to local Ollama ({base_url}); active model '{detected}'.",
            available_models=installed_names,
        )

    def _chat_json(
        self,
        client: Any,
        base_url: str,
        model: str,
        temperature: float,
        system_prompt: str,
        user_payload: dict[str, Any],
    ) -> dict[str, Any]:
        req_body = {
            "model": model,
            "stream": False,
            "format": "json",
            "options": {"temperature": temperature},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
            ],
        }
        try:
            resp = client.post(f"{base_url}/api/chat", json=req_body)
            resp.raise_for_status()
            body = resp.json()
        except httpx.TimeoutException:
            raise ProviderNetworkError(
                f"Local Ollama inference timed out while using model '{model}'."
            ) from None
        except httpx.ConnectError:
            raise ProviderUnavailableError(
                f"Lost connection to local Ollama service at {base_url}."
            ) from None
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code if exc.response is not None else "error"
            if status == 404:
                raise ProviderModelNotFoundError(
                    f"Ollama model '{model}' was not found. Run: ollama pull {model}"
                ) from None
            raise ProviderResponseError(f"Ollama returned HTTP {status} during inference.") from None
        except (httpx.HTTPError, ValueError):
            raise ProviderResponseError("Ollama returned an invalid HTTP/JSON response.") from None

        content = ""
        if isinstance(body, dict):
            msg = body.get("message")
            if isinstance(msg, dict):
                content = str(msg.get("content") or "")
            elif "response" in body:
                content = str(body.get("response") or "")
        return _extract_json_dict(content)

    def generate_report_content(self, request: AIReportRequest) -> AIReportContent:
        raw_url, _, temperature, timeout_sec, allow_remote = self._resolve_config()
        try:
            base_url = validate_ollama_base_url(raw_url, allow_remote_host=allow_remote)
        except PrivacyViolationError as exc:
            raise ProviderConfigurationError(str(exc)) from None

        status = self.check_availability()
        if not status.available:
            if "not installed" in status.status_message.lower():
                raise ProviderModelNotFoundError(
                    f"{status.status_message} {status.guidance or ''}".strip()
                )
            raise ProviderUnavailableError(
                f"{status.status_message} {status.guidance or ''}".strip()
            )

        detected_model = status.model
        agg_payload = build_aggregate_groq_payload(request.sorted_findings, request.stats)
        fallback_notices: list[str] = []

        exec_system_prompt = (
            "You are a senior cybersecurity assessment report writer assisting PKCERT locally. "
            "Draft a concise Executive Summary grounded strictly in the provided assessment statistics. "
            "RULES: 1) Include exact total_findings and accurate severity counts/percentages. "
            "2) Do not invent vulnerabilities, endpoints, URLs, or impacts. "
            "3) Do not output markdown headings or code fences. "
            "Respond strictly as JSON: {\"executive_summary_paragraphs\": [\"paragraph 1\", \"paragraph 2\"]}"
        )
        exec_user_payload = {
            "target_type": request.metadata.target_type,
            "assessment_type": request.metadata.assessment_type,
            "statistics": agg_payload.model_dump(),
        }

        finding_notes: dict[int, str] = {}
        with self._make_client(timeout_sec) as client:
            raw_exec = self._chat_json(
                client,
                base_url,
                detected_model,
                temperature,
                exec_system_prompt,
                exec_user_payload,
            )
            exec_paragraphs = validate_executive_summary_contract(
                raw_exec,
                request.stats,
                agg_payload,
                strict_aggregate_only=True,
            )
            if exec_paragraphs is None:
                fallback_notices.append(
                    "Ollama Executive Summary failed contract validation; used deterministic local Executive Summary."
                )

            # Local-only contextual narrative refinement (findings remain strictly on loopback machine)
            if request.sorted_findings:
                ctx_system_prompt = (
                    "You are a senior cybersecurity analyst writing concise 1-2 sentence contextual notes "
                    "for individual findings in a local PKCERT report. "
                    "RULES: 1) Preserve exact report_number integers. "
                    "2) Do not use markdown code fences, headings, or invent endpoints/CVEs. "
                    "Respond strictly as JSON: {\"findings\": [{\"report_number\": 1, \"contextual_note\": \"...\"}]}"
                )
                batch_size = 8
                for start in range(0, len(request.sorted_findings), batch_size):
                    chunk = request.sorted_findings[start : start + batch_size]
                    expected_nums: set[int] = set()
                    chunk_items = []
                    for idx_offset, f in enumerate(chunk):
                        r_num = f.report_number if f.report_number is not None else (start + idx_offset + 1)
                        expected_nums.add(r_num)
                        chunk_items.append(
                            {
                                "report_number": r_num,
                                "vulnerability_name": f.display_name,
                                "severity": f.display_severity,
                                "cwe": clean_display(f.ref_cwe),
                                "impact_summary": clean_display(f.description)[:600],
                            }
                        )
                    raw_ctx = self._chat_json(
                        client,
                        base_url,
                        detected_model,
                        temperature,
                        ctx_system_prompt,
                        {"findings": chunk_items},
                    )
                    accepted, batch_notices = validate_finding_context_batch(raw_ctx, expected_nums)
                    finding_notes.update(accepted)
                    fallback_notices.extend(batch_notices)

        return AIReportContent(
            provider_used="ollama",
            model_name=detected_model,
            mode_label=f"Ollama Local ({detected_model})",
            executive_summary_paragraphs=exec_paragraphs,
            finding_contextual_notes=finding_notes,
            fallback_notices=fallback_notices,
        )
