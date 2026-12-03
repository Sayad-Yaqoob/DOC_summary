"""Backward-compatible wrapper around src.ai.groq_provider."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

from pydantic import BaseModel, Field

from src.ai.base_provider import (
    AIProviderError,
    AIReportRequest,
    ProviderAuthenticationError,
    ProviderConfigurationError,
    ProviderConsentError,
    ProviderNetworkError,
    ProviderRateLimitError,
    ProviderResponseError,
)
from src.ai.content_validator import validate_executive_summary_contract
from src.ai.groq_provider import (
    DEFAULT_FALLBACK_MODELS,
    DEFAULT_GROQ_MODEL,
    GroqProvider,
    build_aggregate_groq_payload as _build_payload_model,
    resolve_groq_api_key,
)
from src.ai.privacy_policy import OutboundGroqPayload
from src.data_models import AnalysisStatistics, AssessmentMetadata, VulnerabilityFinding

# Preserve historical exception hierarchy & names for existing callers/tests.
GroqIntegrationError = AIProviderError
GroqConfigurationError = ProviderConfigurationError
GroqConsentError = ProviderConsentError
GroqAuthenticationError = ProviderAuthenticationError
GroqRateLimitError = ProviderRateLimitError
GroqNetworkError = ProviderNetworkError
GroqServiceError = ProviderResponseError


class GroqConfigStatus(BaseModel):
    """Safe configuration inspection status (never exposes the API key)."""

    configured: bool
    model: str
    env_file_exists: bool
    status_message: str


class GroqNarrativeResult(BaseModel):
    """Validated Groq Executive Summary output ready for ReportDocumentModel."""

    used_groq: bool = True
    model_name: str
    executive_summary_paragraphs: Optional[list[str]] = None
    fallback_notices: list[str] = Field(default_factory=list)


def check_groq_configuration(project_root: Path, settings: dict[str, Any]) -> GroqConfigStatus:
    provider = GroqProvider(project_root=project_root, settings=settings)
    status = provider.check_availability()
    env_exists = (project_root / ".env").is_file()
    return GroqConfigStatus(
        configured=status.configured,
        model=status.model,
        env_file_exists=env_exists,
        status_message=status.status_message,
    )


def build_aggregate_groq_payload(
    sorted_findings: list[VulnerabilityFinding],
    stats: AnalysisStatistics,
) -> dict[str, Any]:
    return _build_payload_model(sorted_findings=sorted_findings, stats=stats).model_dump()


def validate_executive_summary_response(
    raw_dict: dict[str, Any],
    stats: AnalysisStatistics,
    payload: OutboundGroqPayload,
) -> Optional[list[str]]:
    return validate_executive_summary_contract(raw_dict, stats, payload, strict_aggregate_only=True)


def generate_groq_narratives(
    project_root: Path,
    settings: dict[str, Any],
    sorted_findings: list[VulnerabilityFinding],
    stats: AnalysisStatistics,
    privacy_consent_confirmed: bool,
    client_factory: Optional[Callable[..., Any]] = None,
) -> GroqNarrativeResult:
    provider = GroqProvider(
        project_root=project_root,
        settings=settings,
        client_factory=client_factory,
    )
    req = AIReportRequest(
        metadata=AssessmentMetadata(),
        sorted_findings=sorted_findings,
        stats=stats,
        privacy_consent_confirmed=privacy_consent_confirmed,
    )
    content = provider.generate_report_content(req)
    return GroqNarrativeResult(
        used_groq=content.provider_used == "groq",
        model_name=content.model_name,
        executive_summary_paragraphs=content.executive_summary_paragraphs,
        fallback_notices=content.fallback_notices,
    )


__all__ = [
    "DEFAULT_FALLBACK_MODELS",
    "DEFAULT_GROQ_MODEL",
    "GroqAuthenticationError",
    "GroqConfigStatus",
    "GroqConfigurationError",
    "GroqConsentError",
    "GroqIntegrationError",
    "GroqNarrativeResult",
    "GroqNetworkError",
    "GroqRateLimitError",
    "GroqServiceError",
    "build_aggregate_groq_payload",
    "check_groq_configuration",
    "generate_groq_narratives",
    "resolve_groq_api_key",
    "validate_executive_summary_response",
]
