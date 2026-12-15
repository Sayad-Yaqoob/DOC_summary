"""Common AI provider contracts, status models, and normalized error types."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Literal, Optional

from pydantic import BaseModel, Field

from src.data_models import (
    AnalysisStatistics,
    AssessmentMetadata,
    ConsolidatedRecommendation,
    VulnerabilityFinding,
)

ProviderType = Literal["deterministic", "ollama", "groq"]


class AIProviderError(RuntimeError):
    """Base normalized exception raised by AI providers (never includes secrets)."""


class ProviderConfigurationError(AIProviderError):
    """Raised when provider credentials or configuration are missing/invalid."""


class ProviderConsentError(AIProviderError):
    """Raised when an external provider is invoked without explicit user consent."""


class ProviderUnavailableError(AIProviderError):
    """Raised when a configured provider service cannot be reached."""


class ProviderModelNotFoundError(AIProviderError):
    """Raised when the configured model tag is missing or inaccessible."""


class ProviderAuthenticationError(AIProviderError):
    """Raised when authentication with a provider fails."""


class ProviderRateLimitError(AIProviderError):
    """Raised when a provider rejects a request due to rate limiting."""


class ProviderNetworkError(AIProviderError):
    """Raised on network or timeout failure communicating with a provider."""


class ProviderResponseError(AIProviderError):
    """Raised when a provider returns an unusable or unexpected error response."""


class ProviderStatus(BaseModel):
    """Normalized availability and configuration status for any AI provider."""

    provider: ProviderType
    available: bool
    configured: bool
    model: str
    endpoint_or_mode: str
    requires_consent: bool
    is_local: bool
    status_message: str
    guidance: Optional[str] = None
    available_models: list[str] = Field(default_factory=list)


class AIReportRequest(BaseModel):
    """Inputs supplied to the ProviderManager (enforced per provider policy)."""

    metadata: AssessmentMetadata
    sorted_findings: list[VulnerabilityFinding]
    stats: AnalysisStatistics
    recommendations: list[ConsolidatedRecommendation] = Field(default_factory=list)
    privacy_consent_confirmed: bool = False


class AIReportContent(BaseModel):
    """Normalized, validated narrative content returned by any AI provider."""

    provider_used: ProviderType
    model_name: str
    mode_label: str
    executive_summary_paragraphs: Optional[list[str]] = None
    finding_contextual_notes: dict[int, str] = Field(default_factory=dict)
    fallback_notices: list[str] = Field(default_factory=list)


class BaseAIProvider(ABC):
    """Abstract interface implemented by Deterministic, Ollama, and Groq providers."""

    provider_type: ProviderType
    is_local: bool
    requires_consent: bool

    @abstractmethod
    def check_availability(self) -> ProviderStatus:
        """Check whether the provider and its configured model are ready."""

    @abstractmethod
    def generate_report_content(self, request: AIReportRequest) -> AIReportContent:
        """Generate structured, validated narrative content for the report."""
