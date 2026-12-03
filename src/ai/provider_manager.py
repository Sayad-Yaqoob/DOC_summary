"""Provider-independent manager coordinating Deterministic, Ollama, and Groq providers."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

from src.ai.base_provider import (
    AIReportContent,
    AIReportRequest,
    BaseAIProvider,
    ProviderStatus,
    ProviderType,
)
from src.ai.deterministic_provider import DeterministicProvider
from src.ai.groq_provider import GroqProvider
from src.ai.ollama_provider import OllamaProvider


class ProviderManager:
    """Routes availability checks and report narrative generation to the selected provider."""

    def __init__(
        self,
        project_root: Path,
        settings: dict[str, Any],
        ollama_base_url: Optional[str] = None,
        ollama_model: Optional[str] = None,
        ollama_http_factory: Optional[Callable[..., Any]] = None,
        groq_client_factory: Optional[Callable[..., Any]] = None,
    ) -> None:
        self._providers: dict[ProviderType, BaseAIProvider] = {
            "deterministic": DeterministicProvider(),
            "ollama": OllamaProvider(
                project_root=project_root,
                settings=settings,
                base_url_override=ollama_base_url,
                model_override=ollama_model,
                http_client_factory=ollama_http_factory,
            ),
            "groq": GroqProvider(
                project_root=project_root,
                settings=settings,
                client_factory=groq_client_factory,
            ),
        }

    def get_provider(self, provider_type: ProviderType) -> BaseAIProvider:
        if provider_type not in self._providers:
            raise ValueError(f"Unsupported AI provider: {provider_type}")
        return self._providers[provider_type]

    def check_provider(self, provider_type: ProviderType) -> ProviderStatus:
        return self.get_provider(provider_type).check_availability()

    def generate_content(
        self,
        provider_type: ProviderType,
        request: AIReportRequest,
    ) -> AIReportContent:
        """Execute content generation strictly with the selected provider (never silently switching)."""
        provider = self.get_provider(provider_type)
        return provider.generate_report_content(request)
