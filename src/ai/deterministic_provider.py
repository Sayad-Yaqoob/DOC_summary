"""Deterministic Python provider (zero AI, zero network calls)."""

from __future__ import annotations

from src.ai.base_provider import (
    AIReportContent,
    AIReportRequest,
    BaseAIProvider,
    ProviderStatus,
    ProviderType,
)


class DeterministicProvider(BaseAIProvider):
    """Rule-based local report content provider requiring no AI or connectivity."""

    provider_type: ProviderType = "deterministic"
    is_local: bool = True
    requires_consent: bool = False

    def check_availability(self) -> ProviderStatus:
        return ProviderStatus(
            provider="deterministic",
            available=True,
            configured=True,
            model="rule-based",
            endpoint_or_mode="Local Python Templates",
            requires_consent=False,
            is_local=True,
            status_message="Ready (100% local deterministic generation; no AI model required)",
        )

    def generate_report_content(self, request: AIReportRequest) -> AIReportContent:
        return AIReportContent(
            provider_used="deterministic",
            model_name="rule-based",
            mode_label="Deterministic Local-Only",
            executive_summary_paragraphs=None,
            finding_contextual_notes={},
            fallback_notices=[],
        )
