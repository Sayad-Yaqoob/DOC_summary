"""Local Matplotlib chart generator for severity distribution (thread-safe OO API)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure

from src.data_models import AnalysisStatistics


def generate_severity_chart(
    stats: AnalysisStatistics,
    output_image_path: str | Path,
    min_findings_for_chart: int = 2,
) -> Optional[Path]:
    """Render a compact, restrained severity distribution bar chart locally.

    Uses Matplotlib's object-oriented Figure + FigureCanvasAgg API so it is
    safe to execute from background UI worker threads without pyplot/Tkinter state.
    Returns the saved PNG path, or None if there are too few records for a meaningful chart.
    """
    if stats.total_findings < min_findings_for_chart:
        return None

    labels = ["Critical", "High", "Medium", "Low"]
    counts = [
        stats.critical_count,
        stats.high_count,
        stats.medium_count,
        stats.low_count,
    ]
    colors = ["#8B0000", "#C0392B", "#D68910", "#2471A3"]

    if stats.unknown_severity_count > 0:
        labels.append("Unknown")
        counts.append(stats.unknown_severity_count)
        colors.append("#5D6D7E")

    out_path = Path(output_image_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    fig = Figure(figsize=(6.2, 2.7), dpi=220, facecolor="white")
    FigureCanvasAgg(fig)
    ax = fig.add_subplot(111)
    bars = ax.bar(labels, counts, color=colors, width=0.52, edgecolor="#1F2937", linewidth=0.6)

    max_count = max(counts) if counts else 1
    ax.set_ylim(0, max_count * 1.22 + 0.5)
    ax.set_ylabel("Findings", fontsize=9.5, fontweight="bold", color="#1F2937")
    ax.set_title(
        f"Vulnerability Severity Distribution (Total: {stats.total_findings})",
        fontsize=10.5,
        fontweight="bold",
        color="#1B4332",
        pad=10,
    )

    ax.yaxis.grid(True, linestyle="--", alpha=0.45, color="#9CA3AF")
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#6B7280")
    ax.spines["bottom"].set_color("#6B7280")
    ax.tick_params(axis="both", labelsize=9, colors="#1F2937")

    for bar, count in zip(bars, counts):
        ax.text(
            bar.get_x() + bar.get_width() / 2.0,
            bar.get_height() + max(0.08, max_count * 0.03),
            str(count),
            ha="center",
            va="bottom",
            fontsize=9,
            fontweight="bold",
            color="#1F2937",
        )

    fig.tight_layout()
    fig.savefig(out_path, dpi=220, facecolor="white")
    return out_path
