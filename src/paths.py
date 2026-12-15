"""Runtime and bundled resource path resolution (source tree & PyInstaller .exe)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional


def is_frozen() -> bool:
    """Return True when running from a frozen executable (e.g., PyInstaller)."""
    return bool(getattr(sys, "frozen", False))


def get_bundle_root() -> Path:
    """Return the root containing bundled static assets (sys._MEIPASS when frozen)."""
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass).resolve()
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_runtime_root() -> Path:
    """Return the writable application directory (executable folder when frozen, repo root otherwise)."""
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def resolve_resource_path(
    relative_or_abs: str | Path,
    runtime_root: Optional[Path] = None,
) -> Path:
    """Resolve a resource path, checking runtime_root first and falling back to bundle_root."""
    candidate = Path(relative_or_abs)
    if candidate.is_absolute():
        return candidate
    rt_root = runtime_root or get_runtime_root()
    rt_candidate = rt_root / candidate
    if rt_candidate.exists():
        return rt_candidate
    bundle_candidate = get_bundle_root() / candidate
    if bundle_candidate.exists():
        return bundle_candidate
    return rt_candidate
