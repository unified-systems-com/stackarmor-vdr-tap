"""Reading a sealed run report in tests (req-tap-cares-run-report): the summary and one level's diagnostics."""

from __future__ import annotations

from typing import Any

from tap_cares.run_report import summary_of

__all__ = ["entries", "summary_of"]


def entries(job: Any, level: str) -> list[dict[str, Any]]:
    """The stored diagnostics of one level (`info`, `warn` or `error`) on a closed job's report."""
    return list(((job.report or {}).get("diagnostics") or {}).get(level, {}).get("entries", []))
