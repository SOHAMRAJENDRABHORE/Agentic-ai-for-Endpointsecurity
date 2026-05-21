"""
Action Bot main entry point.

Two modes:
  - auto:    map → execute all
  - manual:  map → return plan → wait for caller to filter → execute
"""
from __future__ import annotations

from typing import Callable
from datetime import datetime, timezone
from shared.schemas import AnalysisReport
from shared.logger import get_logger
from .mapper import map_recommendations
from .executor import execute

log = get_logger(__name__)


def plan(report: AnalysisReport) -> list[dict]:
    """Return the list of mapped actions WITHOUT executing them."""
    return map_recommendations(report)


def act(
    report: AnalysisReport,
    agent_id: str,
    mode: str = "manual",
    approved_actions: list[dict] | None = None,
    timeout: int = 120,
    progress_cb: Callable[[str, dict], None] | None = None,
) -> dict:
    """
    Args:
        report: AnalysisReport from Analysis Bot
        agent_id: endpoint to act on
        mode: 'auto' = run all mapped actions; 'manual' = run only approved_actions
        approved_actions: required if mode='manual', list of action dicts from plan()

    Returns:
        {
          "alert_id": ...,
          "mode": ...,
          "planned": [...],
          "executed": [...],
          "job_id": ...,
          "status": ...,
          "results": [...]
        }
    """
    def _emit(stage: str, data: dict):
        if progress_cb:
            progress_cb(stage, data)

    log.info(f"=== Action Bot start: alert={report.alert_id} mode={mode} ===")
    _emit("start", {"alert_id": report.alert_id, "mode": mode})

    planned = map_recommendations(report)
    _emit("planned", {"actions": planned})

    if mode == "auto":
        to_run = planned
    elif mode == "manual":
        if approved_actions is None:
            raise ValueError("manual mode requires approved_actions")
        to_run = approved_actions
    else:
        raise ValueError(f"unknown mode: {mode}")

    _emit("executing", {"actions": to_run})
    exec_result = execute(agent_id, to_run, alert_id=report.alert_id, timeout=timeout)
    _emit("done", exec_result)

    log.info(f"=== Action Bot done: status={exec_result['status']} ===")
    return {
        "alert_id": report.alert_id,
        "mode": mode,
        "planned": planned,
        "executed": to_run,
        "executed_at": datetime.now(timezone.utc).isoformat(),
        **exec_result,
    }