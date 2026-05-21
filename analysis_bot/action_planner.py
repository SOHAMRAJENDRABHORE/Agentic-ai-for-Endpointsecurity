"""
Pick which forensic actions to run based on the Verdict.

This is rule-based (not LLM) — fast, deterministic, no extra API call.
The LLM gets used later for synthesis.
"""
from __future__ import annotations

from shared.schemas import Verdict, VerdictLabel, ForensicAction, IOC, IOCType
from shared.logger import get_logger

log = get_logger(__name__)


# Actions we always run (cheap, no external tools)
BASELINE = ["processes", "network", "persistence"]


def plan_actions(verdict: Verdict) -> list[ForensicAction]:
    """
    Return the list of forensic actions to dispatch for this Verdict.
    """
    actions: list[ForensicAction] = []

    # Always collect process + network + persistence baseline
    for name in BASELINE:
        actions.append(ForensicAction(name=name, params={}))

    # If verdict mentions file paths, inspect them
    file_paths = [i.value for i in verdict.iocs if i.type == IOCType.FILE_PATH]
    if file_paths:
        actions.append(ForensicAction(name="file_inspect", params={"paths": file_paths}))

    # For malicious/suspicious verdicts, run memory + binary RE
    if verdict.label in (VerdictLabel.MALICIOUS, VerdictLabel.SUSPICIOUS):
        actions.append(ForensicAction(name="memory_dump", params={}))
        # If any file_path IOC ends with .exe / .dll / no extension, RE it
        binaries = [
            p for p in file_paths
            if p.lower().endswith((".exe", ".dll", ".so", ".bin")) or "." not in p.split("/")[-1].split("\\")[-1]
        ]
        if binaries:
            actions.append(ForensicAction(name="binary_re", params={"binary_path": binaries[0]}))
        else:
            # Fall back to whatever sample is configured on the agent
            actions.append(ForensicAction(name="binary_re", params={}))

    log.info(f"Planned {len(actions)} actions for verdict {verdict.label.value}: "
             f"{[a.name for a in actions]}")
    return actions
