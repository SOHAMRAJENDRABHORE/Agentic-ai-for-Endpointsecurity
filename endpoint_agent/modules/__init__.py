"""
Forensic modules: each is a function `run(params: dict) -> dict`.

To add a new module:
  1. Create a function in one of these files
  2. Register it in REGISTRY below

The agent looks up handlers by action name.
"""
from __future__ import annotations

from typing import Callable

from . import processes, network, persistence, file_inspect, memory, binary_re, actions

REGISTRY: dict[str, Callable[[dict], dict]] = {
    # Forensic collection
    "processes": processes.run,
    "network": network.run,
    "persistence": persistence.run,
    "file_inspect": file_inspect.run,
    "memory_dump": memory.run,
    "binary_re": binary_re.run,
    # Remediation (reversible, evidence-preserving)
    "isolate_endpoint": actions.make_runner(actions.isolate_endpoint),
    "unisolate_endpoint": actions.make_runner(actions.unisolate_endpoint),
    "block_ip": actions.make_runner(actions.block_ip),
    "block_domain": actions.make_runner(actions.block_domain),
    "quarantine_file": actions.make_runner(actions.quarantine_file),
    "disable_user": actions.make_runner(actions.disable_user),
    "snapshot_process": actions.make_runner(actions.snapshot_process),
}


def available_actions() -> list[str]:
    return sorted(REGISTRY.keys())
