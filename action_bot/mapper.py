"""
Hybrid mapper: rules first (fast, deterministic), LLM fallback only if rules
match nothing for a given recommendation string.
"""
from __future__ import annotations

import json
import re
from shared.schemas import AnalysisReport, IOC, IOCType
from shared.llm_client import LLMClient
from shared.logger import get_logger

log = get_logger(__name__)


# ---------- Rule patterns ----------

ISOLATE_PATTERNS = [r"\bisolat", r"\bquarantine\b.+\b(endpoint|host|machine)\b",
                    r"\bdisconnect\b.+\bnetwork\b", r"contain"]
BLOCK_IP_PATTERNS = [r"block.{0,20}(?:outbound|connection|traffic).{0,20}(?P<ip>\d+\.\d+\.\d+\.\d+)",
                     r"block.{0,20}ip.{0,20}(?P<ip>\d+\.\d+\.\d+\.\d+)",
                     r"firewall.{0,20}(?P<ip>\d+\.\d+\.\d+\.\d+)"]
BLOCK_DOMAIN_PATTERNS = [r"block.{0,20}(?:domain|hostname).{0,20}(?P<dom>[a-z0-9.-]+\.[a-z]{2,})"]
QUARANTINE_FILE_PATTERNS = [r"quarantine.{0,30}(?:file|binary|payload)",
                            r"isolate.{0,20}file"]
DISABLE_USER_PATTERNS = [r"disable.{0,20}(?:user|account).{0,30}(?P<user>[\w.-]+)",
                         r"lock.{0,20}(?:user|account).{0,30}(?P<user>[\w.-]+)"]
SUSPEND_PROCESS_PATTERNS = [r"suspend.{0,20}process",
                            r"snapshot.{0,20}process",
                            r"freeze.{0,20}process"]


def _ips_from_iocs(iocs: list[dict]) -> list[str]:
    return [i["value"] for i in iocs if i["type"] == "ip"]

def _domains_from_iocs(iocs: list[dict]) -> list[str]:
    return [i["value"] for i in iocs if i["type"] == "domain"]

def _file_paths_from_iocs(iocs: list[dict]) -> list[str]:
    return [i["value"] for i in iocs if i["type"] == "file_path"]


def _try_rules(recommendation: str, report: AnalysisReport) -> list[dict]:
    """Return zero or more ActionRequests for this single recommendation string."""
    text = recommendation.lower()
    out: list[dict] = []
    iocs = [i.model_dump() for i in report.raw_telemetry and [] or []]  # placeholder
    # Pull IOCs from the underlying findings text + recommendation text by re-mining
    blob = recommendation + " " + report.summary + " " + " ".join(
        f"{f.title} {f.evidence}" for f in report.findings
    )

    # Isolate
    if any(re.search(p, text) for p in ISOLATE_PATTERNS):
        out.append({"name": "isolate_endpoint", "params": {},
                    "reason": recommendation, "destructive": True})

    # Block IPs — try regex extract, fall back to all IPs found in blob
    for pat in BLOCK_IP_PATTERNS:
        for m in re.finditer(pat, text, re.IGNORECASE):
            out.append({"name": "block_ip",
                        "params": {"ip": m.group("ip")},
                        "reason": recommendation, "destructive": True})
    if "block" in text and re.search(r"\bip\b|ipv4|address", text) and not out:
        for ip in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", blob):
            out.append({"name": "block_ip", "params": {"ip": ip},
                        "reason": recommendation, "destructive": True})

    # Block domains
    for pat in BLOCK_DOMAIN_PATTERNS:
        for m in re.finditer(pat, text, re.IGNORECASE):
            out.append({"name": "block_domain", "params": {"domain": m.group("dom")},
                        "reason": recommendation, "destructive": True})

    # Quarantine file
    if any(re.search(p, text) for p in QUARANTINE_FILE_PATTERNS):
        paths = re.findall(r"(?:[a-zA-Z]:\\|/)[^\s\"']+", recommendation)
        if not paths:
            paths = re.findall(r"(?:[a-zA-Z]:\\|/)[^\s\"']+", blob)
        for p in paths[:5]:
            out.append({"name": "quarantine_file", "params": {"path": p},
                        "reason": recommendation, "destructive": True})

    # Disable user
    for pat in DISABLE_USER_PATTERNS:
        for m in re.finditer(pat, text, re.IGNORECASE):
            out.append({"name": "disable_user", "params": {"username": m.group("user")},
                        "reason": recommendation, "destructive": True})

    # Suspend / snapshot process
    if any(re.search(p, text) for p in SUSPEND_PROCESS_PATTERNS):
        pid_match = re.search(r"pid[\s=:]*(\d+)", text)
        params = {"pid": int(pid_match.group(1))} if pid_match else {}
        out.append({"name": "snapshot_process", "params": params,
                    "reason": recommendation, "destructive": False})

    return out


# ---------- LLM fallback ----------

SYSTEM_PROMPT = """\
You convert a single free-text remediation recommendation into ONE OR MORE
structured action requests. Available actions (evidence-preserving only):

- isolate_endpoint        params: {}
- unisolate_endpoint      params: {}
- block_ip                params: {"ip": "<ipv4>"}
- block_domain            params: {"domain": "<hostname>"}
- quarantine_file         params: {"path": "<absolute path>"}
- disable_user            params: {"username": "<local user>"}
- snapshot_process        params: {"pid": <int>}   # suspends + dumps memory

Rules:
- Never propose process kill, file delete, reboot, or disk format.
- If the recommendation is too vague or doesn't map to any action, return [].
- Pull concrete IPs/domains/paths from the provided context.

Return ONLY a JSON array of objects with fields: name, params.
"""

def _llm_map(recommendation: str, report: AnalysisReport,
             llm: LLMClient | None = None) -> list[dict]:
    llm = llm or LLMClient()
    context = f"""\
Recommendation: {recommendation}

Analysis summary: {report.summary}

Findings (evidence):
{json.dumps([f.model_dump() for f in report.findings], indent=2)}
"""
    try:
        parsed = llm.generate_json(SYSTEM_PROMPT, context)
        if isinstance(parsed, dict):
            parsed = parsed.get("actions", [])
        result = []
        for a in parsed:
            if not isinstance(a, dict) or "name" not in a:
                continue
            result.append({
                "name": a["name"],
                "params": a.get("params", {}),
                "reason": recommendation,
                "destructive": a["name"] != "snapshot_process",
            })
        return result
    except Exception as e:
        log.warning(f"LLM mapper failed: {e}")
        return []


# ---------- Public entry ----------

def map_recommendations(report: AnalysisReport) -> list[dict]:
    """
    Returns a deduplicated list of action request dicts:
      {name, params, reason, destructive}
    """
    seen: set[tuple] = set()
    out: list[dict] = []

    for rec in report.recommended_actions:
        # Try rules first
        candidates = _try_rules(rec, report)
        if not candidates:
            log.info(f"No rule match for: {rec!r} — falling back to LLM")
            candidates = _llm_map(rec, report)

        for c in candidates:
            key = (c["name"], json.dumps(c["params"], sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
            out.append(c)

    log.info(f"Mapped {len(report.recommended_actions)} recommendations "
             f"to {len(out)} concrete actions")
    return out