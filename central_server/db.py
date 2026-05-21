"""
SQLite storage for the central server. Just sqlite3 from stdlib — no ORM.

Tables:
  agents:   one row per registered endpoint
  jobs:     work units sent to agents
  results:  completed work
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from shared.config import settings, PROJECT_ROOT
from shared.logger import get_logger

log = get_logger(__name__)

_db_path = PROJECT_ROOT / settings.CENTRAL_DB_PATH
_lock = threading.Lock()


SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
  agent_id        TEXT PRIMARY KEY,
  hostname        TEXT NOT NULL,
  os              TEXT NOT NULL,
  os_version      TEXT NOT NULL,
  agent_version   TEXT NOT NULL,
  capabilities    TEXT NOT NULL,           -- JSON list
  registered_at   TEXT NOT NULL,
  last_seen_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
  job_id          TEXT PRIMARY KEY,
  agent_id        TEXT NOT NULL,
  actions         TEXT NOT NULL,           -- JSON list
  status          TEXT NOT NULL,           -- queued|in_progress|done|failed|expired
  created_at      TEXT NOT NULL,
  picked_up_at    TEXT,
  completed_at    TEXT,
  requested_by    TEXT
);
CREATE INDEX IF NOT EXISTS idx_jobs_agent_status ON jobs(agent_id, status);

CREATE TABLE IF NOT EXISTS results (
  job_id          TEXT PRIMARY KEY,
  agent_id        TEXT NOT NULL,
  results         TEXT NOT NULL,           -- JSON list of ActionResult
  completed_at    TEXT NOT NULL
);
"""


@contextmanager
def get_conn() -> Iterator[sqlite3.Connection]:
    with _lock:
        conn = sqlite3.connect(_db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def init_db():
    log.info(f"Initializing DB at {_db_path}")
    with get_conn() as c:
        c.executescript(SCHEMA)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------- Agents ----------

def upsert_agent(reg: dict[str, Any]):
    now = _now()
    with get_conn() as c:
        c.execute("""
            INSERT INTO agents (agent_id, hostname, os, os_version, agent_version,
                                capabilities, registered_at, last_seen_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(agent_id) DO UPDATE SET
              hostname=excluded.hostname,
              os=excluded.os,
              os_version=excluded.os_version,
              agent_version=excluded.agent_version,
              capabilities=excluded.capabilities,
              last_seen_at=excluded.last_seen_at
        """, (
            reg["agent_id"], reg["hostname"], reg["os"], reg["os_version"],
            reg["agent_version"], json.dumps(reg.get("capabilities", [])),
            now, now,
        ))


def update_heartbeat(agent_id: str):
    with get_conn() as c:
        c.execute("UPDATE agents SET last_seen_at = ? WHERE agent_id = ?",
                  (_now(), agent_id))


def list_agents() -> list[dict]:
    with get_conn() as c:
        rows = c.execute("SELECT * FROM agents ORDER BY last_seen_at DESC").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["capabilities"] = json.loads(d["capabilities"])
        out.append(d)
    return out


def get_agent(agent_id: str) -> Optional[dict]:
    with get_conn() as c:
        row = c.execute("SELECT * FROM agents WHERE agent_id = ?", (agent_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["capabilities"] = json.loads(d["capabilities"])
    return d


# ---------- Jobs ----------

def create_job(job_id: str, agent_id: str, actions: list[dict],
               requested_by: str | None = None):
    with get_conn() as c:
        c.execute("""
            INSERT INTO jobs (job_id, agent_id, actions, status, created_at, requested_by)
            VALUES (?, ?, ?, 'queued', ?, ?)
        """, (job_id, agent_id, json.dumps(actions), _now(), requested_by))


def claim_next_job(agent_id: str) -> Optional[dict]:
    """Atomically: find next queued job for this agent and mark it in_progress."""
    with get_conn() as c:
        row = c.execute("""
            SELECT * FROM jobs
            WHERE agent_id = ? AND status = 'queued'
            ORDER BY created_at ASC
            LIMIT 1
        """, (agent_id,)).fetchone()
        if not row:
            return None
        c.execute("""
            UPDATE jobs SET status = 'in_progress', picked_up_at = ?
            WHERE job_id = ?
        """, (_now(), row["job_id"]))
    d = dict(row)
    d["actions"] = json.loads(d["actions"])
    d["status"] = "in_progress"
    return d


def get_job(job_id: str) -> Optional[dict]:
    with get_conn() as c:
        row = c.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["actions"] = json.loads(d["actions"])
    return d


def expire_old_jobs():
    """Mark queued/in_progress jobs older than JOB_EXPIRY_SECONDS as expired."""
    cutoff = datetime.now(timezone.utc).timestamp() - settings.JOB_EXPIRY_SECONDS
    with get_conn() as c:
        rows = c.execute("""
            SELECT job_id, created_at FROM jobs
            WHERE status IN ('queued', 'in_progress')
        """).fetchall()
        expired = []
        for r in rows:
            ts = datetime.fromisoformat(r["created_at"]).timestamp()
            if ts < cutoff:
                expired.append(r["job_id"])
        if expired:
            placeholders = ",".join("?" * len(expired))
            c.execute(f"UPDATE jobs SET status = 'expired' WHERE job_id IN ({placeholders})",
                      expired)
    if expired:
        log.warning(f"Expired {len(expired)} stale jobs")


# ---------- Results ----------

def save_result(job_id: str, agent_id: str, results: list[dict]):
    with get_conn() as c:
        c.execute("""
            INSERT OR REPLACE INTO results (job_id, agent_id, results, completed_at)
            VALUES (?, ?, ?, ?)
        """, (job_id, agent_id, json.dumps(results), _now()))
        c.execute("UPDATE jobs SET status = 'done', completed_at = ? WHERE job_id = ?",
                  (_now(), job_id))


def get_result(job_id: str) -> Optional[dict]:
    with get_conn() as c:
        row = c.execute("SELECT * FROM results WHERE job_id = ?", (job_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["results"] = json.loads(d["results"])
    return d
