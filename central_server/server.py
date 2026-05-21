"""
Central Server (FastAPI).

Roles:
  - Agents register, heartbeat, poll for jobs, post results
  - Analysis Bot (or any client with auth) dispatches jobs, fetches results
  - SQLite persistence

Run:
  python -m central_server.server
or:
  uvicorn central_server.server:app --host 0.0.0.0 --port 8080
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Annotated, Optional

from fastapi import FastAPI, Header, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from shared.config import settings
from shared.logger import get_logger
from shared.schemas import (
    AgentRegistration, Heartbeat, Job, JobResult, JobStatus, ForensicAction,
)

from . import db

log = get_logger(__name__)


# ---------- App ----------

app = FastAPI(title="Agentic SOC Central Server", version="0.1.0")

# Streamlit UI may call this from a browser context
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup():
    db.init_db()
    log.info("Central server ready")


# ---------- Auth ----------

def require_auth(authorization: Annotated[Optional[str], Header()] = None):
    """Bearer token check. Used on every agent and job endpoint."""
    if not settings.AGENT_AUTH_TOKEN:
        log.error("AGENT_AUTH_TOKEN not configured")
        raise HTTPException(503, "Server not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    if token != settings.AGENT_AUTH_TOKEN:
        raise HTTPException(403, "Invalid token")


# ---------- Health ----------

@app.get("/health")
def health():
    return {
        "status": "ok",
        "time": datetime.now(timezone.utc).isoformat(),
        "agents_registered": len(db.list_agents()),
    }


# ---------- Agent endpoints ----------

@app.post("/agents/register", dependencies=[Depends(require_auth)])
def register_agent(reg: AgentRegistration):
    db.upsert_agent(reg.model_dump(mode="json"))
    log.info(f"Agent registered: {reg.agent_id} ({reg.hostname}, {reg.os})")
    return {"ok": True, "agent_id": reg.agent_id}


@app.post("/agents/heartbeat", dependencies=[Depends(require_auth)])
def heartbeat(hb: Heartbeat):
    if not db.get_agent(hb.agent_id):
        raise HTTPException(404, "Unknown agent — register first")
    db.update_heartbeat(hb.agent_id)
    return {"ok": True}


@app.get("/agents", dependencies=[Depends(require_auth)])
def list_agents():
    """Used by the UI / Analysis Bot to see which endpoints are online."""
    db.expire_old_jobs()
    agents = db.list_agents()
    cutoff = datetime.now(timezone.utc).timestamp() - settings.AGENT_OFFLINE_AFTER_SECONDS
    for a in agents:
        last = datetime.fromisoformat(a["last_seen_at"]).timestamp()
        a["online"] = last >= cutoff
    return agents


# ---------- Job endpoints ----------

class JobCreateRequest(BaseModel):
    agent_id: str
    actions: list[ForensicAction]
    requested_by: Optional[str] = None


@app.post("/jobs", dependencies=[Depends(require_auth)])
def create_job(req: JobCreateRequest):
    if not db.get_agent(req.agent_id):
        raise HTTPException(404, f"Unknown agent: {req.agent_id}")
    job_id = f"job-{uuid.uuid4().hex[:12]}"
    db.create_job(
        job_id=job_id,
        agent_id=req.agent_id,
        actions=[a.model_dump() for a in req.actions],
        requested_by=req.requested_by,
    )
    log.info(f"Job {job_id} created for {req.agent_id} ({len(req.actions)} actions)")
    return {"job_id": job_id, "status": "queued"}


@app.get("/agents/{agent_id}/next-job", dependencies=[Depends(require_auth)])
def next_job(agent_id: str):
    """Agent polling endpoint. Returns next job or 204 No Content."""
    db.update_heartbeat(agent_id)
    db.expire_old_jobs()
    job = db.claim_next_job(agent_id)
    if not job:
        return {"job": None}
    return {"job": job}


@app.post("/jobs/{job_id}/result", dependencies=[Depends(require_auth)])
def post_result(job_id: str, result: JobResult):
    if not db.get_job(job_id):
        raise HTTPException(404, "Unknown job")
    db.save_result(job_id, result.agent_id,
                   [r.model_dump() for r in result.results])
    log.info(f"Job {job_id} completed ({len(result.results)} actions)")
    return {"ok": True}


@app.get("/jobs/{job_id}", dependencies=[Depends(require_auth)])
def get_job_status(job_id: str):
    """Used by Analysis Bot to poll for completion."""
    job = db.get_job(job_id)
    if not job:
        raise HTTPException(404, "Unknown job")
    result = db.get_result(job_id)
    return {"job": job, "result": result}


# ---------- Entry point ----------

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "central_server.server:app",
        host=settings.CENTRAL_SERVER_HOST,
        port=settings.CENTRAL_SERVER_PORT,
        reload=False,
    )
