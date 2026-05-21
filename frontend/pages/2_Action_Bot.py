"""
Action Bot UI — review and execute remediation actions.

Picks up the latest AnalysisReport from session (set by Analysis Bot page).
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import streamlit as st
import httpx

from shared.schemas import AnalysisReport
from shared.config import settings
from action_bot.bot import act, plan
from analysis_bot.dispatcher import CentralServerClient

from _components.styling import inject as inject_css
from _components import widgets as W


st.set_page_config(page_title="Action Bot · Remediation Console",
                   page_icon="◒", layout="wide")
inject_css()

W.banner(
    "◒ ACTION BOT",
    "Remediation Console · Evidence-preserving response",
    variant="analysis",
)


# Sidebar: server + agents
with st.sidebar:
    W.section_header("Central Server")
    try:
        r = httpx.get(f"{settings.CENTRAL_SERVER_URL}/health", timeout=3)
        if r.status_code == 200:
            st.success("Connected")
        else:
            st.error(f"HTTP {r.status_code}")
    except Exception as e:
        st.error(f"unreachable: {type(e).__name__}")

    W.section_header("Agents")
    agents: list[dict] = []
    try:
        agents = CentralServerClient().list_agents()
    except Exception as e:
        st.caption(f"Error: {e}")
    online_agents = [a for a in agents if a.get("online")]
    if not online_agents:
        st.caption("No online agents.")
    for a in online_agents:
        st.markdown(
            f'<div class="agent-row"><div><span class="status-dot"></span>'
            f'{a["hostname"]} ({a["os"]})</div></div>',
            unsafe_allow_html=True,
        )


# Load report
W.section_header("Input Report")
src = st.radio("Source", ["From Analysis Bot (session)", "Paste JSON"], horizontal=True)
report_dict = None
if src == "From Analysis Bot (session)":
    cached = st.session_state.get("latest_report")
    if not cached:
        st.warning("No analysis report yet. Run Analysis Bot first.")
    else:
        st.success(f"Loaded report for alert `{cached['alert_id']}` "
                   f"({cached['overall_severity']})")
        with st.expander("Show report JSON"):
            st.code(json.dumps(cached, indent=2, default=str), language="json")
        report_dict = cached
else:
    pasted = st.text_area("Paste AnalysisReport JSON", height=250)
    if pasted.strip():
        try:
            report_dict = json.loads(pasted)
        except json.JSONDecodeError as e:
            st.error(f"Invalid JSON: {e}")


# Agent selection
W.section_header("Target Endpoint")
if not online_agents:
    selected_agent_id = None
else:
    options = {f"{a['hostname']} · {a['os']}": a["agent_id"] for a in online_agents}
    label = st.selectbox("Pick agent", list(options.keys()))
    selected_agent_id = options[label]


# Mode toggle
W.section_header("Mode")
mode = st.radio(
    "How should actions be executed?",
    ["Manual (review & approve each)", "Auto (run everything mapped)"],
    horizontal=True,
)
mode_key = "manual" if mode.startswith("Manual") else "auto"


# Plan + approval UI
selected_actions = []
report_obj = None
if report_dict and selected_agent_id:
    try:
        report_obj = AnalysisReport(**report_dict)
    except Exception as e:
        st.error(f"Report doesn't match schema: {e}")

if report_obj:
    W.section_header("Planned Actions")
    try:
        planned = plan(report_obj)
    except Exception as e:
        st.error(f"Planning failed: {e}")
        st.exception(e)
        planned = []

    if not planned:
        st.caption("No actionable items mapped from the report.")
    else:
        for i, a in enumerate(planned):
            destructive = a.get("destructive", False)
            tag = "DESTRUCTIVE" if destructive else "PASSIVE"
            color = "#fbbf24" if destructive else "#10b981"
            checked = st.checkbox(
                f"**{a['name']}** · params=`{a.get('params', {})}`",
                value=True,
                key=f"act_{i}",
                disabled=(mode_key == "auto"),
                help=a.get("reason", ""),
            )
            st.markdown(
                f'<div style="margin-left:30px; margin-top:-8px; margin-bottom:8px;">'
                f'<span class="badge" style="background:{color}22; color:{color};">{tag}</span>'
                f'<span style="color:#94a3b8; font-size:0.8rem; margin-left:8px;">'
                f'from: "{a.get("reason", "")[:120]}"</span></div>',
                unsafe_allow_html=True,
            )
            if mode_key == "auto" or checked:
                selected_actions.append(a)


# Execute
disabled = not (report_obj and selected_agent_id and selected_actions)
run_clicked = st.button(
    f"▶ EXECUTE {len(selected_actions)} ACTION(S)",
    type="primary", use_container_width=True, disabled=disabled,
)

if run_clicked:
    W.section_header("Execution")
    stages = st.container()
    s1 = stages.empty(); s2 = stages.empty(); s3 = stages.empty()

    s1.markdown(
        '<div class="stage-card analysis active"><div class="stage-label">Stage 1</div>'
        '<div class="stage-title">▸ Dispatching actions to endpoint...</div></div>',
        unsafe_allow_html=True)

    progress = {}
    def on_progress(stage, data):
        progress[stage] = data

    with st.spinner("Sending actions..."):
        start = time.time()
        try:
            result = act(
                report=report_obj,
                agent_id=selected_agent_id,
                mode=mode_key,
                approved_actions=selected_actions if mode_key == "manual" else None,
                progress_cb=on_progress,
            )
        except Exception as e:
            st.error(f"Execution failed: {e}")
            st.exception(e)
            st.stop()
        duration = time.time() - start

    s1.markdown(
        f'<div class="stage-card done"><div class="stage-label">Stage 1 · Plan</div>'
        f'<div class="stage-title">✓ {len(result["planned"])} actions mapped from report</div></div>',
        unsafe_allow_html=True)
    s2.markdown(
        f'<div class="stage-card done"><div class="stage-label">Stage 2 · Dispatch</div>'
        f'<div class="stage-title">✓ Job <span class="mono">{result.get("job_id", "?")}</span> sent</div></div>',
        unsafe_allow_html=True)
    s3.markdown(
        f'<div class="stage-card done"><div class="stage-label">Stage 3 · Execution</div>'
        f'<div class="stage-title">✓ Status: {result["status"]} · {duration:.1f}s</div></div>',
        unsafe_allow_html=True)

    # Per-action results
    W.section_header("Results")
    for r in result.get("results", []):
        ok = r.get("success")
        badge = "low" if ok else "critical"
        icon = "✓" if ok else "✗"
        st.markdown(f"""
        <div class="finding-card {badge}">
          <div style="display:flex; justify-content:space-between;">
            <div class="finding-title">{icon} {r.get('action', '?')}</div>
            <span class="badge {badge}">{'success' if ok else 'failed'}</span>
          </div>
          <div class="finding-evidence">{json.dumps(r.get('data', {}), indent=2)[:600]}</div>
        </div>
        """, unsafe_allow_html=True)

    with st.expander("Full execution JSON"):
        st.code(json.dumps(result, indent=2, default=str), language="json")