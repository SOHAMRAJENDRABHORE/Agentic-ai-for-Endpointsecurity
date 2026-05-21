"""Run with: python -m action_bot.tests.test_mapper"""
from shared.schemas import AnalysisReport, Finding, VerdictLabel
from action_bot.mapper import map_recommendations


def make_report(recs: list[str]) -> AnalysisReport:
    return AnalysisReport(
        alert_id="TEST", endpoint_id="e1", job_id="j1",
        verdict_label=VerdictLabel.MALICIOUS,
        findings=[Finding(category="network", severity="high",
                          title="C2 beacon", evidence="91.219.236.222")],
        overall_severity="high",
        summary="C2 beacon to 91.219.236.222 from PID 4892.",
        recommended_actions=recs,
        raw_telemetry=[],
    )


cases = [
    (["isolate endpoint from network"], ["isolate_endpoint"]),
    (["block outbound to 91.219.236.222"], ["block_ip"]),
    (["block domain evil.example.com"], ["block_domain"]),
    (["quarantine file C:\\Users\\Public\\READ_ME.txt"], ["quarantine_file"]),
    (["suspend process pid=4892"], ["snapshot_process"]),
]

for recs, expected in cases:
    actions = map_recommendations(make_report(recs))
    names = [a["name"] for a in actions]
    ok = all(e in names for e in expected)
    print(f"  {'✓' if ok else '✗'} {recs[0]!r} → {names}")