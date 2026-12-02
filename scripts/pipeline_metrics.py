#!/usr/bin/env python3
"""Pipeline timing metrics from the GitHub Actions jobs API.

  T_job        = completed_at - started_at for every job
  T_security   = sum of T_job over security jobs (all jobs except build)
  T_gate_path  = completed_at(policy-gate) - min(started_at)
  overhead     = T_gate_path - T_build   (time the gates add to the critical path)

Usage: pipeline_metrics.py jobs.json decision.json --out metrics.json
Writes a Markdown table to $GITHUB_STEP_SUMMARY when it is set.
"""
import argparse
import json
import os
from datetime import datetime
from pathlib import Path


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("jobs")
    ap.add_argument("decision")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    jobs = json.loads(Path(args.jobs).read_text())["jobs"]
    decision = json.loads(Path(args.decision).read_text()) if Path(args.decision).exists() else {}
    rows, starts = [], []
    build_t = gate_end = None
    for j in jobs:
        s, c = ts(j.get("started_at")), ts(j.get("completed_at"))
        if not s or not c or j.get("status") != "completed":
            continue
        dur = (c - s).total_seconds()
        rows.append({"job": j["name"], "conclusion": j.get("conclusion"), "seconds": dur})
        starts.append(s)
        if j["name"].startswith("Build"):
            build_t = dur
        if j["name"].startswith("Policy gate"):
            gate_end = c
    security = sum(r["seconds"] for r in rows if not r["job"].startswith(("Build", "Promote", "Report")))
    gate_path = (gate_end - min(starts)).total_seconds() if gate_end and starts else None
    overhead = (gate_path - build_t) if gate_path is not None and build_t is not None else None
    metrics = {"jobs": rows, "T_security_sum_s": security, "T_build_s": build_t,
               "T_gate_path_s": gate_path, "overhead_s": overhead,
               "decision": decision.get("decision"), "gate_metrics": decision.get("metrics", {})}
    Path(args.out).write_text(json.dumps(metrics, indent=1))

    md = [f"## Security gate decision: **{str(decision.get('decision', 'n/a')).upper()}**", ""]
    for title, key in (("Fail reasons", "deny"), ("Quarantine reasons", "review"), ("Warnings", "warnings")):
        items = decision.get(key) or []
        if items:
            md += [f"### {title} ({len(items)})", ""] + [f"- {m}" for m in items[:30]]
            if len(items) > 30:
                md.append(f"- ... and {len(items) - 30} more (see decision.json)")
            md.append("")
    md += ["### Timing", "", "| Job | Result | Seconds |", "|---|---|---|"]
    md += [f"| {r['job']} | {r['conclusion']} | {r['seconds']:.0f} |" for r in rows]
    fmt = lambda x: "n/a" if x is None else f"{x:.0f}"
    md += ["", f"- Security jobs, summed: {fmt(security)} s",
           f"- Critical path to gate decision: {fmt(gate_path)} s",
           f"- Overhead over build alone: {fmt(overhead)} s"]
    text = "\n".join(md) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(text)


if __name__ == "__main__":
    main()
