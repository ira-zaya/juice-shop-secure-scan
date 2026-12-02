#!/usr/bin/env python3
"""Assemble the static issues board (GitHub Pages site) from recent pipeline runs.

Input layout (made by the "Dashboard" job with `gh run list` / `gh run download`):
  <evidence>/runs.json                     list of runs (gh run list --json ...)
  <evidence>/<run_id>/audit/...            audit-evidence artifact (policy-input.json, decision.json)
  <evidence>/<run_id>/metrics/**/metrics.json   metrics-<scenario> artifact (optional)

Output:
  <site>/index.html            the board (copied from --dashboard)
  <site>/runs/index.json       one summary row per run, newest first
  <site>/runs/<run_id>.json    {run, input, decision, metrics} for one run

Runs without audit evidence (cancelled, or artifact expired) are skipped.
Usage: build_dashboard_data.py EVIDENCE --site SITE --dashboard dashboard/index.html
"""
import argparse
import json
import shutil
from pathlib import Path


def first(root: Path, name: str):
    hits = sorted(root.rglob(name)) if root.is_dir() else []
    # prefer the top-level copy over reports/<name>
    hits.sort(key=lambda p: len(p.parts))
    for p in hits:
        try:
            return json.loads(p.read_text())
        except (OSError, json.JSONDecodeError):
            continue
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence")
    ap.add_argument("--site", required=True)
    ap.add_argument("--dashboard", required=True)
    args = ap.parse_args()
    ev, site = Path(args.evidence), Path(args.site)
    (site / "runs").mkdir(parents=True, exist_ok=True)
    shutil.copy(args.dashboard, site / "index.html")
    (site / ".nojekyll").write_text("")

    runs = json.loads((ev / "runs.json").read_text())
    index = []
    for r in sorted(runs, key=lambda x: x.get("createdAt", ""), reverse=True):
        rid = str(r["databaseId"])
        inp = first(ev / rid / "audit", "policy-input.json")
        dec = first(ev / rid / "audit", "decision.json")
        if inp is None and dec is None:
            continue
        met = first(ev / rid / "metrics", "metrics.json")
        run = {"id": rid, "sha": r.get("headSha", ""), "branch": r.get("headBranch", ""),
               "event": r.get("event", ""), "created_at": r.get("createdAt", ""),
               "url": r.get("url", ""), "conclusion": r.get("conclusion", "")}
        (site / "runs" / f"{rid}.json").write_text(
            json.dumps({"run": run, "input": inp, "decision": dec, "metrics": met}, separators=(",", ":")))
        dm = (dec or {}).get("metrics", {})
        index.append({**run, "scenario": (inp or {}).get("scenario", ""),
                      "decision": (dec or {}).get("decision"),
                      "deny_count": len((dec or {}).get("deny", [])),
                      "review_count": len((dec or {}).get("review", [])),
                      "vulnerabilities": dm.get("vulnerabilities_total", len((inp or {}).get("vulnerabilities", []))),
                      "overhead_s": (met or {}).get("overhead_s")})
    (site / "runs" / "index.json").write_text(json.dumps({"runs": index}, indent=1))
    print(f"dashboard: {len(index)} runs with evidence out of {len(runs)} listed")


if __name__ == "__main__":
    main()
