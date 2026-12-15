#!/usr/bin/env python3
"""Create a risk-acceptance register (policy/waivers.json) from a baseline run.

OWASP Juice Shop is vulnerable on purpose, so its unmodified baseline never
passes the gate. To measure what each attack scenario adds, the baseline
findings are recorded once as time-limited, owned risk acceptances, each bound
to the exact finding (CVE+package+version, rule+file, check+file). Anything
introduced later (e.g. Log4Shell in scenario S1) is not covered and blocks.

Usage:
  generate_waivers.py policy-input.json --owner "secops" --days 90 \
      --reason "Juice Shop intentional vulnerabilities (baseline)" > policy/waivers.json
"""
import argparse
import datetime as dt
import json
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy_input")
    ap.add_argument("--owner", required=True)
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--reason", required=True)
    args = ap.parse_args()

    inp = json.loads(Path(args.policy_input).read_text())
    expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=args.days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    items = {}
    for v in inp.get("vulnerabilities", []):
        items[("vuln", v["id"], v["package"], v["version"])] = {"package": v["package"], "version": v["version"]}
    for f in inp.get("sast", []):
        path = f["location"].rsplit(":", 1)[0]
        items[("sast", f["rule"], path)] = {"path": path}
    for m in inp.get("iac", []):
        items[("iac", m["id"], m["target"])] = {"target": m["target"]}
    for s in inp.get("secrets", []):
        items[("secret", s["id"])] = {}
    for s in inp.get("dependencies", {}).get("typosquat_suspects", []):
        items[("typosquat", s["name"])] = {}
    waivers = []
    for key in sorted(items):
        w = {"kind": key[0], "id": key[1]}
        if items[key]:
            w["scope"] = items[key]
        w.update({"owner": args.owner, "reason": args.reason, "expires": expires})
        waivers.append(w)
    print(json.dumps({"waivers": waivers}, indent=1))


if __name__ == "__main__":
    main()
