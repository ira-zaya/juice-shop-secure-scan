#!/usr/bin/env python3
"""Normalise all scanner reports into one OPA input document.

Expected files in --reports (any may be absent; absence is reported and the
policy fails closed):
  semgrep.json  trivy-iac.json  trivy-secrets.json  deps-report.json
  grype.json    trivy-image.json  sbom.cdx.json  sbom.spdx.json
  image-inventory.json  signing.json

Vulnerability normalisation
  cvss  = max CVSS v3/v4 base score over all sources (Grype, Trivy, NVD, GHSA);
          if no score is published, a severity proxy is used:
          CRITICAL 9.0, HIGH 7.5, MEDIUM 5.0, LOW 2.0
  epss  = max EPSS probability (Grype data, else FIRST.org API with --epss)
  fix_available = any source reports a fixed version
"""
import argparse
import datetime as dt
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

SEVERITY_PROXY = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}
SEMGREP_SEVERITY = {"CRITICAL": "ERROR", "HIGH": "ERROR", "MEDIUM": "WARNING", "LOW": "INFO"}


def load(reports: Path, name: str):
    p = reports / name
    if not p.is_file() or p.stat().st_size == 0:
        return None
    try:
        return json.loads(p.read_text())
    except json.JSONDecodeError as e:
        print(f"WARN: {name} is not valid JSON: {e}", file=sys.stderr)
        return None


def short_name(name: str) -> str:
    return name.split(":")[-1].split("/")[-1].lower()


# ------------------------------------------------------------- vulns --
def score_list(cvss_entries):
    v3, v2 = [], []
    for c in cvss_entries or []:
        s = (c.get("metrics") or {}).get("baseScore")
        if s is None:
            continue
        (v2 if str(c.get("version", "")).startswith("2") else v3).append(float(s))
    return v3, v2


def from_grype(doc):
    for m in (doc or {}).get("matches", []):
        v, art = m["vulnerability"], m["artifact"]
        ids = [v["id"]] + [r["id"] for r in m.get("relatedVulnerabilities", [])]
        cve = next((i for i in ids if i.startswith("CVE-")), v["id"])
        v3, v2 = score_list(v.get("cvss"))
        for r in m.get("relatedVulnerabilities", []):
            a, b = score_list(r.get("cvss"))
            v3 += a
            v2 += b
        epss = max([float(e.get("epss", 0)) for e in v.get("epss") or []] or [0.0])
        fix = v.get("fix") or {}
        yield {
            "id": cve, "aliases": sorted(set(ids)), "package": art["name"], "version": art["version"],
            "type": art.get("type", ""), "severity": v.get("severity", "Unknown").upper(),
            "v3": v3, "v2": v2, "epss": epss,
            "fix_available": fix.get("state") == "fixed",
            "fixed_version": ",".join(fix.get("versions") or []), "sources": ["grype"],
        }


def from_trivy(doc):
    for res in (doc or {}).get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            v3 = [float(s["V3Score"]) for s in (v.get("CVSS") or {}).values() if s.get("V3Score")]
            v3 += [float(s["V40Score"]) for s in (v.get("CVSS") or {}).values() if s.get("V40Score")]
            v2 = [float(s["V2Score"]) for s in (v.get("CVSS") or {}).values() if s.get("V2Score")]
            yield {
                "id": v["VulnerabilityID"], "aliases": [v["VulnerabilityID"]], "package": v["PkgName"],
                "version": v.get("InstalledVersion", ""), "type": res.get("Type", ""),
                "severity": v.get("Severity", "UNKNOWN").upper(), "v3": v3, "v2": v2, "epss": 0.0,
                "fix_available": bool(v.get("FixedVersion")), "fixed_version": v.get("FixedVersion", ""),
                "sources": ["trivy"],
            }


def merge_vulns(*streams):
    merged = {}
    for stream in streams:
        for v in stream:
            key = (v["id"], short_name(v["package"]), v["version"])
            if key not in merged:
                merged[key] = v
                continue
            m = merged[key]
            m["v3"] += v["v3"]
            m["v2"] += v["v2"]
            m["epss"] = max(m["epss"], v["epss"])
            m["fix_available"] = m["fix_available"] or v["fix_available"]
            m["fixed_version"] = m["fixed_version"] or v["fixed_version"]
            m["aliases"] = sorted(set(m["aliases"]) | set(v["aliases"]))
            m["sources"] = sorted(set(m["sources"]) | set(v["sources"]))
            if SEVERITY_PROXY.get(v["severity"], 0) > SEVERITY_PROXY.get(m["severity"], 0):
                m["severity"] = v["severity"]
    out = []
    for v in merged.values():
        if v["v3"]:
            cvss, basis = max(v["v3"]), "cvss_v3"
        elif v["v2"]:
            cvss, basis = max(v["v2"]), "cvss_v2"
        else:
            cvss, basis = SEVERITY_PROXY.get(v["severity"], 0.0), "severity_proxy"
        out.append({
            "id": v["id"], "aliases": v["aliases"], "package": v["package"], "version": v["version"],
            "type": v["type"], "severity": v["severity"], "cvss": round(cvss, 1), "cvss_basis": basis,
            "epss": round(v["epss"], 5), "fix_available": v["fix_available"],
            "fixed_version": v["fixed_version"], "sources": v["sources"],
        })
    return sorted(out, key=lambda x: (-x["cvss"], x["id"], x["package"]))


def enrich_epss(vulns):
    cves = sorted({v["id"] for v in vulns if v["id"].startswith("CVE-") and v["epss"] == 0.0})
    scores, ok = {}, True
    for i in range(0, len(cves), 80):
        url = "https://api.first.org/data/v1/epss?cve=" + urllib.parse.quote(",".join(cves[i:i + 80]), safe=",")
        try:
            with urllib.request.urlopen(url, timeout=20) as r:
                for row in json.load(r).get("data", []):
                    scores[row["cve"]] = float(row["epss"])
        except Exception as e:  # fail closed: the gate puts the artifact in quarantine
            print(f"WARN: EPSS lookup failed: {e}", file=sys.stderr)
            ok = False
            break
    for v in vulns:
        if v["id"] in scores:
            v["epss"] = round(scores[v["id"]], 5)
    return len(scores), ok


# -------------------------------------------------------------- SBOM --
def purl_name_version(purl: str):
    if not purl.startswith("pkg:npm/"):
        return None
    body = purl[len("pkg:npm/"):].split("?")[0].split("#")[0]
    if "@" not in body.lstrip("@"):
        return None
    name, _, version = body.rpartition("@")
    return urllib.parse.unquote(name), urllib.parse.unquote(version)


def sbom_section(cdx, spdx, inventory):
    formats = {
        "cyclonedx": bool(cdx and cdx.get("bomFormat") == "CycloneDX" and cdx.get("components")),
        "spdx": bool(spdx and str(spdx.get("spdxVersion", "")).startswith("SPDX-") and spdx.get("packages")),
    }
    in_sbom = set()
    for c in (cdx or {}).get("components", []):
        nv = purl_name_version(c.get("purl", ""))
        if nv:
            in_sbom.add(nv)
    inv = {(p["name"], p["version"]) for p in (inventory or {}).get("packages", [])}
    missing = sorted(f"{n}@{v}" for n, v in inv - in_sbom)
    coverage = (len(inv & in_sbom) / len(inv)) if inv and formats["cyclonedx"] else 0.0
    return {
        "formats": formats, "coverage": round(coverage, 6), "inventory_size": len(inv),
        "sbom_npm_components": len(in_sbom), "cyclonedx_components": len((cdx or {}).get("components", [])),
        "spdx_packages": len((spdx or {}).get("packages", [])), "missing": missing[:50],
    }


# ---------------------------------------------- SAST / IaC / secrets --
def sast_findings(doc):
    out = []
    for r in (doc or {}).get("results", []):
        sev = r.get("extra", {}).get("severity", "INFO").upper()
        out.append({"rule": r["check_id"], "severity": SEMGREP_SEVERITY.get(sev, sev),
                    "location": f'{r["path"]}:{r["start"]["line"]}'})
    return out


def iac_findings(doc):
    out = []
    for res in (doc or {}).get("Results", []) or []:
        for m in res.get("Misconfigurations", []) or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            out.append({"id": m.get("ID") or m.get("AVDID"), "severity": m.get("Severity", "").upper(),
                        "target": res.get("Target", ""), "title": m.get("Title", "")})
    return out


def secret_findings(doc):
    out = []
    for res in (doc or {}).get("Results", []) or []:
        for s in res.get("Secrets", []) or []:
            out.append({"id": f'{s["RuleID"]}:{res["Target"]}', "rule": s["RuleID"],
                        "severity": s.get("Severity", ""), "target": f'{res["Target"]}:{s.get("StartLine", "?")}'})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--image", default="")
    ap.add_argument("--scenario", default="baseline")
    ap.add_argument("--epss", action="store_true", help="fetch missing EPSS scores from api.first.org")
    args = ap.parse_args()
    rd = Path(args.reports)

    docs = {n: load(rd, f) for n, f in {
        "sast": "semgrep.json", "iac": "trivy-iac.json", "secrets": "trivy-secrets.json",
        "dependencies": "deps-report.json", "grype": "grype.json", "trivy": "trivy-image.json",
        "cdx": "sbom.cdx.json", "spdx": "sbom.spdx.json", "inventory": "image-inventory.json",
        "signing": "signing.json"}.items()}

    vulns = merge_vulns(from_grype(docs["grype"]), from_trivy(docs["trivy"]))
    epss_fetched, epss_status = 0, "not_requested"
    if args.epss:
        epss_fetched, ok = enrich_epss(vulns)
        epss_status = "ok" if ok else "failed"

    inp = {
        "evaluated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "image": args.image,
        "scenario": args.scenario,
        "reports": {
            "sast": docs["sast"] is not None, "iac": docs["iac"] is not None,
            "secrets": docs["secrets"] is not None, "dependencies": docs["dependencies"] is not None,
            "vulnerabilities": docs["grype"] is not None and docs["trivy"] is not None,
            "inventory": docs["inventory"] is not None,
        },
        "vulnerabilities": vulns,
        "epss_fetched": epss_fetched,
        "epss_status": epss_status,
        "sbom": sbom_section(docs["cdx"], docs["spdx"], docs["inventory"]),
        "signing": docs["signing"] or {},
        "dependencies": docs["dependencies"] or {},
        "sast": sast_findings(docs["sast"]),
        "iac": iac_findings(docs["iac"]),
        "secrets": secret_findings(docs["secrets"]),
    }
    Path(args.out).write_text(json.dumps(inp, indent=1))
    print(json.dumps({"reports": inp["reports"], "vulnerabilities": len(vulns),
                      "sbom_coverage": inp["sbom"]["coverage"], "sast": len(inp["sast"]),
                      "iac": len(inp["iac"]), "secrets": len(inp["secrets"])}, indent=1))


if __name__ == "__main__":
    main()
