#!/usr/bin/env python3
"""Supply-chain checks on npm manifests and lockfiles.

Detects:
  * dependency confusion: packages resolved from a registry outside the allow-list,
    or internal-scope packages resolved from the public registry;
  * tampering risk: lockfile entries without a sha512 integrity hash;
  * typosquatting: direct dependencies within Damerau-Levenshtein distance 1
    of a popular package name.

Usage:
  check_dependencies.py --project . --project frontend \
      --popular policy/popular-packages.txt --config policy/supply-chain.json \
      --out deps-report.json
"""
import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment (Damerau-Levenshtein with adjacent transpositions)."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def package_name(key: str, entry: dict) -> str:
    if entry.get("name"):
        return entry["name"]
    return key.rsplit("node_modules/", 1)[-1]


def check_lockfile(lock: dict, cfg: dict, project: str):
    untrusted, internal_public, missing_integrity = [], [], []
    allowed = set(cfg["allowed_registries"])
    public = set(cfg["public_registries"])
    scopes = tuple(s.rstrip("/") + "/" for s in cfg.get("internal_scopes", []))
    packages = lock.get("packages", {})
    for key, entry in packages.items():
        if key == "" or entry.get("link"):
            continue  # root project or workspace symlink
        name = package_name(key, entry)
        version = entry.get("version", "")
        resolved = entry.get("resolved", "")
        if resolved.startswith(("git+", "git:", "github:", "file:")):
            untrusted.append({"name": name, "host": resolved.split("#")[0], "project": project})
            continue
        host = urlparse(resolved).hostname or ""
        if resolved and host not in allowed:
            untrusted.append({"name": name, "host": host, "project": project})
        if scopes and name.startswith(scopes) and host in public:
            internal_public.append({"name": name, "host": host, "project": project})
        integrity = entry.get("integrity", "")
        if resolved and not integrity.startswith("sha512-"):
            missing_integrity.append({"name": name, "version": version, "project": project})
    return len(packages) - 1, untrusted, internal_public, missing_integrity


def typosquat(manifest: dict, popular: list, allow: set, project: str):
    direct = {**manifest.get("dependencies", {}), **manifest.get("devDependencies", {})}
    popular_set = set(popular)
    suspects = []
    for name in sorted(direct):
        if name in popular_set or name in allow or len(name) < 4:
            continue
        for p in popular:
            if abs(len(p) - len(name)) > 1:
                continue
            dist = osa_distance(name, p)
            if dist == 1:
                suspects.append({"name": name, "similar_to": p, "distance": dist, "project": project})
                break
    return len(direct), suspects


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", action="append", required=True, help="directory with package.json + package-lock.json")
    ap.add_argument("--popular", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    cfg = json.loads(Path(args.config).read_text())
    popular = [l.strip() for l in Path(args.popular).read_text().splitlines() if l.strip() and not l.startswith("#")]
    report = {"projects": [], "untrusted_registry": [], "internal_scope_public": [],
              "missing_integrity": [], "typosquat_suspects": []}

    for proj in args.project:
        pdir = Path(proj)
        manifest = json.loads((pdir / "package.json").read_text())
        lock_path = pdir / "package-lock.json"
        if not lock_path.exists():
            print(f"ERROR: {lock_path} not found", file=sys.stderr)
            sys.exit(2)
        lock = json.loads(lock_path.read_text())
        n_lock, u, ip, mi = check_lockfile(lock, cfg, proj)
        n_direct, ts = typosquat(manifest, popular, set(cfg.get("typosquat_allowlist", [])), proj)
        report["projects"].append({"project": proj, "lockfile_packages": n_lock, "direct_dependencies": n_direct})
        report["untrusted_registry"] += u
        report["internal_scope_public"] += ip
        report["missing_integrity"] += mi
        report["typosquat_suspects"] += ts

    Path(args.out).write_text(json.dumps(report, indent=2))
    print(json.dumps({k: (len(v) if isinstance(v, list) else v) for k, v in report.items()}, indent=2))


if __name__ == "__main__":
    main()
