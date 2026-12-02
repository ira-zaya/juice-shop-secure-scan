#!/usr/bin/env python3
"""Experiment scenarios S4/S5: simulate supply-chain attacks in the manifest
and lockfile WITHOUT installing anything (nothing is downloaded or executed).

  --mode confusion  S4: a package resolved from an attacker registry, an
                    internal-scope package resolved from public npm, and an
                    entry with no integrity hash.
  --mode typosquat  S5: direct dependencies 'crossenv' (cross-env) and
                    'loadash' (lodash), both known typosquat names.

Usage: inject_supply_chain_attack.py --mode confusion --project .
"""
import argparse
import json
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["confusion", "typosquat"], required=True)
    ap.add_argument("--project", default=".")
    args = ap.parse_args()
    d = Path(args.project)
    manifest = json.loads((d / "package.json").read_text())
    lock = json.loads((d / "package-lock.json").read_text())
    pk = lock.setdefault("packages", {})

    if args.mode == "confusion":
        pk["node_modules/juice-internal-utils"] = {
            "version": "99.0.0",
            "resolved": "https://npm.attacker.example/juice-internal-utils/-/juice-internal-utils-99.0.0.tgz",
            "integrity": "sha512-" + "A" * 86 + "==",
        }
        manifest.setdefault("dependencies", {})["@internal/auth"] = "^1.0.0"
        pk["node_modules/@internal/auth"] = {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/@internal/auth/-/auth-1.0.0.tgz",
            "integrity": "sha512-" + "B" * 86 + "==",
        }
        pk["node_modules/left-pad"] = {
            "version": "1.3.0",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
        }
    else:
        manifest.setdefault("dependencies", {}).update({"crossenv": "^6.1.1", "loadash": "^4.17.21"})

    (d / "package.json").write_text(json.dumps(manifest, indent=2))
    (d / "package-lock.json").write_text(json.dumps(lock, indent=2))
    print(f"Scenario '{args.mode}' injected into {d}")


if __name__ == "__main__":
    main()
