#!/usr/bin/env python3
"""Independent ground truth for SBOM coverage.

Walks a node_modules tree copied out of the built image and lists every
installed package as (name, version), without using any SBOM tool.

Usage: image_inventory.py <extracted node_modules dir> --out image-inventory.json
"""
import argparse
import json
from pathlib import Path


def walk(node_modules: Path, found: set):
    if not node_modules.is_dir():
        return
    for child in node_modules.iterdir():
        if child.name.startswith("."):
            continue
        pkg_dirs = [c for c in child.iterdir() if c.is_dir()] if child.name.startswith("@") and child.is_dir() else [child]
        for pkg in pkg_dirs:
            manifest = pkg / "package.json"
            if manifest.is_file() and not pkg.is_symlink():
                try:
                    data = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                if data.get("name") and data.get("version"):
                    found.add((data["name"], data["version"]))
            walk(pkg / "node_modules", found)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    found = set()
    walk(Path(args.root), found)
    items = [{"name": n, "version": v} for n, v in sorted(found)]
    Path(args.out).write_text(json.dumps({"ecosystem": "npm", "packages": items}, indent=1))
    print(f"{len(items)} installed packages found")


if __name__ == "__main__":
    main()
