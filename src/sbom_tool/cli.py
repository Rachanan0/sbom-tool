import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .cyclonedx import build_bom
from .scanners import scan_package_lock, scan_requirements

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__"}


def find_files(root):
    root = Path(root)
    if root.is_file():
        yield root
        return
    for dp, dn, fn in os.walk(root):
        dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
        for f in sorted(fn):
            if f == "package-lock.json" or (f.startswith("requirements") and f.endswith(".txt")):
                yield Path(dp) / f


def main(argv=None):
    p = argparse.ArgumentParser(prog="sbom-tool", description="CycloneDX 1.5 SBOM generator")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a directory or a single lock/requirements file")
    s.add_argument("path")
    s.add_argument("-o", "--output", help="output file (default: stdout)")
    s.add_argument("-n", "--name", help="project name (default: directory name)")
    s.add_argument("--licenses", action="store_true",
                   help="look up licenses for pinned pip packages on PyPI (needs internet)")
    args = p.parse_args(argv)

    target = Path(args.path).resolve()
    name = args.name or (target.stem if target.is_file() else target.name)

    results, scanned = [], []
    for f in find_files(target):
        try:
            results.append(scan_package_lock(f) if f.name == "package-lock.json" else scan_requirements(f))
            scanned.append(str(f))
        except Exception as e:
            print(f"warning: failed to scan {f}: {e}", file=sys.stderr)

    if not results:
        print("error: no package-lock.json or requirements*.txt found", file=sys.stderr)
        return 1

    bom = build_bom(name, results)
    if args.licenses:
        from .licenses import enrich
        found, missing = enrich(bom)
        print(f"licenses: {found} found, {missing} not found", file=sys.stderr)
    text = json.dumps(bom, indent=2)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    print(f"scanned {len(scanned)} file(s), {len(bom['components'])} component(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
