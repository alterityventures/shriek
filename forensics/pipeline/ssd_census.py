#!/usr/bin/env python3
"""ssd_census.py — Stage S2 read-only `lstat` volume census.

Walks named subdirectories under `--root` (or `--root` itself when no names are passed)
using `os.lstat` with `followlinks=False`. Never opens file contents.

Special custody rule:
  Any directory ending in `.seal` is Inventoried by entry count and total byte size ONLY
  (`kind: "seal_custody_dir"`, `seal_inventory_only: True`) without emitting individual
  seal internals into the corpus object pipeline.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.forensics.ssd-census.v2"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _inventory_seal_dir(seal_dir: Path) -> tuple[int, int]:
    file_count = 0
    byte_total = 0
    for dp, _, fns in os.walk(seal_dir, followlinks=False):
        for fn in fns:
            try:
                st = os.lstat(os.path.join(dp, fn))
                file_count += 1
                byte_total += int(st.st_size)
            except OSError:
                continue
    return file_count, byte_total


def load_completed_relpaths(out_path: Path) -> set[str]:
    done: set[str] = set()
    if not out_path.is_file():
        return done
    with out_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                rel = rec.get("rel_path")
                if isinstance(rel, str):
                    done.add(rel)
            except json.JSONDecodeError:
                continue
    return done


def run_census(
    root: Path,
    out_path: Path,
    targets: list[str] | None = None,
    resume: bool = True,
) -> dict[str, int]:
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Evidence root not found: {root}")

    seen = load_completed_relpaths(out_path) if resume else set()
    scan_roots = [root / name for name in targets] if targets else [root]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if (resume and out_path.exists()) else "w"
    counts = {"files": 0, "symlinks": 0, "seal_dirs": 0, "skipped_resume": 0, "errors": 0}

    with out_path.open(mode, encoding="utf-8") as fh:
        for start in scan_roots:
            if not start.exists() and not start.is_symlink():
                counts["errors"] += 1
                continue

            for dirpath, dirnames, filenames in os.walk(start, followlinks=False):
                dp = Path(dirpath)
                kept_dirs: list[str] = []
                for d in sorted(dirnames):
                    if d.endswith(".seal"):
                        seal_full = dp / d
                        rel_seal = seal_full.relative_to(root).as_posix()
                        if rel_seal in seen:
                            counts["skipped_resume"] += 1
                            continue
                        fcount, btotal = _inventory_seal_dir(seal_full)
                        row: dict[str, Any] = {
                            "schema": SCHEMA_VERSION,
                            "rel_path": rel_seal,
                            "kind": "seal_custody_dir",
                            "seal_inventory_only": True,
                            "member_count": fcount,
                            "bytes": btotal,
                        }
                        fh.write(json.dumps(row, sort_keys=True) + "\n")
                        counts["seal_dirs"] += 1
                    else:
                        kept_dirs.append(d)
                dirnames[:] = kept_dirs

                for fn in sorted(filenames):
                    full = dp / fn
                    rel = full.relative_to(root).as_posix()
                    if rel in seen:
                        counts["skipped_resume"] += 1
                        continue
                    try:
                        st = full.lstat()
                    except OSError as exc:
                        err_row = {
                            "schema": SCHEMA_VERSION,
                            "rel_path": rel,
                            "kind": "stat_error",
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                        fh.write(json.dumps(err_row, sort_keys=True) + "\n")
                        counts["errors"] += 1
                        continue

                    if stat.S_ISLNK(st.st_mode):
                        kind = "symlink"
                        counts["symlinks"] += 1
                    elif stat.S_ISREG(st.st_mode):
                        kind = "file"
                        counts["files"] += 1
                    else:
                        kind = "special"

                    rec = {
                        "schema": SCHEMA_VERSION,
                        "rel_path": rel,
                        "kind": kind,
                        "bytes": int(st.st_size),
                        "mtime_ns": int(st.st_mtime_ns),
                        "mode": oct(st.st_mode & 0o7777),
                        "ino": int(st.st_ino),
                    }
                    fh.write(json.dumps(rec, sort_keys=True) + "\n")

        fh.flush()
        os.fsync(fh.fileno())

    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Stage S2 read-only lstat volume census (*.seal counted inventory-only)."
    )
    ap.add_argument("--root", required=True, type=Path, help="Read-only evidence volume root")
    ap.add_argument("--out", required=True, type=Path, help="Output census JSONL path")
    ap.add_argument(
        "--no-resume",
        action="store_true",
        help="Overwrite output JSONL instead of resuming",
    )
    ap.add_argument("names", nargs="*", help="Optional top-level entries inside --root to scan")
    args = ap.parse_args(argv)

    counts = run_census(
        root=args.root,
        out_path=args.out,
        targets=args.names or None,
        resume=not args.no_resume,
    )
    print(json.dumps({"utc_iso": utc_now_iso(), "out": str(args.out), **counts}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
