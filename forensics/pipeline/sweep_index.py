#!/usr/bin/env python3
"""sweep_index.py — Multi-root deduplicating SHA-256 sweeper with explicit exclusions.

Walks multiple directory roots in a single pass, pruning `--exclude` path prefixes
and `*.seal` custody directories, emitting:
  - `--index`: per-file SHA-256 rows (`source_root`, `rel_path`, `sha256`, `bytes`)
  - `--tree`: directory-level aggregate byte/file/unique-hash summary JSON
  - `--chunks`: self-hashed provenance log (`tool_sha256`, `index_sha256`)

Zero hardcoded user home paths or agent directories exist in this module.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from forensics.pipeline.object_index import sha256_stream

SCHEMA_VERSION = "shriek.forensics.sweep-index.v2"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_excluded(candidate: Path, excluded_resolved: list[Path]) -> bool:
    for ex in excluded_resolved:
        if candidate == ex or ex in candidate.parents:
            return True
    return False


def sweep_roots(
    roots: list[Path],
    index_path: Path,
    chunks_path: Path,
    tree_path: Path | None = None,
    excludes: list[Path] | None = None,
) -> dict[str, Any]:
    excluded_resolved = [p.resolve() for p in (excludes or [])]
    index_path.parent.mkdir(parents=True, exist_ok=True)
    chunks_path.parent.mkdir(parents=True, exist_ok=True)

    seen_hashes: set[str] = set()
    root_summaries: dict[str, dict[str, int]] = collections.defaultdict(
        lambda: {"files": 0, "bytes": 0, "unique_new_hashes": 0, "duplicates": 0}
    )
    total_files = 0
    total_bytes = 0
    started = utc_now_iso()

    with index_path.open("w", encoding="utf-8") as idx_fh:
        for raw_root in roots:
            root = raw_root.resolve()
            if not root.is_dir() or _is_excluded(root, excluded_resolved):
                continue
            root_label = root.name

            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dp = Path(dirpath)
                if _is_excluded(dp, excluded_resolved):
                    dirnames[:] = []
                    continue

                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if not d.endswith(".seal")
                    and d != ".git"
                    and not _is_excluded((dp / d).resolve(), excluded_resolved)
                )

                for fn in sorted(filenames):
                    if fn == ".DS_Store" or fn.startswith("._"):
                        continue
                    full = dp / fn
                    if _is_excluded(full.resolve() if not full.is_symlink() else full, excluded_resolved):
                        continue
                    try:
                        st = full.lstat()
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    try:
                        digest, nbytes = sha256_stream(full)
                    except OSError:
                        continue

                    is_dup = digest in seen_hashes
                    seen_hashes.add(digest)

                    total_files += 1
                    total_bytes += nbytes
                    rs = root_summaries[root_label]
                    rs["files"] += 1
                    rs["bytes"] += nbytes
                    if is_dup:
                        rs["duplicates"] += 1
                    else:
                        rs["unique_new_hashes"] += 1

                    idx_fh.write(
                        json.dumps(
                            {
                                "schema": SCHEMA_VERSION,
                                "source_root": root_label,
                                "rel_path": full.relative_to(root).as_posix(),
                                "sha256": digest,
                                "bytes": nbytes,
                                "mtime_ns": int(st.st_mtime_ns),
                                "duplicate_in_sweep": is_dup,
                            },
                            sort_keys=True,
                        )
                        + "\n"
                    )
        idx_fh.flush()
        os.fsync(idx_fh.fileno())

    index_sha256, _ = sha256_stream(index_path)
    tool_sha256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()

    tree_doc = {
        "schema": "shriek.forensics.sweep-tree.v2",
        "started_utc": started,
        "completed_utc": utc_now_iso(),
        "total_files": total_files,
        "total_bytes": total_bytes,
        "unique_sha256_count": len(seen_hashes),
        "roots": dict(sorted(root_summaries.items())),
        "index_sha256": index_sha256,
        "tool_sha256": tool_sha256,
    }
    if tree_path is not None:
        tree_path.parent.mkdir(parents=True, exist_ok=True)
        tree_path.write_text(json.dumps(tree_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    with chunks_path.open("a", encoding="utf-8") as cfh:
        cfh.write(json.dumps(tree_doc, sort_keys=True) + "\n")
        cfh.flush()
        os.fsync(cfh.fileno())

    return tree_doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Sweep multiple directory roots into a deduplicated SHA-256 index."
    )
    ap.add_argument("--index", required=True, type=Path, help="Output JSONL index path")
    ap.add_argument("--chunks", required=True, type=Path, help="Output provenance JSONL path")
    ap.add_argument("--tree", type=Path, default=None, help="Optional directory summary JSON path")
    ap.add_argument(
        "--exclude",
        type=Path,
        action="append",
        default=[],
        help="Directory or file path to prune from traversal (repeatable)",
    )
    ap.add_argument("roots", nargs="+", type=Path, help="One or more roots to sweep")
    args = ap.parse_args(argv)

    summary = sweep_roots(
        roots=args.roots,
        index_path=args.index,
        chunks_path=args.chunks,
        tree_path=args.tree,
        excludes=args.exclude,
    )
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
