#!/usr/bin/env python3
"""object_index.py — Stage S3 streaming SHA-256 content-addressed indexer.

Features preserved & hardened:
  - 4 MiB streaming SHA-256 reads (`CHUNK_BYTES = 4 * 1024 * 1024`) on the host lane;
    zero format parsing or decompression on the host.
  - Crash-tail recovery (`load_resume`): inspects `index_path`, truncates any partial
    trailing line left by an interrupted run or power loss, and resumes cleanly.
  - `*.seal` directory pruning (never mixes custody seals into corpus object rows).
  - Symlinks recorded in a sidecar (`<index>.symlinks.jsonl`) without dereferencing.
  - `fsync` every 128 rows plus final `chunks.jsonl` provenance row recording
    `index_sha256` and `tool_sha256`.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.forensics.object-index.v2"
CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB streaming chunks
FSYNC_INTERVAL = 128


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_stream(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            buf = fh.read(CHUNK_BYTES)
            if not buf:
                break
            h.update(buf)
            total += len(buf)
    return h.hexdigest(), total


def self_tool_sha256() -> str:
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


def load_resume(index_path: Path) -> tuple[set[str], int]:
    """Read completed `rel_path` keys and truncate any incomplete crash-tail line.

    Returns `(completed_relpaths, truncated_bytes)`.
    """
    completed: set[str] = set()
    if not index_path.is_file():
        return completed, 0

    raw = index_path.read_bytes()
    if not raw:
        return completed, 0

    valid_offset = 0
    truncated = 0
    pos = 0
    for line in raw.splitlines(keepends=True):
        if not line.endswith(b"\n"):
            truncated += len(line)
            break
        try:
            rec = json.loads(line.decode("utf-8"))
            rel = rec.get("rel_path")
            if isinstance(rel, str):
                completed.add(rel)
            valid_offset = pos + len(line)
            pos = valid_offset
        except (UnicodeDecodeError, json.JSONDecodeError):
            truncated += len(raw) - valid_offset
            break

    if truncated > 0:
        with index_path.open("r+b") as fh:
            fh.truncate(valid_offset)
            fh.flush()
            os.fsync(fh.fileno())

    return completed, truncated


def index_roots(
    root: Path,
    index_path: Path,
    chunks_path: Path,
    phase: str = "S3-INDEX",
    names: list[str] | None = None,
) -> dict[str, Any]:
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Evidence root is not a directory: {root}")

    index_path.parent.mkdir(parents=True, exist_ok=True)
    chunks_path.parent.mkdir(parents=True, exist_ok=True)
    symlinks_path = index_path.with_name(index_path.stem + ".symlinks.jsonl")

    done_paths, truncated_bytes = load_resume(index_path)
    targets = [root / n for n in names] if names else [root]

    indexed_count = 0
    indexed_bytes = 0
    symlink_count = 0
    error_count = 0
    skipped_resume = 0
    started_utc = utc_now_iso()

    with (
        index_path.open("a", encoding="utf-8") as idx_fh,
        symlinks_path.open("a", encoding="utf-8") as sym_fh,
    ):
        for target in targets:
            if not target.exists() and not target.is_symlink():
                error_count += 1
                continue

            walk_iter = (
                [(str(target.parent), [], [target.name])]
                if (target.is_file() or target.is_symlink())
                else os.walk(target, followlinks=False)
            )

            for dirpath, dirnames, filenames in walk_iter:
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if not d.endswith(".seal") and d != ".git"
                )
                for fn in sorted(filenames):
                    if fn == ".DS_Store" or fn.startswith("._"):
                        continue
                    full = Path(dirpath) / fn
                    rel = full.relative_to(root).as_posix()
                    if rel in done_paths:
                        skipped_resume += 1
                        continue

                    try:
                        st = full.lstat()
                    except OSError as exc:
                        error_count += 1
                        idx_fh.write(
                            json.dumps(
                                {
                                    "schema": SCHEMA_VERSION,
                                    "phase": phase,
                                    "rel_path": rel,
                                    "status": "STAT_ERR",
                                    "error": f"{type(exc).__name__}: {exc}",
                                },
                                sort_keys=True,
                            )
                            + "\n"
                        )
                        continue

                    if stat.S_ISLNK(st.st_mode):
                        try:
                            link_target = os.readlink(full)
                        except OSError:
                            link_target = "<unreadable>"
                        sym_fh.write(
                            json.dumps(
                                {
                                    "rel_path": rel,
                                    "target": link_target,
                                    "mtime_ns": int(st.st_mtime_ns),
                                },
                                sort_keys=True,
                            )
                            + "\n"
                        )
                        symlink_count += 1
                        continue

                    if not stat.S_ISREG(st.st_mode):
                        continue

                    try:
                        digest, nbytes = sha256_stream(full)
                        row = {
                            "schema": SCHEMA_VERSION,
                            "phase": phase,
                            "rel_path": rel,
                            "sha256": digest,
                            "bytes": nbytes,
                            "mtime_ns": int(st.st_mtime_ns),
                            "ext": full.suffix.lower(),
                            "status": "OK",
                        }
                        indexed_count += 1
                        indexed_bytes += nbytes
                    except OSError as exc:
                        error_count += 1
                        row = {
                            "schema": SCHEMA_VERSION,
                            "phase": phase,
                            "rel_path": rel,
                            "sha256": None,
                            "bytes": int(st.st_size),
                            "mtime_ns": int(st.st_mtime_ns),
                            "ext": full.suffix.lower(),
                            "status": f"READ_ERR:{type(exc).__name__}",
                        }

                    idx_fh.write(json.dumps(row, sort_keys=True) + "\n")
                    if indexed_count % FSYNC_INTERVAL == 0:
                        idx_fh.flush()
                        os.fsync(idx_fh.fileno())

        idx_fh.flush()
        os.fsync(idx_fh.fileno())
        sym_fh.flush()
        os.fsync(sym_fh.fileno())

    index_sha256, index_file_bytes = sha256_stream(index_path)
    chunk_record = {
        "schema": "shriek.forensics.object-chunk.v2",
        "phase": phase,
        "started_utc": started_utc,
        "completed_utc": utc_now_iso(),
        "root_name": root.name,
        "targets": names or ["."],
        "indexed_count": indexed_count,
        "indexed_bytes": indexed_bytes,
        "symlink_count": symlink_count,
        "skipped_resume": skipped_resume,
        "truncated_tail_bytes": truncated_bytes,
        "error_count": error_count,
        "index_path": index_path.name,
        "index_file_bytes": index_file_bytes,
        "index_sha256": index_sha256,
        "tool_sha256": self_tool_sha256(),
    }
    with chunks_path.open("a", encoding="utf-8") as cfh:
        cfh.write(json.dumps(chunk_record, sort_keys=True) + "\n")
        cfh.flush()
        os.fsync(cfh.fileno())

    return chunk_record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Stage S3 4 MiB streaming SHA-256 indexer with crash-tail recovery."
    )
    ap.add_argument("--phase", default="S3-INDEX", help="Logical phase/pass label")
    ap.add_argument("--root", required=True, type=Path, help="Read-only evidence root")
    ap.add_argument("--index", required=True, type=Path, help="Output objects JSONL path")
    ap.add_argument("--chunks", required=True, type=Path, help="Output chunk provenance JSONL path")
    ap.add_argument("names", nargs="*", help="Optional top-level subdirectories/files under --root")
    args = ap.parse_args(argv)

    summary = index_roots(
        root=args.root,
        index_path=args.index,
        chunks_path=args.chunks,
        phase=args.phase,
        names=args.names or None,
    )
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
