#!/usr/bin/env python3
"""seal.py — Cryptographic directory custody seal and drift/tamper tripwire.

Creates deterministic per-file SHA-256 manifests with a second-order counter-seal
(`manifest_sha256`) over canonicalized file entries, and verifies live directory
trees against prior manifests.

Exit codes:
  0 — Seal written, or verification verdict is CLEAN
  1 — Verification verdict is DRIFT (added, removed, or modified files)
  2 — Verification verdict is MANIFEST_TAMPERED (counter-seal mismatch)
  3 — Invalid manifest input (e.g., passing a verify report instead of a seal) or I/O error
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.defsec.seal.v2"
CHUNK_BYTES = 1 << 20  # 1 MiB streaming reads
SKIP_NAMES = frozenset({".DS_Store"})
PREVIEW_CAP = 40


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _should_skip_name(name: str) -> bool:
    return name in SKIP_NAMES or name.startswith("._")


def sha256_file(path: Path) -> tuple[str, int]:
    """Stream-hash a regular file in 1 MiB chunks.

    Returns (token_or_hex, byte_count). Zero-byte files return ("ZEROBYTES", 0)
    so accidental truncation to empty stands out visually in diffs. Unreadable
    files return ("ERR:<ExceptionType>", -1) without aborting the walk.
    """
    h = hashlib.sha256()
    total = 0
    try:
        with path.open("rb") as fh:
            while True:
                buf = fh.read(CHUNK_BYTES)
                if not buf:
                    break
                h.update(buf)
                total += len(buf)
    except OSError as exc:
        return f"ERR:{type(exc).__name__}", -1

    if total == 0:
        return "ZEROBYTES", 0
    return h.hexdigest(), total


def compute_counter_seal(files_map: dict[str, dict[str, Any]]) -> str:
    """Compute canonical SHA-256 over the `files` mapping."""
    canonical = json.dumps(files_map, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def seal_tree(root: Path, label: str | None = None) -> dict[str, Any]:
    """Walk `root` without following symlinks and produce a counter-sealed manifest."""
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Target root is not a directory: {root}")

    files: dict[str, dict[str, Any]] = {}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # Prune AppleDouble, Finder cruft, .git internals, and nested *.seal custody dirs.
        dirnames[:] = sorted(
            d
            for d in dirnames
            if not _should_skip_name(d) and not d.endswith(".seal") and d != ".git"
        )
        for fn in sorted(filenames):
            if _should_skip_name(fn):
                continue
            full = Path(dirpath) / fn
            rel = full.relative_to(root).as_posix()
            try:
                st = full.lstat()
            except OSError as exc:
                files[rel] = {
                    "sha256": f"ERR:{type(exc).__name__}",
                    "bytes": -1,
                    "mtime": 0.0,
                    "mode": "0o0",
                }
                continue

            if os.path.islink(full):
                try:
                    target = os.readlink(full)
                    digest = "SYMLINK:" + hashlib.sha256(
                        os.fsencode(target)
                    ).hexdigest()
                    nbytes = int(st.st_size)
                except OSError as exc:
                    digest = f"ERR:{type(exc).__name__}"
                    nbytes = -1
            elif os.path.isfile(full):
                digest, nbytes = sha256_file(full)
            else:
                # FIFOs, sockets, device nodes: record metadata marker only.
                digest = "SPECIAL"
                nbytes = 0

            files[rel] = {
                "sha256": digest,
                "bytes": nbytes,
                "mtime": round(st.st_mtime, 3),
                "mode": oct(st.st_mode & 0o7777),
            }

    total_bytes = sum(max(entry["bytes"], 0) for entry in files.values())
    error_count = sum(1 for entry in files.values() if entry["bytes"] < 0)
    manifest_sha256 = compute_counter_seal(files)

    return {
        "schema": SCHEMA_VERSION,
        "label": label or root.name,
        "root_name": root.name,
        "created_utc": utc_now_iso(),
        "file_count": len(files),
        "total_bytes": total_bytes,
        "error_count": error_count,
        "manifest_sha256": manifest_sha256,
        "files": files,
    }


def verify_tree(root: Path, prev: dict[str, Any]) -> dict[str, Any]:
    """Verify live `root` against a previously generated seal manifest `prev`.

    Raises ValueError if `prev` lacks required seal fields (preventing accidental
    overwrite/verification against a prior verify report).
    """
    if (
        not isinstance(prev, dict)
        or "files" not in prev
        or "manifest_sha256" not in prev
        or not isinstance(prev["files"], dict)
    ):
        raise ValueError(
            "Invalid seal manifest: missing 'files' dict or 'manifest_sha256' "
            "(ensure --verify points to a seal manifest, not a verify report)."
        )

    prev_files: dict[str, dict[str, Any]] = prev["files"]
    recomputed_counter = compute_counter_seal(prev_files)
    # Backward-compatible check for legacy space-separated json.dumps(sort_keys=True)
    legacy_counter = hashlib.sha256(
        json.dumps(prev_files, sort_keys=True).encode("utf-8")
    ).hexdigest()

    expected_counter = prev["manifest_sha256"]
    if expected_counter not in (recomputed_counter, legacy_counter):
        return {
            "schema": "shriek.defsec.seal-verify.v2",
            "checked_utc": utc_now_iso(),
            "verdict": "MANIFEST_TAMPERED",
            "expected_manifest_sha256": expected_counter,
            "computed_manifest_sha256": recomputed_counter,
            "added_count": 0,
            "removed_count": 0,
            "changed_count": 0,
            "unchanged_count": 0,
            "added": [],
            "removed": [],
            "changed": [],
        }

    cur = seal_tree(root, label=prev.get("label"))
    cur_files = cur["files"]

    added = sorted(k for k in cur_files if k not in prev_files)
    removed = sorted(k for k in prev_files if k not in cur_files)
    changed = sorted(
        k
        for k in cur_files
        if k in prev_files and cur_files[k].get("sha256") != prev_files[k].get("sha256")
    )
    unchanged_count = sum(
        1
        for k in cur_files
        if k in prev_files and cur_files[k].get("sha256") == prev_files[k].get("sha256")
    )

    verdict = "CLEAN" if not (added or removed or changed) else "DRIFT"
    return {
        "schema": "shriek.defsec.seal-verify.v2",
        "checked_utc": utc_now_iso(),
        "label": prev.get("label", root.name),
        "verdict": verdict,
        "baseline_manifest_sha256": expected_counter,
        "current_manifest_sha256": cur["manifest_sha256"],
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "unchanged_count": unchanged_count,
        "error_count": cur["error_count"],
        "added": added[:PREVIEW_CAP],
        "removed": removed[:PREVIEW_CAP],
        "changed": changed[:PREVIEW_CAP],
    }


def write_json_with_sidecar(path: Path, payload: dict[str, Any]) -> str:
    """Write formatted JSON and a `<filename>.sha256` sidecar; return hex digest."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    sidecar = path.with_name(path.name + ".sha256")
    sidecar.write_text(f"{digest}  {path.name}\n", encoding="utf-8")
    return digest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Seal a directory tree or verify it against a prior seal manifest."
    )
    ap.add_argument("directory", type=Path, help="Target directory to seal or verify")
    ap.add_argument("--name", default=None, help="Logical label for this seal")
    ap.add_argument(
        "--verify",
        type=Path,
        default=None,
        metavar="MANIFEST_JSON",
        help="Verify target directory against an existing seal manifest",
    )
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Directory to write output JSON + .sha256 sidecar (prints JSON to stdout if omitted)",
    )
    args = ap.parse_args(argv)

    if args.verify is not None:
        try:
            prev_data = json.loads(args.verify.read_text(encoding="utf-8"))
            report = verify_tree(args.directory, prev_data)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"SEAL-VERIFY ERROR: {exc}", file=sys.stderr)
            return 3

        if args.out_dir is not None:
            stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            label = args.name or report.get("label") or args.directory.resolve().name
            out_path = args.out_dir / f"verify-{label}-{stamp}.json"
            write_json_with_sidecar(out_path, report)
        else:
            print(json.dumps(report, indent=2, sort_keys=True))

        if report["verdict"] == "MANIFEST_TAMPERED":
            return 2
        return 0 if report["verdict"] == "CLEAN" else 1

    try:
        manifest = seal_tree(args.directory, label=args.name)
    except OSError as exc:
        print(f"SEAL ERROR: {exc}", file=sys.stderr)
        return 3

    if args.out_dir is not None:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        label = manifest["label"]
        out_path = args.out_dir / f"seal-{label}-{stamp}.json"
        digest = write_json_with_sidecar(out_path, manifest)
        print(
            json.dumps(
                {
                    "status": "SEALED",
                    "out": str(out_path),
                    "file_count": manifest["file_count"],
                    "total_bytes": manifest["total_bytes"],
                    "manifest_sha256": manifest["manifest_sha256"],
                    "file_sha256": digest,
                }
            )
        )
    else:
        print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
