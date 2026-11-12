#!/usr/bin/env python3
"""register_build.py — Stage S5 deterministic SHA-256 object register & cross-volume joiner.

Joins one or more Stage S3 `label=objects.jsonl` manifests by whole-file `sha256` without
copying or moving raw evidence bytes ("no-ETL lake"):
  - Tracks every `(source_label, rel_path, mtime_ns)` sighting per unique `sha256`.
  - Overlays Stage S4 `identified.jsonl` results (`identification_status: "BOX-CLEARED"`
    vs `"UNIDENTIFIED"` when still awaiting boxed inspection).
  - Applies configurable `--hazard-prefix` path tags so untrusted subtrees remain fenced.
  - Emits `register.jsonl`, `register.sha-sorted.jsonl`, `register-stats.json`, and
    `.sha256` sidecars.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.forensics.register.v2"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write_with_sha256(path: Path, raw_bytes: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw_bytes)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    path.with_name(path.name + ".sha256").write_text(
        f"{digest}  {path.name}\n", encoding="utf-8"
    )
    return digest


def build_register(
    labeled_indexes: list[tuple[str, Path]],
    out_dir: Path,
    identified_paths: list[Path] | None = None,
    hazard_prefixes: list[str] | None = None,
) -> dict[str, Any]:
    hazard_prefixes = [hp.strip("/") for hp in (hazard_prefixes or []) if hp.strip("/")]

    # Map sha256 -> Stage S4 identification metadata
    id_by_sha: dict[str, dict[str, Any]] = {}
    for id_path in identified_paths or []:
        with id_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                sha = rec.get("sha256")
                if isinstance(sha, str) and rec.get("sha256_verify") in ("OK", "UNCHECKED"):
                    id_by_sha[sha] = rec

    objects: dict[str, dict[str, Any]] = {}
    total_sightings = 0

    for label, idx_path in labeled_indexes:
        with idx_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                sha = row.get("sha256")
                rel = row.get("rel_path")
                if not isinstance(sha, str) or not isinstance(rel, str):
                    continue

                total_sightings += 1
                entry = objects.get(sha)
                if entry is None:
                    entry = {
                        "schema": SCHEMA_VERSION,
                        "sha256": sha,
                        "bytes": int(row.get("bytes", 0)),
                        "sources": set(),
                        "sightings": [],
                        "hazard_fenced": False,
                    }
                    objects[sha] = entry

                entry["sources"].add(label)
                entry["sightings"].append(
                    {
                        "source": label,
                        "rel_path": rel,
                        "mtime_ns": row.get("mtime_ns"),
                    }
                )
                norm_rel = rel.lstrip("/")
                if any(norm_rel == hp or norm_rel.startswith(hp + "/") for hp in hazard_prefixes):
                    entry["hazard_fenced"] = True

    sorted_shas = sorted(objects.keys())
    out_rows: list[dict[str, Any]] = []
    class_counts: collections.Counter[str] = collections.Counter()
    cleared_count = 0
    cross_source_count = 0

    for obj_idx, sha in enumerate(sorted_shas, start=1):
        entry = objects[sha]
        sources_sorted = sorted(entry["sources"])
        if len(sources_sorted) > 1:
            cross_source_count += 1

        id_rec = id_by_sha.get(sha)
        if id_rec is not None:
            id_status = "BOX-CLEARED"
            id_class = str(id_rec.get("magic_kind", "UNKNOWN"))
            flags = list(id_rec.get("flags", []))
            cred_withheld = bool(id_rec.get("cred_withheld", False))
            cleared_count += 1
        else:
            id_status = "UNIDENTIFIED"
            id_class = "PENDING-BOX"
            flags = []
            cred_withheld = False

        if entry["hazard_fenced"] and "HAZARD-PREFIX" not in flags:
            flags.append("HAZARD-PREFIX")

        class_counts[id_class] += 1
        out_rows.append(
            {
                "schema": SCHEMA_VERSION,
                "object_id": f"OBJ-{obj_idx:07d}",
                "sha256": sha,
                "bytes": entry["bytes"],
                "source_count": len(sources_sorted),
                "sources": sources_sorted,
                "sighting_count": len(entry["sightings"]),
                "sightings": sorted(
                    entry["sightings"], key=lambda s: (s["source"], s["rel_path"])
                ),
                "identification_status": id_status,
                "identified_class": id_class,
                "flags": flags,
                "cred_withheld": cred_withheld,
            }
        )

    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_bytes = "".join(json.dumps(r, sort_keys=True) + "\n" for r in out_rows).encode("utf-8")
    reg_sha = _write_with_sha256(out_dir / "register.jsonl", jsonl_bytes)
    _write_with_sha256(out_dir / "register.sha-sorted.jsonl", jsonl_bytes)

    stats = {
        "schema": "shriek.forensics.register-stats.v2",
        "built_utc": utc_now_iso(),
        "input_sources": [lbl for lbl, _ in labeled_indexes],
        "total_sightings": total_sightings,
        "unique_objects": len(out_rows),
        "dedup_saved_sightings": total_sightings - len(out_rows),
        "cross_source_objects": cross_source_count,
        "box_cleared_objects": cleared_count,
        "unidentified_objects": len(out_rows) - cleared_count,
        "by_identified_class": dict(sorted(class_counts.items())),
        "register_jsonl_sha256": reg_sha,
    }
    _write_with_sha256(
        out_dir / "register-stats.json",
        (json.dumps(stats, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )
    return stats


def _parse_labeled_index(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        p = Path(spec)
        return p.stem, p
    label, raw_path = spec.split("=", 1)
    return label.strip(), Path(raw_path.strip())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Build the Stage S5 content-addressed SHA-256 object register."
    )
    ap.add_argument(
        "--index",
        action="append",
        required=True,
        metavar="LABEL=PATH",
        help="Stage S3 index specification as label=path/to/objects.jsonl (repeatable)",
    )
    ap.add_argument(
        "--identified",
        type=Path,
        action="append",
        default=[],
        help="Optional Stage S4 identified.jsonl overlay (repeatable)",
    )
    ap.add_argument(
        "--hazard-prefix",
        action="append",
        default=[],
        help="Relative path prefix to tag with HAZARD-PREFIX (repeatable)",
    )
    ap.add_argument("--out-dir", required=True, type=Path, help="Output directory for register artifacts")
    args = ap.parse_args(argv)

    labeled = [_parse_labeled_index(s) for s in args.index]
    stats = build_register(
        labeled_indexes=labeled,
        out_dir=args.out_dir,
        identified_paths=args.identified,
        hazard_prefixes=args.hazard_prefix,
    )
    print(json.dumps(stats, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
