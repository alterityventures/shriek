#!/usr/bin/env python3
"""timeline_fuse.py — Stage S7 provenance-enforced SQLite & JSONL timeline fuser.

Implements two core architectural invariants from `docs/design/PLATFORM-DESIGN.md`:
  1. Structural Anti-Fabrication (`evidence_events` SQL view):
     Every event carries `provenance IN ('observed', 'inferred', 'synthesized', 'test')`.
     All evidentiary queries run against `evidence_events` (`WHERE provenance = 'observed'`),
     making it structurally impossible for synthetic/test rows to leak into case findings.
  2. Clock-Source Confidence Grading & Copy-Burst Downgrade:
     - `epoch_pinned`   -> 0.99 (cryptographic/signed epoch anchor)
     - `consensus`      -> 0.95 (multi-witness cross-checked clock)
     - `server_log`     -> 0.85 (authoritative remote/cloud audit timestamp)
     - `device_clock`   -> 0.65 (unsynchronized local OS clock)
     - `fs_mtime_claim` -> 0.30 (mutable filesystem mtime; auto-downgraded to 0.10 if part
                                 of a `>= 50` file 1-second copy/skew burst)
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

VALID_PROVENANCE = ("observed", "inferred", "synthesized", "test")

CLOCK_CONFIDENCE: dict[str, float] = {
    "epoch_pinned": 0.99,
    "consensus": 0.95,
    "server_log": 0.85,
    "device_clock": 0.65,
    "fs_mtime_claim": 0.30,
}

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS events (
    event_id         TEXT PRIMARY KEY,
    ts_utc           TEXT NOT NULL,
    ts_epoch_ns      INTEGER NOT NULL,
    clock_source     TEXT NOT NULL,
    clock_confidence REAL NOT NULL,
    provenance       TEXT NOT NULL CHECK (provenance IN ('observed', 'inferred', 'synthesized', 'test')),
    stream           TEXT NOT NULL,
    artifact_sha256  TEXT,
    event_type       TEXT NOT NULL,
    summary          TEXT NOT NULL,
    attributes_json  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts_epoch_ns);
CREATE INDEX IF NOT EXISTS idx_events_sha ON events (artifact_sha256);

CREATE VIEW IF NOT EXISTS evidence_events AS
SELECT
    event_id,
    ts_utc,
    ts_epoch_ns,
    clock_source,
    clock_confidence,
    provenance,
    stream,
    artifact_sha256,
    event_type,
    summary,
    attributes_json
FROM events
WHERE provenance = 'observed';
"""


def init_timeline_db(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    return conn


def ns_to_utc_iso(ts_ns: int) -> str:
    sec, rem_ns = divmod(ts_ns, 1_000_000_000)
    dt_obj = dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc)
    return f"{dt_obj.strftime('%Y-%m-%dT%H:%M:%S')}.{rem_ns // 1000:06d}Z"


def compute_event_id(
    ts_epoch_ns: int,
    stream: str,
    event_type: str,
    summary: str,
    artifact_sha256: str | None = None,
) -> str:
    payload = f"{ts_epoch_ns}|{stream}|{event_type}|{artifact_sha256 or ''}|{summary}"
    return "EV-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def insert_events(conn: sqlite3.Connection, events: list[dict[str, Any]]) -> int:
    inserted = 0
    with conn:
        for ev in events:
            prov = ev.get("provenance", "observed")
            if prov not in VALID_PROVENANCE:
                raise ValueError(f"Invalid provenance {prov!r}; expected one of {VALID_PROVENANCE}")
            clock_src = ev.get("clock_source", "device_clock")
            conf = float(ev.get("clock_confidence", CLOCK_CONFIDENCE.get(clock_src, 0.50)))
            ts_ns = int(ev["ts_epoch_ns"])
            ts_utc = ev.get("ts_utc") or ns_to_utc_iso(ts_ns)
            stream = str(ev["stream"])
            ev_type = str(ev["event_type"])
            summary = str(ev["summary"])
            art_sha = ev.get("artifact_sha256")
            ev_id = ev.get("event_id") or compute_event_id(ts_ns, stream, ev_type, summary, art_sha)
            attrs = ev.get("attributes") or {}

            cur = conn.execute(
                """
                INSERT OR IGNORE INTO events (
                    event_id, ts_utc, ts_epoch_ns, clock_source, clock_confidence,
                    provenance, stream, artifact_sha256, event_type, summary, attributes_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev_id,
                    ts_utc,
                    ts_ns,
                    clock_src,
                    conf,
                    prov,
                    stream,
                    art_sha,
                    ev_type,
                    summary,
                    json.dumps(attrs, sort_keys=True),
                ),
            )
            inserted += cur.rowcount
    return inserted


def ingest_register_sightings(
    conn: sqlite3.Connection,
    register_path: Path,
    burst_threshold: int = 50,
) -> dict[str, int]:
    """Ingest `register.jsonl` sightings as `fs_mtime_claim` events with copy-burst detection."""
    raw_sightings: list[dict[str, Any]] = []
    sec_buckets: collections.Counter[tuple[str, int]] = collections.Counter()

    with register_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            sha = obj["sha256"]
            id_class = obj.get("identified_class", "PENDING-BOX")
            for s in obj.get("sightings", []):
                mtime_ns = s.get("mtime_ns")
                if not isinstance(mtime_ns, int):
                    continue
                sec_bucket = mtime_ns // 1_000_000_000
                source = str(s["source"])
                sec_buckets[(source, sec_bucket)] += 1
                raw_sightings.append(
                    {
                        "sha256": sha,
                        "identified_class": id_class,
                        "source": source,
                        "rel_path": s["rel_path"],
                        "mtime_ns": mtime_ns,
                        "sec_bucket": sec_bucket,
                    }
                )

    events: list[dict[str, Any]] = []
    burst_flagged = 0
    for item in raw_sightings:
        bucket_count = sec_buckets[(item["source"], item["sec_bucket"])]
        is_burst = bucket_count >= burst_threshold
        if is_burst:
            burst_flagged += 1
        events.append(
            {
                "ts_epoch_ns": item["mtime_ns"],
                "clock_source": "fs_mtime_claim",
                "clock_confidence": 0.10 if is_burst else CLOCK_CONFIDENCE["fs_mtime_claim"],
                "provenance": "observed",
                "stream": f"fs:{item['source']}",
                "artifact_sha256": item["sha256"],
                "event_type": "FS_MTIME_CLAIM",
                "summary": f"{item['rel_path']} ({item['identified_class']})",
                "attributes": {
                    "rel_path": item["rel_path"],
                    "identified_class": item["identified_class"],
                    "copy_burst": is_burst,
                    "same_second_count": bucket_count,
                },
            }
        )

    inserted = insert_events(conn, events)
    return {"sightings_read": len(raw_sightings), "inserted": inserted, "copy_burst_events": burst_flagged}


def query_evidence_events(
    conn: sqlite3.Connection,
    min_confidence: float = 0.0,
    limit: int = 1000,
) -> list[dict[str, Any]]:
    """Query strictly from `evidence_events` (`provenance = 'observed'`)."""
    rows = conn.execute(
        """
        SELECT event_id, ts_utc, ts_epoch_ns, clock_source, clock_confidence,
               provenance, stream, artifact_sha256, event_type, summary, attributes_json
        FROM evidence_events
        WHERE clock_confidence >= ?
        ORDER BY ts_epoch_ns ASC, event_id ASC
        LIMIT ?
        """,
        (min_confidence, limit),
    ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["attributes"] = json.loads(d.pop("attributes_json"))
        out.append(d)
    return out


def export_evidence_jsonl(conn: sqlite3.Connection, out_jsonl: Path, min_confidence: float = 0.0) -> int:
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    rows = query_evidence_events(conn, min_confidence=min_confidence, limit=10_000_000)
    with out_jsonl.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    return len(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Stage S7 provenance-enforced SQLite & JSONL forensic timeline fuser."
    )
    ap.add_argument("--db", required=True, type=Path, help="External SQLite database path (outside git)")
    ap.add_argument("--register", type=Path, default=None, help="Optional Stage S5 register.jsonl to ingest")
    ap.add_argument("--events-jsonl", type=Path, default=None, help="Optional pre-parsed events JSONL to ingest")
    ap.add_argument("--export-jsonl", type=Path, default=None, help="Optional path to export observed evidence_events")
    ap.add_argument("--burst-threshold", type=int, default=50, help="Same-second mtime threshold for copy-burst downgrade")
    args = ap.parse_args(argv)

    args.db.parent.mkdir(parents=True, exist_ok=True)
    conn = init_timeline_db(args.db)
    summary: dict[str, Any] = {"db": str(args.db)}

    try:
        if args.register is not None:
            summary["register_ingest"] = ingest_register_sightings(
                conn, args.register, burst_threshold=args.burst_threshold
            )
        if args.events_jsonl is not None:
            batch = [
                json.loads(ln)
                for ln in args.events_jsonl.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            summary["events_inserted"] = insert_events(conn, batch)
        if args.export_jsonl is not None:
            summary["exported_evidence_rows"] = export_evidence_jsonl(conn, args.export_jsonl)
    finally:
        conn.close()

    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
