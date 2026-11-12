#!/usr/bin/env python3
"""duckdb_query.py — Stage S6 read-only DuckDB analytical query seam.

Enforces two non-negotiable custody flags on every invocation:
  - `-readonly` : database file cannot be modified or WAL-Dirtied
  - `-no-agent` : disables DuckDB telemetry/extension phone-home hints

Records input SQL SHA-256 and output result SHA-256 into an optional provenance sidecar.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ALLOWED_MODES = ("json", "csv", "markdown", "box", "line")


def build_duckdb_command(
    duckdb_bin: str,
    db_path: Path,
    sql: str,
    mode: str = "json",
) -> list[str]:
    if mode not in ALLOWED_MODES:
        raise ValueError(f"Unsupported output mode {mode!r}; choose from {ALLOWED_MODES}")
    if not db_path.is_file():
        raise FileNotFoundError(f"DuckDB database file not found: {db_path}")
    return [duckdb_bin, str(db_path), "-readonly", "-no-agent", f"-{mode}", "-c", sql]


def execute_readonly_query(
    db_path: Path,
    sql: str,
    mode: str = "json",
    duckdb_bin: str | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    resolved_bin = duckdb_bin or shutil.which("duckdb")
    if not resolved_bin:
        raise FileNotFoundError("duckdb CLI binary not found on PATH (pass --duckdb-bin)")

    cmd = build_duckdb_command(resolved_bin, db_path, sql, mode=mode)
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    out_bytes = proc.stdout.encode("utf-8")
    return {
        "utc_iso": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "returncode": proc.returncode,
        "db_name": db_path.name,
        "sql_sha256": hashlib.sha256(sql.encode("utf-8")).hexdigest(),
        "output_sha256": hashlib.sha256(out_bytes).hexdigest(),
        "stdout": proc.stdout,
        "stderr": proc.stderr.strip(),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Execute a read-only (-readonly -no-agent) SQL query against an external DuckDB file."
    )
    ap.add_argument("--db", required=True, type=Path, help="External DuckDB file (outside git repo)")
    ap.add_argument("--sql", required=True, help="Read-only SQL query to execute")
    ap.add_argument("--mode", default="json", choices=ALLOWED_MODES, help="DuckDB output mode")
    ap.add_argument("--duckdb-bin", default=None, help="Explicit path to duckdb binary")
    ap.add_argument(
        "--provenance-out",
        type=Path,
        default=None,
        help="Optional JSON file recording SQL & result SHA-256 provenance",
    )
    args = ap.parse_args(argv)

    try:
        res = execute_readonly_query(
            db_path=args.db,
            sql=args.sql,
            mode=args.mode,
            duckdb_bin=args.duckdb_bin,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"DUCKDB-SEAM ERROR: {exc}", file=sys.stderr)
        return 2

    if args.provenance_out is not None:
        args.provenance_out.parent.mkdir(parents=True, exist_ok=True)
        prov = {k: v for k, v in res.items() if k != "stdout"}
        args.provenance_out.write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if res["returncode"] != 0:
        print(res["stderr"], file=sys.stderr)
        return res["returncode"]

    sys.stdout.write(res["stdout"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
