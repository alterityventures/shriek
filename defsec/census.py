#!/usr/bin/env python3
"""census.py — Point-in-time host, clock, listener, and custody-root census.

Captures a read-only snapshot of host identity (with privacy-safe SHA-256 hardware
anchor), UTC/monotonic clock state, active TCP listeners, and optional seal-root
summaries, then embeds a canonical `self_seal` plus `.sha256` sidecar.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from defsec.seal import seal_tree, write_json_with_sidecar

SCHEMA_VERSION = "shriek.defsec.census.v2"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run_cmd(cmd: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", f"{type(exc).__name__}: {exc}"


def _hardware_id_sha256() -> str | None:
    """Derive a SHA-256 hash of the platform hardware identifier without storing raw UUID."""
    sysname = platform.system()
    raw_id: str | None = None
    if sysname == "Darwin":
        rc, out, _ = _run_cmd(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"])
        if rc == 0:
            m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
            if m:
                raw_id = m.group(1)
    elif sysname == "Linux":
        for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
            try:
                if candidate.is_file():
                    raw_id = candidate.read_text(encoding="utf-8").strip()
                    break
            except OSError:
                continue

    if not raw_id:
        return None
    return hashlib.sha256(raw_id.encode("utf-8")).hexdigest()


def host_fingerprint() -> dict[str, Any]:
    uname = platform.uname()
    return {
        "hostname_sha256": hashlib.sha256(
            socket.gethostname().encode("utf-8")
        ).hexdigest()[:16],
        "system": uname.system,
        "release": uname.release,
        "machine": uname.machine,
        "python": platform.python_version(),
        "uid": os.getuid() if hasattr(os, "getuid") else None,
        "hardware_id_sha256": _hardware_id_sha256(),
    }


def clock_state() -> dict[str, Any]:
    wall_epoch = time.time()
    mono_ns = time.monotonic_ns()
    # Single format operand "+%Z %z" avoids BSD/GNU date multi-arg failure.
    rc_tz, tz_out, tz_err = _run_cmd(["date", "+%Z %z"])

    ntp_status: dict[str, Any] = {"method": "none", "synced": None}
    if shutil.which("timedatectl"):
        rc, out, _ = _run_cmd(
            ["timedatectl", "show", "-p", "NTPSynchronized", "-p", "SystemClockSynchronized"]
        )
        if rc == 0:
            kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
            ntp_status = {
                "method": "timedatectl",
                "synced": kv.get("SystemClockSynchronized") == "yes"
                or kv.get("NTPSynchronized") == "yes",
                "raw": kv,
            }

    return {
        "utc_iso": utc_now_iso(),
        "wall_epoch_s": round(wall_epoch, 6),
        "monotonic_ns": mono_ns,
        "local_tz": tz_out if rc_tz == 0 else f"ERR:{tz_err}",
        "ntp": ntp_status,
    }


def collect_listeners() -> dict[str, Any]:
    """Collect active TCP listening sockets via lsof (macOS/BSD) or ss (Linux)."""
    lsof_bin = shutil.which("lsof") or (
        "/usr/sbin/lsof" if Path("/usr/sbin/lsof").exists() else None
    )
    if lsof_bin:
        rc, out, err = _run_cmd([lsof_bin, "-nP", "-iTCP", "-sTCP:LISTEN"])
        if rc == 0 or out:
            lines = [ln for ln in out.splitlines() if ln.strip()]
            entries: list[dict[str, str]] = []
            for ln in lines[1:]:
                parts = ln.split()
                if len(parts) >= 9:
                    entries.append(
                        {
                            "command": parts[0],
                            "pid": parts[1],
                            "proto": parts[7],
                            "endpoint": parts[8],
                        }
                    )
            return {"collector": "lsof", "count": len(entries), "listeners": entries}

    ss_bin = shutil.which("ss")
    if ss_bin:
        rc, out, err = _run_cmd([ss_bin, "-tulnp"])
        if rc == 0:
            lines = [ln for ln in out.splitlines() if ln.strip()]
            entries = [{"raw": ln} for ln in lines[1:]]
            return {"collector": "ss", "count": len(entries), "listeners": entries}
        return {"collector": "ss", "count": 0, "error": err, "listeners": []}

    return {"collector": "unavailable", "count": 0, "listeners": []}


def attach_self_seal(census_doc: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical SHA-256 `self_seal` computed over `census_doc` excluding `self_seal`."""
    body = {k: v for k, v in census_doc.items() if k != "self_seal"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    doc = dict(body)
    doc["self_seal"] = {
        "sha256": hashlib.sha256(canonical).hexdigest(),
        "canonical_bytes": len(canonical),
        "sealed_utc": utc_now_iso(),
    }
    return doc


def verify_self_seal(census_doc: dict[str, Any]) -> bool:
    """Return True iff `census_doc['self_seal']['sha256']` matches canonical body."""
    seal_meta = census_doc.get("self_seal")
    if not isinstance(seal_meta, dict) or "sha256" not in seal_meta:
        return False
    body = {k: v for k, v in census_doc.items() if k != "self_seal"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest() == seal_meta["sha256"]


def build_census(seal_roots: list[Path] | None = None) -> dict[str, Any]:
    roots_summary: list[dict[str, Any]] = []
    for root in seal_roots or []:
        try:
            manifest = seal_tree(root)
            roots_summary.append(
                {
                    "label": manifest["label"],
                    "file_count": manifest["file_count"],
                    "total_bytes": manifest["total_bytes"],
                    "error_count": manifest["error_count"],
                    "manifest_sha256": manifest["manifest_sha256"],
                }
            )
        except OSError as exc:
            roots_summary.append(
                {
                    "label": root.name,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )

    doc = {
        "schema": SCHEMA_VERSION,
        "captured_utc": utc_now_iso(),
        "host": host_fingerprint(),
        "clock": clock_state(),
        "network": collect_listeners(),
        "seal_roots": roots_summary,
    }
    return attach_self_seal(doc)


def main(argv: list[str] | None = None) -> int:
    default_out = os.environ.get("SHRIEK_ESTATE_OUT")
    ap = argparse.ArgumentParser(
        description="Capture a self-sealed host, clock, and listener census."
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=Path(default_out) if default_out else None,
        help="Output directory for census JSON + .sha256 sidecar (prints to stdout if omitted)",
    )
    ap.add_argument(
        "--seal-root",
        type=Path,
        action="append",
        default=[],
        help="Optional directory root to counter-seal into the census summary (repeatable)",
    )
    ap.add_argument(
        "--verify-self-seal",
        type=Path,
        default=None,
        metavar="CENSUS_JSON",
        help="Verify the embedded self_seal of an existing census JSON file",
    )
    args = ap.parse_args(argv)

    if args.verify_self_seal is not None:
        try:
            doc = json.loads(args.verify_self_seal.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"CENSUS VERIFY ERROR: {exc}", file=sys.stderr)
            return 2
        ok = verify_self_seal(doc)
        print(json.dumps({"verdict": "CLEAN" if ok else "TAMPERED", "file": str(args.verify_self_seal)}))
        return 0 if ok else 1

    census = build_census(seal_roots=args.seal_root)
    if args.out is not None:
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        out_path = args.out / f"estate-census-{stamp}.json"
        digest = write_json_with_sidecar(out_path, census)
        print(
            json.dumps(
                {
                    "status": "CAPTURED",
                    "out": str(out_path),
                    "self_seal_sha256": census["self_seal"]["sha256"],
                    "file_sha256": digest,
                }
            )
        )
    else:
        print(json.dumps(census, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
