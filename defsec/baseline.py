#!/usr/bin/env python3
"""baseline.py — Expected-presence rhythm journal and silent-drift detector.

Appends periodic JSONL observations (`baseline-journal.jsonl`) capturing:
  - monotonic_ns and wall_utc_epoch + cadence delta comparison against the prior tick
  - process count (`ps -ax`)
  - active TCP listener count
  - mounted external volumes (preserving spaces in macOS `/Volumes/...` and Linux `/media/...`)
  - full streaming SHA-256 hashes over watched configuration paths (never skipping large files)
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from defsec.census import collect_listeners
from defsec.seal import sha256_file

SCHEMA_VERSION = "shriek.defsec.baseline.v2"

# Preserves volume names containing spaces:
#   macOS: `/dev/disk4s1 on /Volumes/My Backup Drive (apfs, local, ...)`
#   Linux: `/dev/sdb1 on /media/external disk type ext4 (rw,...)`
MACOS_MOUNT_RE = re.compile(r" on (/Volumes/.+?) \(")
LINUX_MOUNT_RE = re.compile(r" on (/(?:media|mnt|run/media)/.+?) type ")


def parse_mount_output(mount_text: str) -> list[str]:
    """Extract external volume mountpoints from `mount` output, preserving spaces."""
    volumes: list[str] = []
    for line in mount_text.splitlines():
        m_mac = MACOS_MOUNT_RE.search(line)
        if m_mac:
            volumes.append(m_mac.group(1))
            continue
        m_lin = LINUX_MOUNT_RE.search(line)
        if m_lin:
            volumes.append(m_lin.group(1))
    return sorted(set(volumes))


def collect_mounts() -> list[str]:
    try:
        proc = subprocess.run(
            ["mount"], capture_output=True, text=True, timeout=5.0, check=False
        )
        if proc.returncode == 0:
            return parse_mount_output(proc.stdout)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return []


def collect_process_count() -> int | None:
    ps_bin = shutil.which("ps") or "/bin/ps"
    try:
        proc = subprocess.run(
            [ps_bin, "-ax", "-o", "pid="],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode == 0:
            return sum(1 for ln in proc.stdout.splitlines() if ln.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def hash_watch_targets(targets: list[Path]) -> dict[str, dict[str, Any]]:
    """Stream-hash watched files or shallow directories regardless of file size."""
    results: dict[str, dict[str, Any]] = {}
    for target in targets:
        expanded = target.expanduser()
        label = str(target)
        if not expanded.exists():
            results[label] = {"present": False}
            continue
        if expanded.is_file() and not expanded.is_symlink():
            digest, nbytes = sha256_file(expanded)
            results[label] = {"present": True, "kind": "file", "sha256": digest, "bytes": nbytes}
        elif expanded.is_dir():
            file_hashes: dict[str, str] = {}
            total_bytes = 0
            for child in sorted(expanded.iterdir()):
                if child.name.startswith("._") or child.name == ".DS_Store":
                    continue
                if child.is_file() and not child.is_symlink():
                    digest, nbytes = sha256_file(child)
                    file_hashes[child.name] = digest
                    if nbytes > 0:
                        total_bytes += nbytes
            canonical = json.dumps(file_hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
            results[label] = {
                "present": True,
                "kind": "dir",
                "file_count": len(file_hashes),
                "bytes": total_bytes,
                "tree_sha256": hashlib.sha256(canonical).hexdigest(),
            }
        else:
            results[label] = {"present": True, "kind": "special"}
    return results


def _read_last_journal_entry(journal_path: Path) -> dict[str, Any] | None:
    if not journal_path.is_file():
        return None
    try:
        lines = [ln for ln in journal_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return None
        return json.loads(lines[-1])
    except (OSError, json.JSONDecodeError):
        return None


def compute_cadence_delta(
    prev: dict[str, Any] | None,
    wall_epoch: float,
    mono_ns: int,
    expected_interval_s: float | None = None,
) -> dict[str, Any]:
    if prev is None:
        return {"status": "INITIAL_ANCHOR"}
    prev_wall = prev.get("wall_utc_epoch")
    prev_mono = prev.get("monotonic_ns")
    if not isinstance(prev_wall, (int, float)):
        return {"status": "NO_PRIOR_EPOCH"}

    wall_delta = round(wall_epoch - float(prev_wall), 6)
    result: dict[str, Any] = {"wall_delta_s": wall_delta}

    # If monotonic did not reset (no reboot), compare monotonic elapsed vs wall elapsed
    if isinstance(prev_mono, int) and mono_ns >= prev_mono:
        mono_delta = round((mono_ns - prev_mono) / 1e9, 6)
        skew = round(wall_delta - mono_delta, 6)
        result["monotonic_delta_s"] = mono_delta
        result["wall_vs_mono_skew_s"] = skew
        result["clock_step_suspected"] = abs(skew) > 2.0
    else:
        result["reboot_detected"] = True

    if expected_interval_s is not None and expected_interval_s > 0:
        result["missed_cadence"] = wall_delta > (expected_interval_s * 1.5)
    return result


def probe_ntp_offset(server: str) -> dict[str, Any]:
    sntp_bin = shutil.which("sntp")
    if not sntp_bin:
        return {"probed": False, "reason": "sntp_not_installed"}
    try:
        proc = subprocess.run(
            [sntp_bin, "-t", "3", server],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        return {
            "probed": True,
            "returncode": proc.returncode,
            "summary": (proc.stdout.strip() or proc.stderr.strip())[:240],
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"probed": False, "reason": str(exc)}


def record_tick(
    journal_path: Path,
    watch_paths: list[Path],
    expected_interval_s: float | None = None,
    ntp_server: str | None = None,
) -> dict[str, Any]:
    prev = _read_last_journal_entry(journal_path)
    wall_epoch = time.time()
    mono_ns = time.monotonic_ns()
    listeners = collect_listeners()

    entry: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "utc_iso": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "wall_utc_epoch": round(wall_epoch, 6),
        "monotonic_ns": mono_ns,
        "cadence": compute_cadence_delta(prev, wall_epoch, mono_ns, expected_interval_s),
        "process_count": collect_process_count(),
        "listener_count": listeners["count"],
        "mounted_volumes": collect_mounts(),
        "watched": hash_watch_targets(watch_paths),
    }
    if ntp_server:
        entry["ntp_probe"] = probe_ntp_offset(ntp_server)

    journal_path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(entry, sort_keys=True) + "\n"
    with journal_path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    return entry


def main(argv: list[str] | None = None) -> int:
    default_out = os.environ.get("SHRIEK_BASELINE_OUT", "./out")
    ap = argparse.ArgumentParser(
        description="Append an expected-presence baseline tick to baseline-journal.jsonl."
    )
    ap.add_argument("--out", type=Path, default=Path(default_out), help="Output directory")
    ap.add_argument(
        "--watch",
        type=Path,
        action="append",
        default=[],
        help="File or directory to stream-hash on each tick (repeatable; defaults to ~/.ssh and /etc/hosts)",
    )
    ap.add_argument(
        "--expected-interval",
        type=float,
        default=3600.0,
        help="Expected seconds between ticks for missed-cadence detection (default: 3600)",
    )
    ap.add_argument(
        "--ntp-server",
        default=None,
        help="Optional NTP host to query via sntp (passive local-only by default when omitted)",
    )
    args = ap.parse_args(argv)

    watches = args.watch or [Path("~/.ssh"), Path("/etc/hosts")]
    journal = args.out / "baseline-journal.jsonl"
    entry = record_tick(
        journal_path=journal,
        watch_paths=watches,
        expected_interval_s=args.expected_interval,
        ntp_server=args.ntp_server,
    )
    print(json.dumps({"status": "RECORDED", "journal": str(journal), "cadence": entry["cadence"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
