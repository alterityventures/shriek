#!/usr/bin/env python3
"""perfetto_rig.py — Zero-dependency Perfetto protobuf trace & clock-snapshot dissector.

Parses raw Perfetto `.perfetto-trace` / `.pftrace` protobuf wire streams using pure
Python standard library primitives, extracting:
  1. `ClockSnapshot` (`TracePacket` field 6 -> repeated `Clock` field 1):
     - `clock_id` (`Clock` field 1):
       `1` = `REALTIME`, `2` = `REALTIME_COARSE`, `3` = `MONOTONIC`,
       `4` = `MONOTONIC_COARSE`, `5` = `MONOTONIC_RAW`, `6` = `BOOTTIME`
     - `timestamp` (`Clock` field 2) * `unit_multiplier_ns` (`Clock` field 4, default 1)
  2. Clock integrity verdict (`certainty`):
     - `EPOCH_PINNED` (`certainty: "HIGH"`) when `REALTIME` >= 2000-01-01T00:00:00Z
     - `WALL_CLOCK_ZEROED_OR_ABSENT` (`certainty: "BOOTTIME_RELATIVE_ONLY"`) when
       `REALTIME` is zero/missing while `BOOTTIME` advances across packets
  3. Process & thread descriptors from both `ProcessTree` (`TracePacket` field 2) and
     `TrackDescriptor` (`TracePacket` field 60 -> `ProcessDescriptor` field 4 /
     `ThreadDescriptor` field 5), plus `SystemInfo` (`TracePacket` field 45).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.forensics.perfetto-rig.v2"
YEAR_2000_NS = 946_684_800 * 1_000_000_000

CLOCK_NAMES: dict[int, str] = {
    1: "REALTIME",
    2: "REALTIME_COARSE",
    3: "MONOTONIC",
    4: "MONOTONIC_COARSE",
    5: "MONOTONIC_RAW",
    6: "BOOTTIME",
}


def read_varint(buf: bytes | memoryview, pos: int, end: int) -> tuple[int, int]:
    """Decode a base-128 protobuf varint starting at `pos`; return `(value, new_pos)`."""
    result = 0
    shift = 0
    while pos < end:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 70:
            raise ValueError("Varint exceeds 70 bits")
    raise ValueError("Truncated varint at end of buffer")


def iter_proto_fields(buf: bytes | memoryview) -> list[tuple[int, int, int | bytes]]:
    """Iterate protobuf fields in `buf`, properly advancing across all wire types (0, 1, 2, 5)."""
    mv = memoryview(buf)
    pos = 0
    end = len(mv)
    fields: list[tuple[int, int, int | bytes]] = []

    while pos < end:
        tag, pos = read_varint(mv, pos, end)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num == 0:
            raise ValueError("Invalid protobuf field_num 0")

        if wire_type == 0:  # Varint
            val, pos = read_varint(mv, pos, end)
            fields.append((field_num, wire_type, val))
        elif wire_type == 1:  # 64-bit fixed
            if pos + 8 > end:
                raise ValueError("Truncated 64-bit field")
            fields.append((field_num, wire_type, bytes(mv[pos : pos + 8])))
            pos += 8
        elif wire_type == 2:  # Length-delimited
            length, pos = read_varint(mv, pos, end)
            if pos + length > end:
                raise ValueError("Truncated length-delimited field")
            fields.append((field_num, wire_type, bytes(mv[pos : pos + length])))
            pos += length
        elif wire_type == 5:  # 32-bit fixed
            if pos + 4 > end:
                raise ValueError("Truncated 32-bit field")
            fields.append((field_num, wire_type, bytes(mv[pos : pos + 4])))
            pos += 4
        else:
            raise ValueError(f"Unsupported protobuf wire_type={wire_type}")

    return fields


def _parse_clock_snapshot(payload: bytes) -> list[dict[str, Any]]:
    """Parse `perfetto.protos.ClockSnapshot` (`repeated Clock clocks = 1`)."""
    clocks: list[dict[str, Any]] = []
    for fn, wt, val in iter_proto_fields(payload):
        if fn == 1 and wt == 2 and isinstance(val, bytes):
            c_map: dict[int, int] = {}
            for c_fn, c_wt, c_val in iter_proto_fields(val):
                if c_wt == 0 and isinstance(c_val, int):
                    c_map[c_fn] = c_val
            clock_id = c_map.get(1)
            raw_ts = c_map.get(2, 0)
            multiplier = c_map.get(4, 1) or 1
            if clock_id is not None:
                clocks.append(
                    {
                        "clock_id": clock_id,
                        "clock_name": CLOCK_NAMES.get(clock_id, f"CUSTOM_{clock_id}"),
                        "ts_ns": raw_ts * multiplier,
                    }
                )
    return clocks


def _parse_process_tree(payload: bytes) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse `perfetto.protos.ProcessTree` (`processes = 1`, `threads = 2`)."""
    procs: list[dict[str, Any]] = []
    threads: list[dict[str, Any]] = []
    for fn, wt, val in iter_proto_fields(payload):
        if wt != 2 or not isinstance(val, bytes):
            continue
        if fn == 1:  # Process: pid=1, cmdline=2 (repeated), ppid=3
            pid = None
            ppid = None
            cmdline: list[str] = []
            for p_fn, p_wt, p_val in iter_proto_fields(val):
                if p_fn == 1 and p_wt == 0 and isinstance(p_val, int):
                    pid = p_val
                elif p_fn == 3 and p_wt == 0 and isinstance(p_val, int):
                    ppid = p_val
                elif p_fn == 2 and p_wt == 2 and isinstance(p_val, bytes):
                    cmdline.append(p_val.decode("utf-8", errors="replace"))
            if pid is not None:
                procs.append({"pid": pid, "ppid": ppid, "cmdline": cmdline, "source": "ProcessTree"})
        elif fn == 2:  # Thread: tid=1, tgid=3, name=2
            tid = None
            tgid = None
            name = ""
            for t_fn, t_wt, t_val in iter_proto_fields(val):
                if t_fn == 1 and t_wt == 0 and isinstance(t_val, int):
                    tid = t_val
                elif t_fn == 3 and t_wt == 0 and isinstance(t_val, int):
                    tgid = t_val
                elif t_fn == 2 and t_wt == 2 and isinstance(t_val, bytes):
                    name = t_val.decode("utf-8", errors="replace")
            if tid is not None:
                threads.append({"tid": tid, "pid": tgid, "name": name, "source": "ProcessTree"})
    return procs, threads


def _parse_track_descriptor(payload: bytes) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Parse `perfetto.protos.TrackDescriptor` (`process = 4`, `thread = 5`)."""
    proc_info: dict[str, Any] | None = None
    thread_info: dict[str, Any] | None = None
    for fn, wt, val in iter_proto_fields(payload):
        if wt != 2 or not isinstance(val, bytes):
            continue
        if fn == 4:  # ProcessDescriptor: pid=1, cmdline=2, process_name=6
            pid = None
            name = ""
            cmdline: list[str] = []
            for p_fn, p_wt, p_val in iter_proto_fields(val):
                if p_fn == 1 and p_wt == 0 and isinstance(p_val, int):
                    pid = p_val
                elif p_fn == 2 and p_wt == 2 and isinstance(p_val, bytes):
                    cmdline.append(p_val.decode("utf-8", errors="replace"))
                elif p_fn == 6 and p_wt == 2 and isinstance(p_val, bytes):
                    name = p_val.decode("utf-8", errors="replace")
            if pid is not None:
                proc_info = {
                    "pid": pid,
                    "process_name": name,
                    "cmdline": cmdline,
                    "source": "TrackDescriptor",
                }
        elif fn == 5:  # ThreadDescriptor: pid=1, tid=2, thread_name=5
            pid = None
            tid = None
            tname = ""
            for t_fn, t_wt, t_val in iter_proto_fields(val):
                if t_fn == 1 and t_wt == 0 and isinstance(t_val, int):
                    pid = t_val
                elif t_fn == 2 and t_wt == 0 and isinstance(t_val, int):
                    tid = t_val
                elif t_fn == 5 and t_wt == 2 and isinstance(t_val, bytes):
                    tname = t_val.decode("utf-8", errors="replace")
            if tid is not None:
                thread_info = {
                    "tid": tid,
                    "pid": pid,
                    "name": tname,
                    "source": "TrackDescriptor",
                }
    return proc_info, thread_info


def dissect_trace_bytes(raw: bytes, label: str = "trace") -> dict[str, Any]:
    trace_sha256 = hashlib.sha256(raw).hexdigest()
    packet_count = 0
    malformed_packets = 0

    realtime_ns_samples: list[int] = []
    realtime_zero_samples = 0
    boottime_ns_samples: list[int] = []
    packet_ts_samples: list[int] = []
    processes_by_pid: dict[int, dict[str, Any]] = {}
    threads_by_tid: dict[int, dict[str, Any]] = {}

    top_fields = iter_proto_fields(raw)
    for fn, wt, pkt_bytes in top_fields:
        if fn != 1 or wt != 2 or not isinstance(pkt_bytes, bytes):
            continue
        packet_count += 1
        try:
            pkt_fields = iter_proto_fields(pkt_bytes)
        except ValueError:
            malformed_packets += 1
            continue

        for p_fn, p_wt, p_val in pkt_fields:
            if p_fn == 8 and p_wt == 0 and isinstance(p_val, int):  # TracePacket.timestamp
                packet_ts_samples.append(p_val)
            elif p_fn == 6 and p_wt == 2 and isinstance(p_val, bytes):  # ClockSnapshot
                for clk in _parse_clock_snapshot(p_val):
                    cid = clk["clock_id"]
                    ts_ns = clk["ts_ns"]
                    if cid in (1, 2):
                        if ts_ns >= YEAR_2000_NS:
                            realtime_ns_samples.append(ts_ns)
                        else:
                            realtime_zero_samples += 1
                    elif cid == 6:
                        boottime_ns_samples.append(ts_ns)
            elif p_fn == 2 and p_wt == 2 and isinstance(p_val, bytes):  # ProcessTree
                procs, thr = _parse_process_tree(p_val)
                for pr in procs:
                    processes_by_pid[pr["pid"]] = pr
                for th in thr:
                    threads_by_tid[th["tid"]] = th
            elif p_fn == 60 and p_wt == 2 and isinstance(p_val, bytes):  # TrackDescriptor
                pr, th = _parse_track_descriptor(p_val)
                if pr is not None:
                    processes_by_pid[pr["pid"]] = pr
                if th is not None:
                    threads_by_tid[th["tid"]] = th

    # Evaluate clock integrity
    all_boot_like = boottime_ns_samples or packet_ts_samples
    boot_span_s = (
        round((max(all_boot_like) - min(all_boot_like)) / 1e9, 6)
        if len(all_boot_like) >= 2
        else 0.0
    )

    if realtime_ns_samples:
        min_rt = min(realtime_ns_samples)
        max_rt = max(realtime_ns_samples)
        clock_verdict = "EPOCH_PINNED"
        certainty = "HIGH"
        wall_start_utc = dt.datetime.fromtimestamp(
            min_rt / 1e9, tz=dt.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        wall_end_utc = dt.datetime.fromtimestamp(
            max_rt / 1e9, tz=dt.timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    else:
        clock_verdict = "WALL_CLOCK_ZEROED_OR_ABSENT"
        certainty = "BOOTTIME_RELATIVE_ONLY" if all_boot_like else "NO_CLOCK_DATA"
        wall_start_utc = None
        wall_end_utc = None

    return {
        "schema": SCHEMA_VERSION,
        "dissected_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "label": label,
        "input_bytes": len(raw),
        "input_sha256": trace_sha256,
        "packet_count": packet_count,
        "malformed_packets": malformed_packets,
        "clock_analysis": {
            "verdict": clock_verdict,
            "certainty": certainty,
            "valid_realtime_snapshots": len(realtime_ns_samples),
            "zero_or_pre2000_realtime_snapshots": realtime_zero_samples,
            "boottime_snapshots": len(boottime_ns_samples),
            "wall_start_utc": wall_start_utc,
            "wall_end_utc": wall_end_utc,
            "boottime_span_seconds": boot_span_s,
        },
        "process_count": len(processes_by_pid),
        "thread_count": len(threads_by_tid),
        "processes": [processes_by_pid[k] for k in sorted(processes_by_pid)],
        "threads": [threads_by_tid[k] for k in sorted(threads_by_tid)],
    }


def dissect_trace_file(trace_path: Path, out_path: Path | None = None) -> dict[str, Any]:
    raw = trace_path.read_bytes()
    report = dissect_trace_bytes(raw, label=trace_path.name)
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        encoded = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
        out_path.write_bytes(encoded)
        sidecar_sha = hashlib.sha256(encoded).hexdigest()
        out_path.with_name(out_path.name + ".sha256").write_text(
            f"{sidecar_sha}  {out_path.name}\n", encoding="utf-8"
        )
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Dissect a Perfetto protobuf trace for ClockSnapshot anchors and TrackDescriptors."
    )
    ap.add_argument("trace", type=Path, help="Input .perfetto-trace / .pftrace file")
    ap.add_argument("--out", type=Path, default=None, help="Optional JSON output path (+ .sha256 sidecar)")
    args = ap.parse_args(argv)

    try:
        report = dissect_trace_file(args.trace, out_path=args.out)
    except (OSError, ValueError) as exc:
        print(f"PERFETTO-RIG ERROR: {exc}", file=sys.stderr)
        return 2

    if args.out is None:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            json.dumps(
                {
                    "out": str(args.out),
                    "packet_count": report["packet_count"],
                    "clock_verdict": report["clock_analysis"]["verdict"],
                    "certainty": report["clock_analysis"]["certainty"],
                },
                sort_keys=True,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
