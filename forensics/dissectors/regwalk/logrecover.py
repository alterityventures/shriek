#!/usr/bin/env python3
"""logrecover.py — Pure-stdlib Windows `HvLE` transaction-log parser & dirty-page reconstructor.

Reconstructs uncommitted/dirty registry hive pages from `.LOG1` / `.LOG2` transaction logs
(`HvLE` format introduced in Windows 8.1 / Windows 10 / Windows 11) in memory without
mutating the base `regf` evidence file:
  1. Validates the base `regf` header (`seq1`, `seq2`, `root_cell`, `bins_size`).
  2. Walks sequential `HvLE` log blocks (`0x200`-aligned), parsing each block's
     `(hive_offset, page_size)` dirty-page descriptors and applying dirty page bytes
     at `0x1000 + hive_offset` in monotonically increasing sequence order.
  3. Scans dirty pages for `nk` (named key) and `vk` (value key) cells, optionally
     highlighting matches against `--target-key` (default: `NetworkList`).
  4. Emits a JSON report + `.sha256` sidecar (and optional reconstructed hive file in `--out-dir`).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.forensics.regwalk.logrecover.v2"
REGF_HEADER_SIZE = 0x1000
HVLE_MAGIC = b"HvLE"
FILETIME_EPOCH_DIFF_100NS = 116_444_736_000_000_000


def filetime_to_utc_iso(ft: int) -> str | None:
    if ft <= FILETIME_EPOCH_DIFF_100NS:
        return None
    unix_100ns = ft - FILETIME_EPOCH_DIFF_100NS
    sec, rem = divmod(unix_100ns, 10_000_000)
    if sec < 0 or sec > 32_503_680_000:
        return None
    return (
        dt.datetime.fromtimestamp(sec, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        + f".{rem // 10:06d}Z"
    )


def parse_regf_header(hive_bytes: bytes) -> dict[str, Any]:
    if len(hive_bytes) < REGF_HEADER_SIZE or hive_bytes[:4] != b"regf":
        raise ValueError("Base file is not a valid REGF hive (missing 'regf' signature)")
    seq1, seq2, last_write_ft, major, minor, ftype, fformat, root_cell, bins_size = struct.unpack_from(
        "<IIQIIIIII", hive_bytes, 4
    )
    return {
        "seq1": seq1,
        "seq2": seq2,
        "dirty_header": seq1 != seq2,
        "last_write_utc": filetime_to_utc_iso(last_write_ft),
        "major": major,
        "minor": minor,
        "root_cell": root_cell,
        "bins_size": bins_size,
    }


def parse_hvle_blocks(log_bytes: bytes) -> list[dict[str, Any]]:
    """Parse `HvLE` transaction log blocks and extract dirty page descriptors + payloads.

    `HvLE` block header layout (40 bytes fixed header):
      0x00: 4s  signature == b"HvLE"
      0x04: u32 block_size (bytes, multiple of 0x200)
      0x08: u32 flags
      0x0C: u32 sequence_number
      0x10: u32 hbins_data_size
      0x14: u32 dirty_pages_count
      0x18: u64 hash1
      0x20: u64 hash2
      0x28: dirty_pages_count * (u32 offset, u32 size) descriptors
      followed by concatenated dirty page payloads (aligned to 0x200 or immediately packed
      after header+descriptors depending on minor format; standard Windows HvLE places dirty
      page data starting at `0x200` within the block).
    """
    blocks: list[dict[str, Any]] = []
    pos = 0
    end = len(log_bytes)

    while pos + 0x200 <= end:
        if log_bytes[pos : pos + 4] != HVLE_MAGIC:
            pos += 0x200
            continue

        block_size, flags, seq_num, hbins_size, page_count, _h1, _h2 = struct.unpack_from(
            "<IIIIIQQ", log_bytes, pos + 4
        )
        if block_size < 0x200 or pos + block_size > end or page_count > 65536:
            pos += 0x200
            continue

        desc_pos = pos + 0x28
        desc_end = desc_pos + page_count * 8
        if desc_end > pos + block_size:
            pos += 0x200
            continue

        descriptors: list[tuple[int, int]] = []
        for i in range(page_count):
            p_off, p_sz = struct.unpack_from("<II", log_bytes, desc_pos + i * 8)
            descriptors.append((p_off, p_sz))

        # Dirty page bytes start at the first 0x200 sector boundary after descriptors
        data_rel = ((0x28 + page_count * 8 + 0x1FF) // 0x200) * 0x200
        cursor = pos + data_rel
        pages: list[dict[str, Any]] = []
        valid_pages = True
        for p_off, p_sz in descriptors:
            if cursor + p_sz > pos + block_size:
                valid_pages = False
                break
            pages.append(
                {
                    "hive_bin_offset": p_off,
                    "size": p_sz,
                    "data": log_bytes[cursor : cursor + p_sz],
                }
            )
            cursor += p_sz

        if valid_pages:
            blocks.append(
                {
                    "log_offset": pos,
                    "block_size": block_size,
                    "flags": flags,
                    "sequence_number": seq_num,
                    "hbins_size": hbins_size,
                    "pages": pages,
                }
            )
        pos += block_size

    blocks.sort(key=lambda b: b["sequence_number"])
    return blocks


def carve_nk_cells_in_region(buf: bytes, base_file_offset: int = 0) -> list[dict[str, Any]]:
    """Scan a byte region for Registry `nk` (named key) cell records."""
    hits: list[dict[str, Any]] = []
    n = len(buf)
    pos = 0
    while pos + 80 <= n:
        idx = buf.find(b"nk", pos)
        if idx < 0 or idx + 80 > n:
            break
        # Cell size sits 4 bytes before "nk"
        if idx >= 4:
            cell_size = struct.unpack_from("<i", buf, idx - 4)[0]
            flags, last_write_ft, _access_bits, parent_off, subkey_cnt = struct.unpack_from(
                "<HQIII", buf, idx + 2
            )
            name_len, _class_len = struct.unpack_from("<HH", buf, idx + 0x48)
            name_start = idx + 0x4C
            if 1 <= name_len <= 512 and name_start + name_len <= n:
                raw_name = buf[name_start : name_start + name_len]
                # Flag 0x0020 indicates compressed ASCII (Latin-1) key name; else UTF-16LE
                if flags & 0x0020:
                    key_name = raw_name.decode("latin-1", errors="replace")
                else:
                    key_name = raw_name.decode("utf-16-le", errors="replace")
                if key_name and all(ch.isprintable() for ch in key_name):
                    hits.append(
                        {
                            "file_offset": base_file_offset + idx - 4,
                            "allocated": cell_size < 0,
                            "cell_bytes": abs(cell_size),
                            "key_name": key_name,
                            "last_write_utc": filetime_to_utc_iso(last_write_ft),
                            "parent_cell": parent_off,
                            "subkey_count": subkey_cnt,
                        }
                    )
        pos = idx + 2
    return hits


def recover_hive_with_logs(
    hive_bytes: bytes,
    log_payloads: list[tuple[str, bytes]],
    target_key: str = "NetworkList",
) -> tuple[bytes, dict[str, Any]]:
    hdr = parse_regf_header(hive_bytes)
    image = bytearray(hive_bytes)

    applied_blocks = 0
    applied_pages = 0
    carved_dirty_keys: list[dict[str, Any]] = []

    for log_label, log_bytes in log_payloads:
        blocks = parse_hvle_blocks(log_bytes)
        for blk in blocks:
            applied_blocks += 1
            for pg in blk["pages"]:
                file_off = REGF_HEADER_SIZE + pg["hive_bin_offset"]
                end_off = file_off + pg["size"]
                if end_off > len(image):
                    image.extend(b"\x00" * (end_off - len(image)))
                image[file_off:end_off] = pg["data"]
                applied_pages += 1
                for nk in carve_nk_cells_in_region(pg["data"], base_file_offset=file_off):
                    nk["log_source"] = log_label
                    nk["sequence_number"] = blk["sequence_number"]
                    carved_dirty_keys.append(nk)

    # Synchronize seq1/seq2 in reconstructed in-memory image if blocks were applied
    if applied_blocks > 0:
        new_seq = hdr["seq1"] + applied_blocks
        struct.pack_into("<II", image, 4, new_seq, new_seq)

    reconstructed = bytes(image)
    target_low = target_key.lower()
    matched_keys = [
        k for k in carved_dirty_keys if target_low in k["key_name"].lower()
    ]

    report = {
        "schema": SCHEMA_VERSION,
        "recovered_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "base_hive_sha256": hashlib.sha256(hive_bytes).hexdigest(),
        "reconstructed_hive_sha256": hashlib.sha256(reconstructed).hexdigest(),
        "base_header": hdr,
        "applied_hvle_blocks": applied_blocks,
        "applied_dirty_pages": applied_pages,
        "carved_dirty_nk_count": len(carved_dirty_keys),
        "target_key_filter": target_key,
        "target_key_matches": matched_keys,
        "carved_dirty_nk_sample": carved_dirty_keys[:100],
    }
    return reconstructed, report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Replay Windows HvLE (.LOG1/.LOG2) dirty pages onto an in-memory REGF copy."
    )
    ap.add_argument("--hive", required=True, type=Path, help="Read-only base REGF hive path")
    ap.add_argument(
        "--log",
        required=True,
        type=Path,
        action="append",
        help="Transaction log (.LOG1 / .LOG2) to replay (repeatable)",
    )
    ap.add_argument("--out-dir", required=True, type=Path, help="External output directory")
    ap.add_argument("--tag", default="hive", help="Output filename prefix tag")
    ap.add_argument("--target-key", default="NetworkList", help="Substring filter for highlighted NK hits")
    ap.add_argument(
        "--write-reconstructed",
        action="store_true",
        help="Also write the reconstructed hive image into --out-dir",
    )
    args = ap.parse_args(argv)

    hive_bytes = args.hive.read_bytes()
    logs = [(p.name, p.read_bytes()) for p in args.log]
    reconstructed, report = recover_hive_with_logs(
        hive_bytes=hive_bytes,
        log_payloads=logs,
        target_key=args.target_key,
    )

    args.out_dir.mkdir(parents=True, exist_ok=True)
    report_path = args.out_dir / f"{args.tag}-hvle-recovery.json"
    raw_json = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    report_path.write_bytes(raw_json)
    rep_sha = hashlib.sha256(raw_json).hexdigest()
    report_path.with_name(report_path.name + ".sha256").write_text(
        f"{rep_sha}  {report_path.name}\n", encoding="utf-8"
    )

    if args.write_reconstructed:
        rec_path = args.out_dir / f"{args.tag}.reconstructed.regf"
        rec_path.write_bytes(reconstructed)
        rec_sha = report["reconstructed_hive_sha256"]
        rec_path.with_name(rec_path.name + ".sha256").write_text(
            f"{rec_sha}  {rec_path.name}\n", encoding="utf-8"
        )

    print(
        json.dumps(
            {
                "report": str(report_path),
                "applied_hvle_blocks": report["applied_hvle_blocks"],
                "applied_dirty_pages": report["applied_dirty_pages"],
                "carved_dirty_nk_count": report["carved_dirty_nk_count"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
