"""Unit tests for Stream 2 (`forensics/`)."""
from __future__ import annotations

import base64
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from forensics.dissectors.encchain import decode_chain, encode_braille_grade1
from forensics.dissectors.perfetto_rig import dissect_trace_bytes
from forensics.dissectors.regwalk.logrecover import recover_hive_with_logs
from forensics.pipeline.duckdb_query import build_duckdb_command
from forensics.pipeline.identify import identify_file
from forensics.pipeline.object_index import index_roots
from forensics.pipeline.register_build import build_register
from forensics.pipeline.ssd_census import run_census
from forensics.pipeline.sweep_index import sweep_roots
from forensics.pipeline.timeline_fuse import (
    ingest_register_sightings,
    init_timeline_db,
    insert_events,
    query_evidence_events,
)


def _varint(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_varint(field_num: int, val: int) -> bytes:
    return _varint((field_num << 3) | 0) + _varint(val)


def _pb_bytes(field_num: int, payload: bytes) -> bytes:
    return _varint((field_num << 3) | 2) + _varint(len(payload)) + payload


class TestForensicsPipeline(unittest.TestCase):
    def test_census_and_object_index_crash_tail_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ev = base / "evidence"
            ev.mkdir()
            (ev / "doc.txt").write_text("alpha-payload\n", encoding="utf-8")
            # Custody .seal directory must be inventory-only in census and skipped in object_index
            seal_dir = ev / "batch.seal"
            seal_dir.mkdir()
            (seal_dir / "manifest.json").write_text("{}", encoding="utf-8")

            census_out = base / "out" / "census.jsonl"
            c_stats = run_census(ev, census_out)
            self.assertEqual(c_stats["files"], 1)
            self.assertEqual(c_stats["seal_dirs"], 1)

            idx_path = base / "out" / "objects.jsonl"
            chunks_path = base / "out" / "chunks.jsonl"
            idx_path.parent.mkdir(parents=True, exist_ok=True)
            # Simulate a partial crash-tail JSON line (no trailing newline)
            idx_path.write_bytes(b'{"rel_path":"corrupt_partial"')

            summary = index_roots(ev, idx_path, chunks_path)
            self.assertGreater(summary["truncated_tail_bytes"], 0)
            self.assertEqual(summary["indexed_count"], 1)
            lines = [json.loads(ln) for ln in idx_path.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["rel_path"], "doc.txt")

    def test_sweep_index_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            r1 = base / "vol1"
            r2 = base / "vol2"
            excl = r1 / "skip_me"
            r1.mkdir()
            r2.mkdir()
            excl.mkdir()
            (r1 / "same.bin").write_bytes(b"duplicate-bytes")
            (r2 / "copy.bin").write_bytes(b"duplicate-bytes")
            (excl / "secret.bin").write_bytes(b"excluded")

            tree = sweep_roots(
                roots=[r1, r2],
                index_path=base / "sweep.jsonl",
                chunks_path=base / "chunks.jsonl",
                excludes=[excl],
            )
            self.assertEqual(tree["total_files"], 2)
            self.assertEqual(tree["unique_sha256_count"], 1)

    def test_identify_magic_conflict_apk_polyglot_and_cred_withholding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)

            # 1. Spoofed .txt containing ELF binary + embedded ZIP polyglot after offset 64
            spoof = base / "notes.txt"
            spoof.write_bytes(b"\x7fELF" + (b"\x00" * 80) + b"PK\x03\x04" + (b"\x00" * 32))
            rec_spoof = identify_file(spoof, expected_sha256="0" * 64)
            self.assertEqual(rec_spoof["magic_kind"], "ELF")
            self.assertEqual(rec_spoof["sha256_verify"], "MISMATCH")
            self.assertIn("EXT-MAGIC-CONFLICT", rec_spoof["flags"])
            self.assertIn("POLYGLOT-EMBED", rec_spoof["flags"])
            self.assertIn("SHA256-VERIFY-FAIL", rec_spoof["flags"])

            # 2. APK archive TOC detection without extracting bytes
            apk_path = base / "sample.apk"
            with zipfile.ZipFile(apk_path, "w") as zf:
                zf.writestr("AndroidManifest.xml", "<manifest/>")
                zf.writestr("classes.dex", "dex\n035\x00")
            rec_apk = identify_file(apk_path)
            self.assertEqual(rec_apk["magic_kind"], "APK")
            self.assertEqual(rec_apk["archive_toc_count"], 2)

            # 3. Credential content withholding (constructed dynamically so source stays secret-free)
            cred_file = base / "env_dump.dat"
            synthetic_tok = "ghp_" + ("A" * 28)
            cred_file.write_text(f"TOKEN={synthetic_tok}\n", encoding="utf-8")
            rec_cred = identify_file(cred_file)
            self.assertTrue(rec_cred["cred_withheld"])
            self.assertIn("CREDENTIAL-CLASS", rec_cred["flags"])

    def test_register_join_and_timeline_anti_fabrication_view(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            idx_a = base / "a.jsonl"
            idx_b = base / "b.jsonl"
            id_f = base / "id.jsonl"
            sha = "a" * 64
            # 3 sightings in the exact same 1-second mtime bucket to test copy-burst threshold=3
            idx_a.write_text(
                json.dumps({"rel_path": "dir/f1.bin", "sha256": sha, "bytes": 12, "mtime_ns": 1_700_000_000_100_000_000}) + "\n"
                + json.dumps({"rel_path": "dir/f2.bin", "sha256": sha, "bytes": 12, "mtime_ns": 1_700_000_000_200_000_000}) + "\n"
                + json.dumps({"rel_path": "dir/f3.bin", "sha256": sha, "bytes": 12, "mtime_ns": 1_700_000_000_300_000_000}) + "\n",
                encoding="utf-8",
            )
            idx_b.write_text(
                json.dumps({"rel_path": "backup/f1.bin", "sha256": sha, "bytes": 12, "mtime_ns": 1_700_000_005_000_000_000}) + "\n",
                encoding="utf-8",
            )
            id_f.write_text(
                json.dumps({"sha256": sha, "sha256_verify": "OK", "magic_kind": "ELF", "flags": [], "cred_withheld": False}) + "\n",
                encoding="utf-8",
            )

            reg_dir = base / "reg"
            stats = build_register(
                labeled_indexes=[("volA", idx_a), ("volB", idx_b)],
                out_dir=reg_dir,
                identified_paths=[id_f],
            )
            self.assertEqual(stats["unique_objects"], 1)
            self.assertEqual(stats["cross_source_objects"], 1)
            self.assertEqual(stats["box_cleared_objects"], 1)

            # Fuse into external SQLite DB in temp dir and test anti-fabrication view
            conn = init_timeline_db(base / "timeline.db")
            try:
                ing = ingest_register_sightings(conn, reg_dir / "register.jsonl", burst_threshold=3)
                self.assertEqual(ing["copy_burst_events"], 3)

                # Insert synthetic & test rows — MUST NEVER appear in evidence_events!
                insert_events(
                    conn,
                    [
                        {
                            "ts_epoch_ns": 1_700_000_010_000_000_000,
                            "clock_source": "consensus",
                            "provenance": "synthesized",
                            "stream": "sim",
                            "event_type": "CANARY_DRILL",
                            "summary": "synthetic event must never leak",
                        },
                        {
                            "ts_epoch_ns": 1_700_000_020_000_000_000,
                            "clock_source": "epoch_pinned",
                            "provenance": "test",
                            "stream": "unit",
                            "event_type": "UNIT_FIXTURE",
                            "summary": "test fixture row",
                        },
                    ],
                )
                ev_rows = query_evidence_events(conn)
                self.assertEqual(len(ev_rows), 4)
                self.assertTrue(all(r["provenance"] == "observed" for r in ev_rows))
            finally:
                conn.close()

    def test_duckdb_readonly_command_seam(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_db = Path(tmp) / "store.db"
            fake_db.write_bytes(b"placeholder")
            cmd = build_duckdb_command("/usr/local/bin/duckdb", fake_db, "SELECT 1;", mode="json")
            self.assertIn("-readonly", cmd)
            self.assertIn("-no-agent", cmd)


class TestForensicsDissectors(unittest.TestCase):
    def test_encchain_multi_hop_hex_base64_braille(self) -> None:
        expected = "observation-layer-alpha"
        braille = encode_braille_grade1(expected)
        b64 = base64.b64encode(braille.encode("utf-8")).decode("ascii")
        hex_wrapped = b64.encode("ascii").hex()

        unwound = decode_chain(hex_wrapped)
        self.assertEqual(unwound["final_text"], expected)
        self.assertEqual(unwound["chain"], ["hex", "base64", "braille-grade1"])

    def test_perfetto_rig_clock_snapshot_and_track_descriptor(self) -> None:
        # Packet 1: ClockSnapshot with REALTIME (id=1) = 0 (zeroed wall clock) and BOOTTIME (id=6) = 10s
        clk_rt_zero = _pb_varint(1, 1) + _pb_varint(2, 0)
        clk_boot_1 = _pb_varint(1, 6) + _pb_varint(2, 10_000_000_000)
        snap_1 = _pb_bytes(1, clk_rt_zero) + _pb_bytes(1, clk_boot_1)
        pkt_1 = _pb_bytes(6, snap_1)

        # Packet 2: ClockSnapshot with BOOTTIME = 25s + TrackDescriptor (field 60 -> ProcessDescriptor field 4)
        clk_boot_2 = _pb_varint(1, 6) + _pb_varint(2, 25_000_000_000)
        snap_2 = _pb_bytes(1, clk_boot_2)
        proc_desc = _pb_varint(1, 4242) + _pb_bytes(6, b"surfaceflinger")
        track_desc = _pb_bytes(4, proc_desc)
        pkt_2 = _pb_bytes(6, snap_2) + _pb_bytes(60, track_desc)

        trace_zero = _pb_bytes(1, pkt_1) + _pb_bytes(1, pkt_2)
        rep_zero = dissect_trace_bytes(trace_zero)
        self.assertEqual(rep_zero["clock_analysis"]["verdict"], "WALL_CLOCK_ZEROED_OR_ABSENT")
        self.assertEqual(rep_zero["clock_analysis"]["certainty"], "BOOTTIME_RELATIVE_ONLY")
        self.assertAlmostEqual(rep_zero["clock_analysis"]["boottime_span_seconds"], 15.0, places=3)
        self.assertEqual(rep_zero["processes"][0]["process_name"], "surfaceflinger")

        # Packet 3: Valid REALTIME >= 2000 -> EPOCH_PINNED
        clk_rt_valid = _pb_varint(1, 1) + _pb_varint(2, 1_760_000_000_000_000_000)
        pkt_3 = _pb_bytes(6, _pb_bytes(1, clk_rt_valid))
        rep_pinned = dissect_trace_bytes(trace_zero + _pb_bytes(1, pkt_3))
        self.assertEqual(rep_pinned["clock_analysis"]["verdict"], "EPOCH_PINNED")
        self.assertEqual(rep_pinned["clock_analysis"]["certainty"], "HIGH")

    def test_hvle_logrecover_dirty_page_overlay_and_nk_carve(self) -> None:
        # Construct minimal synthetic 8 KiB base REGF hive (seq1=5, seq2=4 -> dirty)
        hive = bytearray(0x2000)
        hive[0:4] = b"regf"
        struct.pack_into("<IIQIIIIII", hive, 4, 5, 4, 133_700_000_000_000_000, 1, 5, 0, 1, 0x20, 0x1000)

        # Construct a 0x200 dirty page containing an allocated `nk` cell named "NetworkList"
        dirty_page = bytearray(0x200)
        dirty_page[0:4] = b"hbin"
        nk_off = 0x24
        struct.pack_into("<i", dirty_page, nk_off - 4, -128)  # negative size = allocated cell
        dirty_page[nk_off : nk_off + 2] = b"nk"
        key_name = b"NetworkList"
        struct.pack_into("<HQIII", dirty_page, nk_off + 2, 0x0020, 133_700_000_000_000_000, 0, 0x20, 3)
        struct.pack_into("<HH", dirty_page, nk_off + 0x48, len(key_name), 0)
        dirty_page[nk_off + 0x4C : nk_off + 0x4C + len(key_name)] = key_name

        # Wrap dirty_page inside a 0x400 `HvLE` transaction log block
        hvle = bytearray(0x400)
        hvle[0:4] = b"HvLE"
        struct.pack_into("<IIIIIQQ", hvle, 4, 0x400, 0, 6, 0x1000, 1, 0, 0)
        struct.pack_into("<II", hvle, 0x28, 0, 0x200)  # descriptor: offset=0, size=0x200
        hvle[0x200:0x400] = dirty_page

        reconstructed, report = recover_hive_with_logs(bytes(hive), [("SOFTWARE.LOG1", bytes(hvle))])
        self.assertEqual(report["applied_hvle_blocks"], 1)
        self.assertEqual(report["applied_dirty_pages"], 1)
        self.assertEqual(len(report["target_key_matches"]), 1)
        self.assertEqual(report["target_key_matches"][0]["key_name"], "NetworkList")
        # Verify seq1 == seq2 in reconstructed image while original hive bytes were untouched
        r_seq1, r_seq2 = struct.unpack_from("<II", reconstructed, 4)
        self.assertEqual(r_seq1, r_seq2)


if __name__ == "__main__":
    unittest.main()
