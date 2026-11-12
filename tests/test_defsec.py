"""Unit tests for Stream 1 (`defsec/`)."""
from __future__ import annotations

import datetime as dt
import tempfile
import unittest
from pathlib import Path

from defsec.audit_tripwire import analyze_records, classify_ip, parse_iso_utc
from defsec.baseline import compute_cadence_delta, hash_watch_targets, parse_mount_output
from defsec.census import attach_self_seal, build_census, verify_self_seal
from defsec.mailtruth import decode_mime_header, diff_mailbox_flags
from defsec.seal import seal_tree, verify_tree


class TestDefsecSeal(unittest.TestCase):
    def test_seal_and_verify_clean_and_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "alpha.txt").write_text("hello world\n", encoding="utf-8")
            (root / "empty.bin").write_bytes(b"")
            # AppleDouble & .seal directories must be ignored
            (root / "._alpha.txt").write_bytes(b"\x00\x05\x16\x07")
            nested_seal = root / "archive.seal"
            nested_seal.mkdir()
            (nested_seal / "internal.json").write_text("{}", encoding="utf-8")

            manifest = seal_tree(root, label="unit")
            self.assertEqual(manifest["file_count"], 2)
            self.assertEqual(manifest["files"]["empty.bin"]["sha256"], "ZEROBYTES")
            self.assertNotIn("._alpha.txt", manifest["files"])

            clean_rep = verify_tree(root, manifest)
            self.assertEqual(clean_rep["verdict"], "CLEAN")
            self.assertEqual(clean_rep["unchanged_count"], 2)

            # Mutate a file and add another -> DRIFT
            (root / "alpha.txt").write_text("mutated\n", encoding="utf-8")
            (root / "added.txt").write_text("new\n", encoding="utf-8")
            drift_rep = verify_tree(root, manifest)
            self.assertEqual(drift_rep["verdict"], "DRIFT")
            self.assertEqual(drift_rep["changed"], ["alpha.txt"])
            self.assertEqual(drift_rep["added"], ["added.txt"])

    def test_counter_seal_tamper_and_self_poison_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cfg.ini").write_text("mode=strict\n", encoding="utf-8")
            manifest = seal_tree(root)

            # Tamper with file hash inside manifest without updating counter-seal
            tampered = dict(manifest)
            tampered["files"] = {
                "cfg.ini": dict(manifest["files"]["cfg.ini"], sha256="0" * 64)
            }
            rep = verify_tree(root, tampered)
            self.assertEqual(rep["verdict"], "MANIFEST_TAMPERED")

            # Passing a verify report back into verify_tree must raise ValueError
            verify_report = verify_tree(root, manifest)
            with self.assertRaises(ValueError):
                verify_tree(root, verify_report)


class TestAuditTripwire(unittest.TestCase):
    def test_ip_classification_fixes_public_220_range(self) -> None:
        # Regression check: 220.x..223.x are public routable unicast, NOT multicast!
        self.assertEqual(classify_ip("220.10.1.5"), "routable")
        self.assertEqual(classify_ip("223.255.255.1"), "routable")
        self.assertEqual(classify_ip("224.0.0.1"), "multicast")
        self.assertEqual(classify_ip("239.255.255.250"), "multicast")
        self.assertEqual(classify_ip("172.20.4.9"), "bogon-17216")
        self.assertEqual(classify_ip("172.32.0.1"), "routable")
        self.assertEqual(classify_ip("100.64.10.2"), "cgnat-10064")

    def test_since_filter_excludes_pre_window_suspicious_flags(self) -> None:
        records = [
            {
                "timestamp": "2026-10-01T12:00:00Z",
                "actor": "operator@example.org",
                "method": "login_success",
                "is_suspicious": True,
                "ipAddress": "203.0.113.10",
            },
            {
                "timestamp": "2026-10-25T08:00:00Z",
                "actor": "operator@example.org",
                "method": "login_success",
                "is_suspicious": False,
                "ipAddress": "220.15.20.25",
            },
        ]
        since = parse_iso_utc("2026-10-20T00:00:00Z")
        rep = analyze_records(records, since=since)
        self.assertEqual(rep["skipped_pre_window"], 1)
        self.assertEqual(rep["evaluated_rows"], 1)
        self.assertEqual(rep["verdict"], "CLEAN")

    def test_watch_identity_batch_and_revoke_deficit_alarms(self) -> None:
        base_ts = dt.datetime(2026, 10, 25, 9, 0, 0, tzinfo=dt.timezone.utc)
        records = [
            {
                "timestamp": "2026-10-25T08:55:00Z",
                "actor": "automation@example.com",
                "method": "gmail.users.watch",
            },
            {
                "timestamp": "2026-10-25T08:56:00Z",
                "actor": "automation@example.com",
                "method": "add_forwarding_address",
            },
            {"timestamp": "2026-10-25T08:57:00Z", "actor": "automation@example.com", "method": "oauth_grant", "client_id": "app-1"},
            {"timestamp": "2026-10-25T08:57:10Z", "actor": "automation@example.com", "method": "oauth_grant", "client_id": "app-1"},
            {"timestamp": "2026-10-25T08:57:20Z", "actor": "automation@example.com", "method": "oauth_grant", "client_id": "app-1"},
        ]
        # Add 16 rapid calls within 1.5 seconds -> SCRIPTED-BATCH
        for i in range(16):
            ts = (base_ts + dt.timedelta(milliseconds=i * 80)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            records.append(
                {
                    "timestamp": ts,
                    "actor": "automation@example.com",
                    "method": "drive.files.list",
                }
            )

        rep = analyze_records(records)
        self.assertEqual(rep["verdict"], "ALARM")
        classes = set(rep["alarms_by_class"].keys())
        self.assertIn("WATCH-REGISTRATION", classes)
        self.assertIn("IDENTITY-MUTATION", classes)
        self.assertIn("SCRIPTED-BATCH", classes)
        self.assertIn("REVOKE-DEFICIT", classes)


class TestCensusBaselineMailtruth(unittest.TestCase):
    def test_census_self_seal_roundtrip(self) -> None:
        doc = build_census()
        self.assertTrue(verify_self_seal(doc))
        doc["clock"]["wall_epoch_s"] += 999.0
        self.assertFalse(verify_self_seal(doc))
        re_sealed = attach_self_seal(doc)
        self.assertTrue(verify_self_seal(re_sealed))

    def test_baseline_large_file_streaming_and_spaced_mounts(self) -> None:
        mount_sample = (
            "/dev/disk3s1 on / (apfs, sealed, local, read-only)\n"
            "/dev/disk4s2 on /Volumes/Cold Evidence Vault (apfs, local, nodev, nosuid, read-only)\n"
            "/dev/sdb1 on /media/offline vault two type ext4 (ro,noexec)\n"
        )
        vols = parse_mount_output(mount_sample)
        self.assertEqual(vols, ["/Volumes/Cold Evidence Vault", "/media/offline vault two"])

        with tempfile.TemporaryDirectory() as tmp:
            big_file = Path(tmp) / "over_one_mb.bin"
            big_file.write_bytes(b"A" * (1_200_000))
            res = hash_watch_targets([big_file])
            info = res[str(big_file)]
            self.assertTrue(info["present"])
            self.assertEqual(info["bytes"], 1_200_000)
            self.assertEqual(len(info["sha256"]), 64)

        cad = compute_cadence_delta(
            {"wall_utc_epoch": 1000.0, "monotonic_ns": 1_000_000_000},
            wall_epoch=1015.0,
            mono_ns=6_000_000_000,
            expected_interval_s=10.0,
        )
        self.assertTrue(cad["clock_step_suspected"])

    def test_mailtruth_flag_transitions_and_rfc2047_decode(self) -> None:
        decoded = decode_mime_header("=?UTF-8?B?U2VjdXJpdHkgQWxlcnQ=?= - Review")
        self.assertEqual(decoded, "Security Alert - Review")

        # Startup with empty prev_flags emits nothing
        self.assertEqual(diff_mailbox_flags({}, {"10": ["\\Seen"]}), [])

        prev = {"10": ["\\Seen"], "11": []}
        curr = {"10": [], "11": ["\\Seen"], "12": []}
        events = diff_mailbox_flags(prev, curr)
        by_uid = {e["uid"]: e["event"] for e in events}
        self.assertEqual(by_uid, {"10": "SEEN_UNSET", "11": "SEEN_SET", "12": "NEW_MSG"})


if __name__ == "__main__":
    unittest.main()
