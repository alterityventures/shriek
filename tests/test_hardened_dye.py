"""Unit tests for hardened RFC 9562 Dye-Pack modes (`v8_legacy`, `v8_whitened`, `v4_camouflaged`)."""
from __future__ import annotations

import hashlib
import json
import os
import unittest
import uuid

from organism import BoundaryObservation, CoasterOrgan, DomainKind, DyeStamp, LabyrinthEngine


class TestHardenedDyePacks(unittest.TestCase):
    def setUp(self) -> None:
        self.key = os.urandom(32)
        self.wrong_key = bytearray(self.key)
        self.wrong_key[0] ^= 0x01
        self.lab = LabyrinthEngine(master_key=self.key)
        self.wrong_lab = LabyrinthEngine(master_key=bytes(self.wrong_key))

    def test_all_three_modes_mint_verify_and_rfc9562_bits(self) -> None:
        cases = [
            ("v8_legacy", 8),
            ("v8_whitened", 8),
            ("v4_camouflaged", 4),
        ]
        for mode, expected_ver in cases:
            with self.subTest(mode=mode):
                stamp = self.lab.mint_dye_uuid(
                    cell_id=0x1A2B,
                    slot=0xDEADBEEF,
                    nonce14=0x2ABC,
                    mode=mode,  # type: ignore[arg-type]
                )
                self.assertIsInstance(stamp, DyeStamp)
                self.assertEqual(stamp.mode, mode)
                self.assertEqual(stamp.cell_id, 0x1A2B)
                self.assertEqual(stamp.slot, 0xDEADBEEF)
                self.assertEqual(stamp.nonce14, 0x2ABC)

                parsed = uuid.UUID(stamp.uuid_str)
                self.assertEqual(parsed.version, expected_ver)
                self.assertEqual(parsed.variant, uuid.RFC_4122)

                # Auto-detect verification
                verified_auto = self.lab.verify_dye_uuid(stamp.uuid_str)
                self.assertIsNotNone(verified_auto)
                assert verified_auto is not None
                self.assertEqual(verified_auto, stamp)

                # Explicit mode verification
                verified_explicit = self.lab.verify_dye_uuid(stamp.uuid_str, mode=mode)  # type: ignore[arg-type]
                self.assertEqual(verified_explicit, stamp)

    def test_v8_legacy_backwards_compatibility_and_default(self) -> None:
        default_stamp = self.lab.mint_dye_uuid(cell_id=42, slot=1099, nonce14=777)
        explicit_legacy = self.lab.mint_dye_uuid(
            cell_id=42, slot=1099, nonce14=777, mode="v8_legacy"
        )
        self.assertEqual(default_stamp, explicit_legacy)
        self.assertEqual(default_stamp.mode, "v8_legacy")

        # Verify exact legacy unwhitened top-48-bit layout (c16 || s32)
        val = uuid.UUID(default_stamp.uuid_str).int
        self.assertEqual((val >> 80) & 0xFFFFFFFFFFFF, (42 << 32) | 1099)

    def test_whitened_and_camouflaged_eliminate_prefix_correlation(self) -> None:
        leg_a = self.lab.mint_dye_uuid(cell_id=7, slot=55555, nonce14=1, mode="v8_legacy")
        leg_b = self.lab.mint_dye_uuid(cell_id=7, slot=55555, nonce14=2, mode="v8_legacy")
        self.assertEqual(leg_a.uuid_str[:13], leg_b.uuid_str[:13])

        for mode in ("v8_whitened", "v4_camouflaged"):
            with self.subTest(mode=mode):
                s_a = self.lab.mint_dye_uuid(cell_id=7, slot=55555, nonce14=1, mode=mode)  # type: ignore[arg-type]
                s_b = self.lab.mint_dye_uuid(cell_id=7, slot=55555, nonce14=2, mode=mode)  # type: ignore[arg-type]
                top48_a = uuid.UUID(s_a.uuid_str).int >> 80
                top48_b = uuid.UUID(s_b.uuid_str).int >> 80
                self.assertNotEqual(top48_a, top48_b)
                self.assertNotEqual(top48_a, (7 << 32) | 55555)

    def test_one_bit_tamper_rejected_across_all_128_bits(self) -> None:
        for mode in ("v8_legacy", "v8_whitened", "v4_camouflaged"):
            with self.subTest(mode=mode):
                stamp = self.lab.mint_dye_uuid(
                    cell_id=99, slot=424242, nonce14=1234, mode=mode  # type: ignore[arg-type]
                )
                orig_int = uuid.UUID(stamp.uuid_str).int
                for bit in range(128):
                    mutated = str(uuid.UUID(int=orig_int ^ (1 << bit)))
                    self.assertIsNone(
                        self.lab.verify_dye_uuid(mutated),
                        f"{mode}: bit {bit} mutation unexpectedly verified",
                    )
                    self.assertIsNone(
                        self.lab.verify_dye_uuid(mutated, mode=mode),  # type: ignore[arg-type]
                        f"{mode}: bit {bit} mutation unexpectedly verified with explicit mode",
                    )

    def test_wrong_key_and_cross_mode_rejection(self) -> None:
        stamps = {
            mode: self.lab.mint_dye_uuid(cell_id=12, slot=3456, nonce14=89, mode=mode)  # type: ignore[arg-type]
            for mode in ("v8_legacy", "v8_whitened", "v4_camouflaged")
        }
        for mode, stamp in stamps.items():
            # Wrong key (even 1-bit flip) must reject
            self.assertIsNone(self.wrong_lab.verify_dye_uuid(stamp.uuid_str))
            self.assertIsNone(self.wrong_lab.verify_dye_uuid(stamp.uuid_str, mode=mode))  # type: ignore[arg-type]

            # Explicit other mode must reject
            for other_mode in ("v8_legacy", "v8_whitened", "v4_camouflaged"):
                if other_mode != mode:
                    self.assertIsNone(
                        self.lab.verify_dye_uuid(stamp.uuid_str, mode=other_mode)  # type: ignore[arg-type]
                    )

        # Random UUIDv4 and malformed strings must reject
        for _ in range(32):
            self.assertIsNone(self.lab.verify_dye_uuid(str(uuid.uuid4())))
        self.assertIsNone(self.lab.verify_dye_uuid("not-a-uuid"))
        self.assertIsNone(self.lab.verify_dye_uuid(""))

        with self.assertRaises(ValueError):
            self.lab.mint_dye_uuid(cell_id=1, slot=1, mode="invalid_mode")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            self.lab.verify_dye_uuid(stamps["v8_legacy"].uuid_str, mode="invalid_mode")  # type: ignore[arg-type]

    def test_sanitized_attribution_omits_raw_uuid_literal(self) -> None:
        for mode in ("v8_legacy", "v8_whitened", "v4_camouflaged"):
            stamp = self.lab.mint_dye_uuid(cell_id=5, slot=77, nonce14=33, mode=mode)  # type: ignore[arg-type]
            attr = stamp.sanitized_attribution()
            self.assertEqual(attr["mode"], mode)
            self.assertEqual(attr["cell_id"], 5)
            self.assertEqual(attr["slot"], 77)
            self.assertEqual(attr["nonce14"], 33)
            expected_digest = hashlib.sha256(stamp.uuid_str.encode("utf-8")).hexdigest()[:16]
            self.assertEqual(attr["burn_digest_sha256_16"], expected_digest)
            serialized = json.dumps(attr)
            self.assertNotIn(stamp.uuid_str, serialized)

    def test_coaster_accepts_whitened_and_camouflaged_dye_burn(self) -> None:
        for mode in ("v8_whitened", "v4_camouflaged"):
            with self.subTest(mode=mode):
                coaster = CoasterOrgan(
                    node_id="coaster-dye-test",
                    node_secret=self.key,
                )
                dye = coaster.labyrinth.mint_dye_uuid(
                    cell_id=1, slot=0, nonce14=5, mode=mode  # type: ignore[arg-type]
                )
                res = coaster.step(
                    BoundaryObservation(
                        boot_epoch=1,
                        mono_tick=1_000_000_000,
                        domain=DomainKind.WIRE,
                        target_id="wan:probe",
                        features=(0.1, 0.1, 0.1, 0.0, 0.1, 0.1, 0.0, 0.0),
                        dye_uuid_seen=dye.uuid_str,
                    )
                )
                self.assertEqual(res.wire_action.name, "QUARANTINE")


if __name__ == "__main__":
    unittest.main()
