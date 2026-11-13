"""Unit tests for the Shriek v2 Organism Spine (`organism/`)."""
from __future__ import annotations

import math
import sqlite3
import tempfile
import unittest
from pathlib import Path

from organism import (
    DomainKind,
    EndocrineSystem,
    Exosome,
    FrameKind,
    GermlineLedger,
    LabyrinthEngine,
    LorenzMaelstrom,
    MeshFrame,
    OrganCapability,
    OrganismConfig,
    ProvenanceError,
    SporeSwarm,
    SporeTicket,
    TamperError,
    ThymusGate,
)


class TestGermlineLedger(unittest.TestCase):
    def test_append_verify_and_immutability_triggers(self) -> None:
        ledger = GermlineLedger(":memory:")
        e1 = ledger.append(
            boot_epoch=1,
            mono_tick=1_000_000,
            actor="node:gate0",
            action="wire.flow.blocked",
            domain="wire",
            provenance="observed",
            claimed_ts_ns=1_700_000_000_000_000_000,
            umbra_grade="B",
            payload={"dst_port": 445},
        )
        e2 = ledger.append(
            boot_epoch=1,
            mono_tick=2_000_000,
            actor="wacgan:v2",
            action="synth.probe.generated",
            domain="wire",
            provenance="synthesized",
            payload={"seed": 42},
        )
        self.assertEqual(e1.seq, 1)
        self.assertEqual(e2.prev_hash, e1.event_hash)
        self.assertEqual(ledger.verify_chain(), 2)

        # Hard provenance fence: query_evidence MUST exclude synthesized/inferred rows
        ev = ledger.query_evidence()
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0].seq, 1)
        self.assertEqual(ev[0].provenance, "observed")

        # Germline SQLite triggers MUST block UPDATE and DELETE even via raw SQL
        with self.assertRaises(sqlite3.IntegrityError):
            ledger._conn.execute("UPDATE germline_events SET actor = 'tamper' WHERE seq = 1")
        with self.assertRaises(sqlite3.IntegrityError):
            ledger._conn.execute("DELETE FROM germline_events WHERE seq = 1")

    def test_monotonic_regression_and_clock_discord(self) -> None:
        ledger = GermlineLedger(":memory:")
        ledger.append(
            boot_epoch=2,
            mono_tick=50_000_000_000,
            actor="sensor:rf0",
            action="rf.ble.sweep",
            domain="rf",
            claimed_ts_ns=1_700_000_050_000_000_000,
        )
        # Monotonic tick regression must fail closed
        with self.assertRaises(TamperError):
            ledger.append(
                boot_epoch=2,
                mono_tick=49_000_000_000,
                actor="sensor:rf0",
                action="rf.ble.sweep",
                domain="rf",
            )
        # Backdated wall-clock claim (e.g. touch -t / NTP step) flags clock_discord=True
        e_skew = ledger.append(
            boot_epoch=2,
            mono_tick=60_000_000_000,
            actor="airlock:id0",
            action="file.ingested",
            domain="airlock",
            claimed_ts_ns=1_700_000_010_000_000_000,
        )
        self.assertTrue(e_skew.clock_discord)

        with self.assertRaises(ProvenanceError):
            ledger.append(
                boot_epoch=2,
                mono_tick=70_000_000_000,
                actor="x",
                action="y",
                domain="rf",
                provenance="hallucinated",
            )


class TestMeshFrame(unittest.TestCase):
    def test_exact_96_byte_wire_roundtrip_and_mac(self) -> None:
        key = b"mesh-epoch-secret-key-32-bytes!!"
        frame = MeshFrame(
            frame_kind=FrameKind.CONVERGENCE,
            domain=DomainKind.RF,
            flags=0x0003,
            node_id=b"perch001",
            boot_epoch=7,
            mono_tick=9876543210,
            axes_z=(3.5, 0.25, 4.125, -0.5, 1.0),
            latent_sketch=tuple(range(-8, 8)),
            evidence_ref=b"\xab" * 32,
        )
        wire = frame.pack(key)
        self.assertEqual(len(wire), 96)

        decoded = MeshFrame.unpack(wire, key)
        self.assertEqual(decoded.frame_kind, FrameKind.CONVERGENCE)
        self.assertEqual(decoded.domain, DomainKind.RF)
        self.assertEqual(decoded.node_id, b"perch001")
        self.assertEqual(decoded.boot_epoch, 7)
        self.assertEqual(decoded.mono_tick, 9876543210)
        self.assertEqual(decoded.latent_sketch, tuple(range(-8, 8)))
        for a, b in zip(decoded.axes_z, frame.axes_z):
            self.assertAlmostEqual(a, b, places=2)

        # Single-bit flip anywhere in the 96-byte packet must fail MAC verification
        tampered = bytearray(wire)
        tampered[40] ^= 0x01
        with self.assertRaises(ValueError):
            MeshFrame.unpack(bytes(tampered), key)


class TestEndocrineHomeostasis(unittest.TestCase):
    def test_tic_rate_scaling_and_phototropic_gate(self) -> None:
        endo = EndocrineSystem()
        # Sunny calm midday -> batch retraining permitted, low observer rate, full tiny context cap
        calm = endo.step(axes_z=(0.2, 0.1, 0.3, 0.0, 0.1), solar_charge_ratio=0.85, novelty_score=0.5)
        self.assertFalse(calm.convergence_alert)
        self.assertTrue(calm.retrain_permitted)
        self.assertFalse(calm.deep_sleep_perch)

        # Multi-axis convergence spike -> cortisol jumps, observer rate a_2 accelerates, walls speed up, retrain paused
        alert = endo.step(axes_z=(4.2, 0.4, 3.8, 0.1, 3.5), solar_charge_ratio=0.85, novelty_score=0.9)
        self.assertTrue(alert.convergence_alert)
        self.assertGreater(alert.observer_rate_hz, calm.observer_rate_hz * 4.0)
        self.assertLess(alert.wall_rotation_ticks, calm.wall_rotation_ticks)
        self.assertFalse(alert.retrain_permitted)
        self.assertLessEqual(alert.worker_context_cap_tokens, 4096)


class TestLabyrinthAndDyePacks(unittest.TestCase):
    def test_shifting_walls_clock_watermark_and_uuidv8_dye(self) -> None:
        lab = LabyrinthEngine(master_key=b"estate-master-seed-coordinate-n!")
        s10 = lab.slice_for(slot=10, cell_id=3)
        s8 = lab.slice_for(slot=8, cell_id=3)

        self.assertEqual(lab.classify_wall_touch(current_slot=10, cell_id=3, dst_port=s10.port), "active_wall")
        if s8.port != s10.port and s8.port != lab.slice_for(9, 3).port:
            self.assertEqual(
                lab.classify_wall_touch(current_slot=10, cell_id=3, dst_port=s8.port),
                "tripwire_retired_wall",
            )

        # Simulate an implant inside cell 3 sleeping fixed 13.0s intervals on its warped virtual clock
        virt_beacons = [100.0 + 13.0 * k for k in range(12)]
        real_arrivals = [lab.real_time_from_virtual(vt, slot=10, cell_id=3) for vt in virt_beacons]
        for vt, rt in zip(virt_beacons, real_arrivals):
            self.assertAlmostEqual(lab.virtual_time(rt, slot=10, cell_id=3), vt, places=9)

        # Watermark detector strongly identifies cell 3 vs unrelated cells
        score_true = lab.watermark_score(real_arrivals, slot=10, cell_id=3)
        self.assertGreater(score_true, 0.95)

        # Mint & verify RFC 9562 UUIDv8 dye stamp
        stamp = lab.mint_dye_uuid(cell_id=42, slot=1099, nonce14=777)
        verified = lab.verify_dye_uuid(stamp.uuid_str)
        self.assertIsNotNone(verified)
        assert verified is not None
        self.assertEqual(verified.cell_id, 42)
        self.assertEqual(verified.slot, 1099)
        self.assertEqual(verified.nonce14, 777)

        # Forged UUIDv8 with altered nibble must return None
        bad_char = "0" if stamp.uuid_str[-1] != "0" else "1"
        self.assertIsNone(lab.verify_dye_uuid(stamp.uuid_str[:-1] + bad_char))

    def test_lorenz_maelstrom_comoving_stillness_and_backward_rewind(self) -> None:
        true_flow = LorenzMaelstrom(master_key=b"instigator-secret-three-keys-001", super_epoch=7)
        wrong_flow = LorenzMaelstrom(master_key=b"instigator-secret-three-keys-002", super_epoch=7)

        # 1. Continuous strange-attractor trajectory looks like a maelstrom outside, dead still (0,0,0) in co-moving frame
        traj = true_flow.trajectory(steps=200)
        xyz = [(s[0], s[1], s[2]) for s in traj]
        still = true_flow.comoving_residual(xyz)
        self.assertTrue(all(r == (0, 0, 0) for r in still))

        # Wrong constants -> massive divergence in co-moving residual
        wrong_res = wrong_flow.comoving_residual(xyz)
        max_div = max(abs(r[0]) + abs(r[1]) + abs(r[2]) for r in wrong_res)
        self.assertGreater(max_div, 1 << 32)

        # 2. Exact reversible Lorenz-torus: evolve 500 turns into maelstrom, rewind bit-exact to initial conditions!
        initial_ic = (0xCAFEBABE12345678, 0x0DDC0FFEE0DDF00D, 0x3141592653589793)
        spun = true_flow.evolve_reversible(initial_ic, steps=500)
        self.assertNotEqual(spun, initial_ic)
        recovered_ic = true_flow.rewind_to_initial(spun, steps=500)
        self.assertEqual(recovered_ic, initial_ic)

        # Rewinding with wrong (sigma, rho, beta) — even by 1 LSB on sigma — avalanches into total noise (~50% bits flipped)
        from dataclasses import replace
        lsb_wrong = LorenzMaelstrom(master_key=b"instigator-secret-three-keys-001", super_epoch=7)
        lsb_wrong.constants = replace(true_flow.constants, sigma_fp=true_flow.constants.sigma_fp ^ 1)
        bad_ic = lsb_wrong.rewind_to_initial(spun, steps=500)
        flipped_bits = sum(bin(a ^ b).count("1") for a, b in zip(initial_ic, bad_ic))
        self.assertGreater(flipped_bits, 60)  # ~96 expected out of 192 bits


class TestExosomeAndThymusGate(unittest.TestCase):
    def test_byzantine_clip_and_thymic_negative_selection(self) -> None:
        peer_key = b"kinship-peer-shared-signing-key!"
        thymus = ThymusGate()
        clean_self = [
            (0.1, -0.1, 0.0, 0.2),
            (0.0, 0.2, -0.1, 0.1),
            (-0.2, 0.0, 0.1, -0.1),
        ]

        # 1. Poisoned peer exosome centered right on clean self-behavior -> rejected as autoimmune!
        autoimmune_exo = Exosome.sign_new(
            peer_key=peer_key,
            sender_id="peer:north",
            epoch_slot=55,
            kind="anomaly_centroid",
            centroid=(0.05, 0.05, 0.0, 0.1),
            match_radius=1.0,
        )
        ok_bad, reason_bad = thymus.evaluate_and_integrate(
            autoimmune_exo, peer_key=peer_key, clean_self_windows=clean_self
        )
        self.assertFalse(ok_bad)
        self.assertIn("autoimmune_self_reactivity", reason_bad)

        # 2. Genuine novel attack shape far from clean self (with huge norm) -> clipped & integrated!
        novel_exo = Exosome.sign_new(
            peer_key=peer_key,
            sender_id="peer:north",
            epoch_slot=56,
            kind="anomaly_centroid",
            centroid=(30.0, 40.0, 0.0, 0.0),  # norm=50 -> clipped to max_exosome_l2_norm=8.0 -> (4.8, 6.4, 0, 0)
            match_radius=1.2,
        )
        ok_good, reason_good = thymus.evaluate_and_integrate(
            novel_exo, peer_key=peer_key, clean_self_windows=clean_self
        )
        self.assertTrue(ok_good, reason_good)
        self.assertEqual(len(thymus.repertoire), 1)
        clipped_norm = math.sqrt(sum(x * x for x in thymus.repertoire[0].centroid))
        self.assertAlmostEqual(clipped_norm, 8.0, places=4)

        # Matching probe near (4.8, 6.4, 0, 0) triggers the integrated antibody
        hits = thymus.matches_repertoire((4.7, 6.3, 0.1, -0.1))
        self.assertEqual(len(hits), 1)

    def test_config_json_roundtrip(self) -> None:
        cfg = OrganismConfig(max_worker_context_tokens=2048, base_observer_rate_hz=0.5)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "organism.json"
            import json
            p.write_text(json.dumps(cfg.to_dict()), encoding="utf-8")
            loaded = OrganismConfig.load_json(p)
            self.assertEqual(loaded.max_worker_context_tokens, 2048)
            self.assertEqual(loaded.base_observer_rate_hz, 0.5)


class TestSporeSwarm(unittest.TestCase):
    def test_single_use_qr_graft_capability_intersection_and_sever(self) -> None:
        coaster = SporeSwarm(
            node_id="home-coaster-01",
            node_secret=b"home-coaster-sovereign-seed-0001",
            capabilities=OrganCapability.GATE_WIRE | OrganCapability.WITNESS_LEDGER | OrganCapability.EXOSOME_PEER,
        )
        ticket = coaster.mint_spore_ticket(
            current_slot=100,
            ttl_slots=10,
            allowed_caps=OrganCapability.SENSE_RF | OrganCapability.EXOSOME_PEER,
        )
        uri = ticket.to_compact_uri()
        parsed = SporeTicket.from_compact_uri(uri)

        # Graft a plug-in ESP32 RF puck (requests SENSE_RF | GATE_WIRE -> receives only SENSE_RF)
        edge = coaster.accept_graft(
            parsed,
            child_node_id="hallway-puck-01",
            child_pubkey_hex="aa" * 32,
            requested_caps=OrganCapability.SENSE_RF | OrganCapability.GATE_WIRE,
            current_slot=104,
        )
        self.assertEqual(edge.capabilities, OrganCapability.SENSE_RF)
        self.assertEqual(len(coaster.active_organs(OrganCapability.SENSE_RF)), 1)
        self.assertEqual(len(coaster.active_organs(OrganCapability.GATE_WIRE)), 0)

        # Replay of single-use SporeTicket MUST fail closed
        with self.assertRaises(ValueError):
            coaster.accept_graft(
                parsed,
                child_node_id="evil-clone",
                child_pubkey_hex="bb" * 32,
                requested_caps=OrganCapability.SENSE_RF,
                current_slot=105,
            )

        # Unilateral declared-consent sever zeroes the edge immediately
        self.assertTrue(coaster.sever_edge("hallway-puck-01"))
        self.assertEqual(len(coaster.active_organs(OrganCapability.SENSE_RF)), 0)


if __name__ == "__main__":
    unittest.main()
