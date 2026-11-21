"""Unit tests for the Shriek v2 Organism Spine (`organism/`)."""
from __future__ import annotations

import json
import math
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from organism import (
    AriadneThread,
    AutonomicSafetyGate,
    BoundaryObservation,
    BoundaryWACGAN,
    CHTHeightChain,
    CoasterOrgan,
    DQPNodeTracker,
    DQPState,
    DomainKind,
    DriftReading,
    EndocrineSystem,
    EvolutionaryRepertoire,
    Exosome,
    ExosomeSeedPack,
    FrameKind,
    GermlineLedger,
    LabyrinthEngine,
    LorenzMaelstrom,
    ManifoldEngine,
    MeshFrame,
    MicroVAE,
    NAVIDSON_FIVE_EIGHTHS,
    NavidsonSurvey,
    OrganCapability,
    OrganismConfig,
    PlasticityMode,
    ProvenanceError,
    PuckArchetype,
    SporeSwarm,
    SporeTicket,
    StemSpecialization,
    TamperError,
    ThreatFamily,
    ThymusGate,
    WireAction,
    detect_coerced_entrainment,
    mstf_fuse,
    wtp_accept,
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
        with self.assertRaises(TamperError):
            ledger.append(
                boot_epoch=2,
                mono_tick=49_000_000_000,
                actor="sensor:rf0",
                action="rf.ble.sweep",
                domain="rf",
            )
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

        tampered = bytearray(wire)
        tampered[40] ^= 0x01
        with self.assertRaises(ValueError):
            MeshFrame.unpack(bytes(tampered), key)


class TestEndocrineHomeostasis(unittest.TestCase):
    def test_tic_rate_scaling_and_phototropic_gate(self) -> None:
        endo = EndocrineSystem()
        calm = endo.step(axes_z=(0.2, 0.1, 0.3, 0.0, 0.1), solar_charge_ratio=0.85, novelty_score=0.5)
        self.assertFalse(calm.convergence_alert)
        self.assertTrue(calm.retrain_permitted)
        self.assertFalse(calm.deep_sleep_perch)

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

        virt_beacons = [100.0 + 13.0 * k for k in range(12)]
        real_arrivals = [lab.real_time_from_virtual(vt, slot=10, cell_id=3) for vt in virt_beacons]
        for vt, rt in zip(virt_beacons, real_arrivals):
            self.assertAlmostEqual(lab.virtual_time(rt, slot=10, cell_id=3), vt, places=9)

        score_true = lab.watermark_score(real_arrivals, slot=10, cell_id=3)
        self.assertGreater(score_true, 0.95)

        stamp = lab.mint_dye_uuid(cell_id=42, slot=1099, nonce14=777)
        verified = lab.verify_dye_uuid(stamp.uuid_str)
        self.assertIsNotNone(verified)
        assert verified is not None
        self.assertEqual(verified.cell_id, 42)
        self.assertEqual(verified.slot, 1099)
        self.assertEqual(verified.nonce14, 777)

        bad_char = "0" if stamp.uuid_str[-1] != "0" else "1"
        self.assertIsNone(lab.verify_dye_uuid(stamp.uuid_str[:-1] + bad_char))

    def test_lorenz_maelstrom_comoving_stillness_and_backward_rewind(self) -> None:
        true_flow = LorenzMaelstrom(master_key=b"instigator-secret-three-keys-001", super_epoch=7)
        wrong_flow = LorenzMaelstrom(master_key=b"instigator-secret-three-keys-002", super_epoch=7)

        traj = true_flow.trajectory(steps=200)
        xyz = [(s[0], s[1], s[2]) for s in traj]
        still = true_flow.comoving_residual(xyz)
        self.assertTrue(all(r == (0, 0, 0) for r in still))

        wrong_res = wrong_flow.comoving_residual(xyz)
        max_div = max(abs(r[0]) + abs(r[1]) + abs(r[2]) for r in wrong_res)
        self.assertGreater(max_div, 1 << 32)

        initial_ic = (0xCAFEBABE12345678, 0x0DDC0FFEE0DDF00D, 0x3141592653589793)
        spun = true_flow.evolve_reversible(initial_ic, steps=500)
        self.assertNotEqual(spun, initial_ic)
        recovered_ic = true_flow.rewind_to_initial(spun, steps=500)
        self.assertEqual(recovered_ic, initial_ic)

        lsb_wrong = LorenzMaelstrom(master_key=b"instigator-secret-three-keys-001", super_epoch=7)
        lsb_wrong.constants = replace(true_flow.constants, sigma_fp=true_flow.constants.sigma_fp ^ 1)
        bad_ic = lsb_wrong.rewind_to_initial(spun, steps=500)
        flipped_bits = sum(bin(a ^ b).count("1") for a, b in zip(initial_ic, bad_ic))
        self.assertGreater(flipped_bits, 60)

        # AriadneThread continuous 1D topological invariant back to entrance
        ariadne = AriadneThread(master_key=b"instigator-secret-three-keys-001", super_epoch=7)
        deep_in_maze = ariadne.spin_forward(turns=256)
        self.assertNotEqual(deep_in_maze, ariadne.entrance_xyz)
        self.assertTrue(ariadne.verify_thread(deep_in_maze, turns=256))
        wrong_ariadne = AriadneThread(master_key=b"instigator-secret-three-keys-002", super_epoch=7)
        self.assertFalse(wrong_ariadne.verify_thread(deep_in_maze, turns=256))


class TestExosomeAndThymusGate(unittest.TestCase):
    def test_byzantine_clip_and_thymic_negative_selection(self) -> None:
        peer_key = b"kinship-peer-shared-signing-key!"
        thymus = ThymusGate()
        clean_self = [
            (0.1, -0.1, 0.0, 0.2),
            (0.0, 0.2, -0.1, 0.1),
            (-0.2, 0.0, 0.1, -0.1),
        ]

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

        novel_exo = Exosome.sign_new(
            peer_key=peer_key,
            sender_id="peer:north",
            epoch_slot=56,
            kind="anomaly_centroid",
            centroid=(30.0, 40.0, 0.0, 0.0),
            match_radius=1.2,
        )
        ok_good, reason_good = thymus.evaluate_and_integrate(
            novel_exo, peer_key=peer_key, clean_self_windows=clean_self
        )
        self.assertTrue(ok_good, reason_good)
        self.assertEqual(len(thymus.repertoire), 1)
        clipped_norm = math.sqrt(sum(x * x for x in thymus.repertoire[0].centroid))
        self.assertAlmostEqual(clipped_norm, 8.0, places=4)

        hits = thymus.matches_repertoire((4.7, 6.3, 0.1, -0.1))
        self.assertEqual(len(hits), 1)

    def test_config_json_roundtrip(self) -> None:
        cfg = OrganismConfig(max_worker_context_tokens=2048, base_observer_rate_hz=0.5)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "organism.json"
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

        with self.assertRaises(ValueError):
            coaster.accept_graft(
                parsed,
                child_node_id="evil-clone",
                child_pubkey_hex="bb" * 32,
                requested_caps=OrganCapability.SENSE_RF,
                current_slot=105,
            )

        self.assertTrue(coaster.sever_edge("hallway-puck-01"))
        self.assertEqual(len(coaster.active_organs(OrganCapability.SENSE_RF)), 0)


class TestUmbraSuite(unittest.TestCase):
    def test_dqp_inv_no_false_pos_and_evidence_gated_reentry(self) -> None:
        cfg = OrganismConfig(dqp_drag_quorum=3, dqp_reentry_healthy=4, dqp_offline_absent=3)
        node = DQPNodeTracker(source_id="puck:nomad")

        # Unplugging / relocating for 25 ticks MUST transition to OFFLINE, never DRIFTED (InvNoFalsePos)
        for _ in range(25):
            st = node.observe(DriftReading.ABSENT, cfg)
        self.assertEqual(st, DQPState.OFFLINE)
        self.assertFalse(node.ever_dragged)

        # 3 consecutive dragged readings quarantine as DRIFTED (InvContainment)
        for _ in range(3):
            st = node.observe(DriftReading.DRAGGED, cfg)
        self.assertEqual(st, DQPState.DRIFTED)

        # Silence or WARN while DRIFTED NEVER releases quarantine ("answers evidence, never times out")
        for _ in range(10):
            self.assertEqual(node.observe(DriftReading.ABSENT, cfg), DQPState.DRIFTED)
        self.assertEqual(node.observe(DriftReading.WARN, cfg), DQPState.DRIFTED)

        # 3 healthy readings enter REENTRY, 4th consecutive healthy reading restores ACTIVE (InvReentry)
        for _ in range(3):
            self.assertEqual(node.observe(DriftReading.HEALTHY, cfg), DQPState.REENTRY)
        self.assertEqual(node.observe(DriftReading.HEALTHY, cfg), DQPState.ACTIVE)

    def test_mstf_marzullo_fusion_and_wtp_quorum_grades(self) -> None:
        cfg = OrganismConfig(umbra_honest_eps_ns=50_000_000, umbra_wtp_window_ns=100_000_000)
        t0 = 1_750_000_000_000_000_000

        # Rejects zero-epoch claim + dragged outlier while keeping 3 honest clocks (InvHonestKept)
        res = mstf_fuse(
            {
                "puck1": t0 + 10_000_000,
                "puck2": t0 - 15_000_000,
                "puck3": t0 + 20_000_000,
                "dragged_peer": t0 + 9_000_000_000,
                "epoch_zero": 0,
            },
            config=cfg,
        )
        self.assertTrue(res.accepted)
        self.assertEqual(res.witness_count, 3)
        self.assertIn("dragged_peer", res.dropped_sources)
        self.assertIn("epoch_zero", res.dropped_sources)
        self.assertLessEqual(abs(res.midpoint_ns - t0), 50_000_000)

        # WTP single puck -> grade 'C' (claim); 4-node committee with 1 dragged fault -> grade 'A'
        v_single = wtp_accept([t0], config=cfg)
        self.assertEqual(v_single.umbra_grade, "C")

        v_quorum = wtp_accept([t0, t0 + 30_000_000, t0 - 20_000_000, t0 + 5_000_000_000], config=cfg)
        self.assertTrue(v_quorum.accepted)
        self.assertEqual(v_quorum.umbra_grade, "A")
        assert v_quorum.accepted_ts_ns is not None
        self.assertLessEqual(abs(v_quorum.accepted_ts_ns - t0), v_quorum.timestamp_error_bound_ns)

        # 5-node committee with f_max=2 tolerates 1 dragged + 1 withheld simultaneously (q_w = 3)
        cfg_f2 = OrganismConfig(
            umbra_honest_eps_ns=50_000_000,
            umbra_wtp_window_ns=100_000_000,
            umbra_byzantine_f_max=2,
        )
        v_quorum_f2 = wtp_accept(
            [t0, t0 + 30_000_000, t0 - 20_000_000, t0 + 5_000_000_000, None],
            config=cfg_f2,
        )
        self.assertTrue(v_quorum_f2.accepted)
        self.assertEqual(v_quorum_f2.umbra_grade, "A")

        # Exceeding f_max (2 dragged in a 4-node committee under f_max=1) fails closed -> grade 'D'
        v_broken = wtp_accept([t0, t0 + 20_000_000, t0 + 5_000_000_000, t0 - 8_000_000_000], config=cfg)
        self.assertFalse(v_broken.accepted)
        self.assertEqual(v_broken.umbra_grade, "D")

    def test_cht_clock_free_height_and_liveness_skip(self) -> None:
        cht = CHTHeightChain()
        r1 = cht.commit_entry(leader_id="puck1", payload_digest="aa" * 32, audit_ts_claim_ns=999)
        r2 = cht.force_timeout_skip(stalled_leader_id="puck2", audit_ts_claim_ns=100)  # inverted claim ignored!
        self.assertEqual(r1.height, 1)
        self.assertEqual(r2.height, 2)
        self.assertTrue(r2.is_timeout_skip)
        self.assertEqual(r2.prev_round_hash, r1.round_hash)


class TestManifoldVaeWacganAndGrounding(unittest.TestCase):
    def test_micro_vae_convergence_provenance_fence_and_sketch(self) -> None:
        vae = MicroVAE(seed=42)
        pattern = (0.2, -0.1, 0.15, 0.0, 0.1, 0.3, -0.05, 0.0)
        initial_nelbo, initial_recon, *_ = vae.evaluate(pattern)
        for _ in range(45):
            vae.train_step(pattern, provenance="observed")
        final_nelbo, final_recon, _, mu, _, _ = vae.evaluate(pattern)
        self.assertLess(final_recon, initial_recon * 0.25)
        self.assertLess(final_nelbo, initial_nelbo * 0.55)

        sketch = vae.quantize_sketch(mu)
        self.assertEqual(len(sketch), 16)
        self.assertTrue(all(-128 <= v <= 127 for v in sketch))

        # Premise-drop negative control: synthesized data MUST fail closed on MicroVAE training
        with self.assertRaises(ProvenanceError):
            vae.train_step(pattern, provenance="synthesized")

    def test_wacgan_boundary_synthesis_and_lipschitz_critic(self) -> None:
        wacgan = BoundaryWACGAN(seed=99)
        clean_center = (0.1, 0.0, 0.1, 0.0, 0.1, 0.2, 0.0, 0.0)
        clean_batch = [clean_center for _ in range(20)]

        synth = wacgan.synthesize(ThreatFamily.SCRIPTED_BURST, clean_center=clean_center, seed=7)
        self.assertEqual(synth.provenance, "synthesized")

        for _ in range(12):
            wacgan.train_rehearsal_round(clean_batch, clean_center)

        clean_z, _, _ = wacgan.score(clean_center)
        attack_z, pred_fam, _ = wacgan.score(synth.features)
        self.assertGreater(attack_z, clean_z)
        self.assertEqual(pred_fam, ThreatFamily.SCRIPTED_BURST)

    def test_surprisal_modes_and_walk_in_the_park_grounding(self) -> None:
        cfg = OrganismConfig(
            surprisal_habituate_floor=0.18,
            grounding_max_internal_ratio=1.5,
            grounding_walk_windows=3,
        )
        eng = ManifoldEngine(cfg, seed=7)
        routine = (0.1, 0.1, 0.0, 0.0, 0.1, 0.2, 0.0, 0.0)

        # Train until routine input habituates (O(1) pass, zero plastic step)
        for _ in range(35):
            v = eng.observe_window(routine)
        self.assertEqual(v.plasticity_mode, PlasticityMode.HABITUATE)
        trained_before = eng.vae.steps_trained

        # Hostile corroboration MUST freeze MicroVAE weights (anti-slow-boil poisoning)
        v_hostile = eng.observe_window((3.0, 2.5, 3.5, 4.0, 2.0, -2.0, 1.0, 3.0), hostile_corroboration=True)
        self.assertEqual(v_hostile.plasticity_mode, PlasticityMode.IMMUNIZE_FREEZE)
        self.assertEqual(eng.vae.steps_trained, trained_before)

        # Excessive internal refinement churn without reality -> triggers "Walk in the Park" grounding!
        self.assertTrue(eng.record_internal_churn(steps=200))
        v_walk1 = eng.observe_window((0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1))
        self.assertEqual(v_walk1.plasticity_mode, PlasticityMode.OPEN_AIR_GROUNDING)
        self.assertEqual(eng.vae.steps_trained, trained_before)  # refine locked OFF during walk!

        # Finish remaining 2 walk windows of real observed inputs -> grounding clears cleanly
        eng.observe_window(routine)
        eng.observe_window(routine)
        self.assertFalse(eng.grounding_active)


class TestEvolutionSpecializationAndCoaster(unittest.TestCase):
    def test_stem_puck_differentiation_from_feedback(self) -> None:
        home_puck = StemSpecialization()
        lab_puck = StemSpecialization()
        perch_puck = StemSpecialization()

        for _ in range(18):
            home_puck.update(surprisal_nelbo=0.05, perimeter_hit=False, is_rf_domain=False, active_witness_peers=0)
            lab_puck.update(surprisal_nelbo=0.45, perimeter_hit=True, is_rf_domain=False, active_witness_peers=1)
            perch_puck.update(surprisal_nelbo=0.20, perimeter_hit=False, is_rf_domain=True, active_witness_peers=1)

        self.assertEqual(home_puck.archetype, PuckArchetype.HOUSEHOLD_MEMBRANE)
        self.assertEqual(lab_puck.archetype, PuckArchetype.PERIMETER_SENTINEL)
        self.assertEqual(perch_puck.archetype, PuckArchetype.CANOPY_SCOUT)

    def test_tic_nostalgia_apoptosis_and_transferable_seed_pack(self) -> None:
        cfg = OrganismConfig(nostalgia_rent_per_epoch=0.30, exosome_confirm_credit=1.0)
        rep_a = EvolutionaryRepertoire(cfg)
        key = b"shared-seed-transfer-secret-0001"
        clean_self = [(0.0, 0.0, 0.0, 0.0)]

        # Uncorroborated antibody starts at l=0.5; after 2 epochs of rent (0.60) -> net_surplus < 0 -> apoptosis!
        stale_exo = Exosome.sign_new(
            peer_key=key,
            sender_id="puck:a",
            epoch_slot=1,
            kind="anomaly_centroid",
            centroid=(4.0, 0.0, 0.0, 0.0),
            match_radius=1.0,
        )
        active_exo = Exosome.sign_new(
            peer_key=key,
            sender_id="puck:a",
            epoch_slot=1,
            kind="anomaly_centroid",
            centroid=(0.0, 5.0, 0.0, 0.0),
            match_radius=1.0,
        )
        rep_a.integrate_exosome(stale_exo, peer_key=key, clean_self_windows=clean_self, corroborated=False)
        rep_a.integrate_exosome(active_exo, peer_key=key, clean_self_windows=clean_self, corroborated=True)
        rep_a.match_and_mature((0.0, 4.9, 0.0, 0.0), world_corroborated=True)

        rep_a.step_metabolism()
        rep_a.step_metabolism()
        self.assertEqual(len(rep_a.antibodies), 1)
        self.assertEqual(rep_a.pruned_apoptosis_count, 1)

        # Export transferable Seed Pack -> roundtrip URI -> import into fresh puck B
        seed = rep_a.export_seed_pack(
            transfer_key=key,
            origin_archetype=PuckArchetype.HOUSEHOLD_MEMBRANE,
            epoch_slot=10,
            manifold_prior={"clean_mean": [0.1] * 8},
        )
        decoded_seed = ExosomeSeedPack.from_compact_uri(seed.to_compact_uri())
        rep_b = EvolutionaryRepertoire(cfg)
        accepted, rejected = rep_b.import_seed_pack(
            decoded_seed, transfer_key=key, clean_self_windows=[(0.0, 0.0, 0.0, 0.0)]
        )
        self.assertEqual(accepted, 1)
        self.assertEqual(rejected, 0)

    def test_safety_gate_coerced_entrainment_and_llm_lockout(self) -> None:
        cfg = OrganismConfig(safety_cooldown_ticks=100, coerced_sync_threshold=0.90)
        gate = AutonomicSafetyGate(cfg)
        # Lockstep periodic external triggers every 200 ticks attempting to force wall-rotation churn
        for k in range(1, 6):
            dec = gate.apply(
                proposed=WireAction.ROTATE_WALL,
                target_id=f"probe:{k}",
                mono_tick=k * 200,
                cortisol=0.80,
                convergence_alert=True,
            )
        self.assertTrue(dec.coerced_entrainment_detected)
        self.assertEqual(dec.action, WireAction.THROTTLE)
        self.assertFalse(dec.semantic_worker_allowed)  # Strictly locked out during dysregulation!

    def test_end_to_end_coaster_inline_loop_and_d91_delivery_rederivation(self) -> None:
        coaster = CoasterOrgan(
            node_id="home-coaster",
            node_secret=b"sovereign-inline-coaster-secret!",
        )
        t0 = 1_750_000_000_000_000_000
        calm_feat = (0.1, 0.05, 0.1, 0.0, 0.05, 0.2, 0.0, 0.0)

        # 1. Lone puck starts at Umbra grade 'C' (w=1 claim) and settles into HOUSEHOLD_MEMBRANE
        last_res = None
        for step_i in range(1, 20):
            last_res = coaster.step(
                BoundaryObservation(
                    boot_epoch=1,
                    mono_tick=step_i * 1_000_000_000,
                    domain=DomainKind.WIRE,
                    target_id="lan:tablet",
                    features=calm_feat,
                    claimed_ts_ns=t0 + step_i * 1_000_000_000,
                )
            )
        assert last_res is not None
        self.assertEqual(last_res.umbra_verdict.umbra_grade, "C")
        self.assertEqual(last_res.archetype, PuckArchetype.HOUSEHOLD_MEMBRANE)
        self.assertEqual(last_res.wire_action, WireAction.PASS)

        # 2. Graft two witness spores -> Umbra automatically upgrades to grade 'A' quorum!
        for idx in (1, 2):
            tkt = coaster.swarm.mint_spore_ticket(
                current_slot=0,
                allowed_caps=OrganCapability.WITNESS_LEDGER | OrganCapability.SENSE_RF,
                entropy_seed=f"spore-{idx}".encode("utf-8"),
            )
            coaster.graft_spore(
                tkt,
                child_node_id=f"spore-0{idx}",
                child_pubkey_hex=f"{idx:02x}" * 32,
                requested_caps=OrganCapability.WITNESS_LEDGER,
                current_slot=0,
            )

        # 3. Trigger a UV dye-pack burn under 3-witness quorum -> QUARANTINE + D91 verifiable 96B frame!
        dye = coaster.labyrinth.mint_dye_uuid(cell_id=2, slot=0, nonce14=99)
        alert_tick = 25_000_000_000
        alert_ts = t0 + alert_tick
        alert_res = coaster.step(
            BoundaryObservation(
                boot_epoch=1,
                mono_tick=alert_tick,
                domain=DomainKind.WIRE,
                target_id="wan:intruder",
                features=(3.5, 3.0, 3.8, 4.2, 3.1, -2.5, 0.5, 0.1),
                claimed_ts_ns=alert_ts,
                peer_clock_claims_ns={
                    "spore-01": alert_ts + 5_000_000,
                    "spore-02": alert_ts - 8_000_000,
                },
                dye_uuid_seen=dye.uuid_str,
            )
        )
        self.assertEqual(alert_res.umbra_verdict.umbra_grade, "A")
        self.assertEqual(alert_res.wire_action, WireAction.QUARANTINE)
        self.assertEqual(alert_res.plasticity_mode, PlasticityMode.IMMUNIZE_FREEZE)
        self.assertEqual(len(alert_res.mesh_frame_bytes), 96)
        self.assertTrue(coaster.verify_delivery_claim(alert_res.mesh_frame_bytes, slot=0))

        # 4. Touch a retired slot-0 wall port at slot=3 -> ROTATE_WALL / QUARANTINE tripwire fires
        retired_port = coaster.labyrinth.slice_for(slot=0, cell_id=0).port
        wall_tick = 185_000_000_000  # slot 3
        wall_res = coaster.step(
            BoundaryObservation(
                boot_epoch=1,
                mono_tick=wall_tick,
                domain=DomainKind.WIRE,
                target_id="wan:scanner",
                features=calm_feat,
                claimed_ts_ns=t0 + wall_tick,
                dst_port=retired_port,
            )
        )
        self.assertIn(wall_res.wire_action, (WireAction.ROTATE_WALL, WireAction.QUARANTINE))

        # 5. Unplug spore-01 -> transitions to OFFLINE, NEVER DRIFTED
        ok_sev, st_sev = coaster.sever_spore("spore-01")
        self.assertTrue(ok_sev)
        self.assertEqual(st_sev, DQPState.OFFLINE)
        self.assertEqual(coaster.ledger.verify_chain(), len(coaster.ledger.query_evidence()))

    def test_navidson_survey_five_eighths_leap_and_vanished_hallway(self) -> None:
        lab = LabyrinthEngine(master_key=b"house-of-leaves-ash-tree-lane-key")
        self.assertAlmostEqual(NAVIDSON_FIVE_EIGHTHS, 5.0 / 8.0)

        # 1. Coherent exterior clock within 5/8 of 50 ms horizon tolerance -> calm
        calm = lab.navidson_survey(
            mono_delta_ns=10_000_000_000,
            claimed_delta_ns=9_995_000_000,
            tolerance_ns=50_000_000,
        )
        self.assertIsInstance(calm, NavidsonSurvey)
        self.assertFalse(calm.anomaly)
        self.assertLess(calm.five_eighths_ratio, NAVIDSON_FIVE_EIGHTHS)

        # 2. Balked 1-second leap step + 1-hour 11.57 ppm leap-smear -> interior exceeds exterior!
        leap_step = lab.navidson_survey(
            mono_delta_ns=10_000_000_000,
            claimed_delta_ns=9_000_000_000,
            tolerance_ns=50_000_000,
        )
        self.assertTrue(leap_step.anomaly)
        self.assertEqual(leap_step.discrepancy_ns, 1_000_000_000)
        self.assertGreaterEqual(leap_step.five_eighths_ratio, NAVIDSON_FIVE_EIGHTHS)

        smear_1h = lab.navidson_survey(
            mono_delta_ns=3_600_000_000_000,
            claimed_delta_ns=3_599_958_333_333,  # ~41.67 ms 24h-smear drag (> 5/8 of 50 ms)
            tolerance_ns=50_000_000,
        )
        self.assertTrue(smear_1h.anomaly)
        self.assertGreater(smear_1h.ppm_skew, 11.0)

        # 3. Vanished hallway: zero clock skew, but probe knocks on retired slot-0 doorway at slot 3
        old_door = lab.slice_for(slot=0, cell_id=0).port
        hallway = lab.navidson_survey(
            mono_delta_ns=1_000_000_000,
            claimed_delta_ns=1_000_000_000,
            tolerance_ns=50_000_000,
            current_slot=3,
            cell_id=0,
            dst_port=old_door,
        )
        self.assertTrue(hallway.vanished_hallway)
        self.assertTrue(hallway.anomaly)

    def test_umbra_sovereign_clock_zero_ntp_lorenz_4plus1_and_cluster_majority(self) -> None:
        from organism.umbra import UmbraSovereignClock, assert_umbra_machine_id

        # 1. Hard fence: NTP, GPS, GNSS, and PTP sources are unconditionally rejected
        for forbidden in ("ntp:pool.ntp.org", "gps0", "gnss-roof", "ptp-grandmaster", "0.au.ntp.org"):
            with self.assertRaises(ValueError):
                assert_umbra_machine_id(forbidden)

        peer_ids = tuple(f"efuse-spore-{i:02d}" for i in range(1, 7))
        clk = UmbraSovereignClock(
            local_machine_id="ecp5-cell-01",
            master_key=b"umbra-sovereign-zero-ntp-key-001",
            known_machine_ids=peer_ids,
        )
        # 4 active Lorenz micro-instances + 1 unloaded negative control = 5 odd internal IDs
        self.assertEqual(len(clk.active_internal_ids), 4)
        self.assertEqual(clk.control_internal_id, "ecp5-cell-01:ctrl")
        self.assertEqual(len(clk.internal_ids), 5)

        # 2. Cold-boot Lorenz spin finishes well under 1000 ms with bit-exact convergence
        report = clk.bootstrap_lorenz()
        self.assertLess(report.total_elapsed_ns, 1_000_000_000)
        self.assertLess(report.active_spread_ns, 1_000_000_000)
        self.assertGreaterEqual(report.mean_lorenz_span_ns, report.control_span_ns)

        # 3. Minority rebooted siblings (3 < 5 internal) do NOT drag our running clock AND are NOT excluded
        v_hold = clk.resolve_time(
            {
                "efuse-spore-01": 12_000_000,
                "efuse-spore-02": 14_000_000,
                "efuse-spore-03": 15_000_000,
                "unregistered-stranger-99": 12_000_000,
            },
            local_override_ns=500_000_000_000,
        )
        self.assertEqual(v_hold.source, "internal_lorenz_quorum")
        self.assertEqual(v_hold.authoritative_ns, 500_000_000_000)
        self.assertEqual(v_hold.ignored_unknown_ids, ("unregistered-stranger-99",))
        self.assertIn("efuse-spore-01", clk.known_machine_ids)

        # 4. Larger cluster majority (6 known machine_ids > 5 internal) within 1000 ms wins cleanly by average
        cluster_samples = {
            "efuse-spore-01": 900_000_100_000,
            "efuse-spore-02": 900_000_200_000,
            "efuse-spore-03": 900_000_300_000,
            "efuse-spore-04": 900_000_400_000,
            "efuse-spore-05": 900_000_500_000,
            "efuse-spore-06": 900_000_900_000,
        }
        v_maj = clk.resolve_time(cluster_samples, local_override_ns=10_000_000)
        expected_avg = sum(cluster_samples.values()) // len(cluster_samples)
        self.assertEqual(v_maj.source, "umbra_cluster_majority")
        self.assertEqual(v_maj.authoritative_ns, expected_avg)
        self.assertEqual(len(v_maj.agreeing_machine_ids), 6)
        self.assertLessEqual(v_maj.cluster_spread_ns, 1_000_000_000)

    def test_coaster_v02_spi_codec_and_zero_ntp_step(self) -> None:
        from organism.coaster import CoasterSPITelemetry, SPI_CMD_NAVIDSON_SURVEY, pack_coaster_spi_cmd

        # 1. Verify exact 64-bit v0.2 MISO words from coaster_v02_top simulation (status=0xb8 -> 0xbd)
        calm_word = (0xB8 << 56) | (2 << 48) | (37612 << 32) | (0 << 24) | (0 << 16) | 0x3E9D
        calm = CoasterSPITelemetry.unpack(calm_word)
        self.assertEqual(calm.version_nibble, 0xB)
        self.assertTrue(calm.wire_armed)
        self.assertFalse(calm.quarantine_lock)
        self.assertFalse(calm.algedonic_latched)
        self.assertEqual(calm.epoch_lsb, 2)
        self.assertEqual(calm.active_port, 37612)
        self.assertEqual(calm.spike_count, 0)

        locked_word = (0xBD << 56) | (2 << 48) | (37612 << 32) | (0 << 24) | (3 << 16) | 0x41F0
        locked = CoasterSPITelemetry.unpack(locked_word)
        self.assertTrue(locked.quarantine_lock)
        self.assertTrue(locked.algedonic_latched)
        self.assertEqual(locked.spike_count, 3)

        mosi = pack_coaster_spi_cmd(SPI_CMD_NAVIDSON_SURVEY, 16_000)
        self.assertEqual(len(mosi), 8)
        self.assertEqual(mosi[0], 0x05)

        # 2. CoasterOrgan.step with claimed_ts_ns=None self-anchors via 4+1 Lorenz clock (zero NTP)
        coaster = CoasterOrgan(node_id="coaster-v02-local", node_secret=b"v02-sovereign-coaster-secret")
        res = coaster.step(
            BoundaryObservation(
                boot_epoch=1,
                mono_tick=100,
                domain=DomainKind.WIRE,
                target_id="192.0.2.55",
                features=(0.1, 0.1, 0.1, 0.0, 0.1, 0.1, 0.0, 0.0),
                claimed_ts_ns=None,
            )
        )
        self.assertTrue(res.umbra_verdict.accepted)
        self.assertIsNotNone(res.umbra_verdict.accepted_ts_ns)
        self.assertGreater(res.umbra_verdict.accepted_ts_ns or 0, 0)


if __name__ == "__main__":
    unittest.main()
