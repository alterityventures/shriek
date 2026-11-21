"""Inline Coaster Puck Runtime (`organism/coaster.py`).

Wires the entire Shriek v2 cybernetic spine into a single addable, transferable,
evolutionary inline network-to-user organ (`WAN <-> Coaster <-> Users`):

    sense(observed) -> model(VAE + Umbra + Repertoire)
                    -> refine(Surprisal / Grounding / Endocrine / Specialization)
                    -> safety_gate(Cooldown + Coerced-Entrainment + LLM Lockout)
                    -> act(WireAction + 96B MeshFrame + D91 Evidence Ref)
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import Mapping, Sequence

from .config import OrganismConfig
from .endocrine import EndocrineSystem, TissueSetpoints
from .evolution import (
    AutonomicSafetyGate,
    EvolutionaryRepertoire,
    ExosomeSeedPack,
    PuckArchetype,
    SafetyGateDecision,
    StemSpecialization,
    TwoCourtsVerdict,
    WireAction,
)
from .exosome import Exosome
from .germline import GermlineLedger
from .labyrinth import LabyrinthEngine
from .manifold import ManifoldEngine, PlasticityMode, SurprisalVerdict
from .mesh import DomainKind, FrameKind, MeshFrame
from .spore import KinshipEdge, OrganCapability, SporeSwarm, SporeTicket
from .umbra import DQPState, SovereignTimeVerdict, UmbraEngine, UmbraSovereignClock, WTPVerdict


SPI_CMD_NOP: int = 0x00
SPI_CMD_CLEAR_IRQ: int = 0x01
SPI_CMD_QUARANTINE_ON: int = 0x02
SPI_CMD_QUARANTINE_OFF: int = 0x03
SPI_CMD_FORCE_ROTATE: int = 0x04
SPI_CMD_NAVIDSON_SURVEY: int = 0x05


@dataclass(frozen=True)
class CoasterSPITelemetry:
    """Decoded 64-bit MISO word from `coaster_v01_top` (0xA) or `coaster_v02_top` (0xB)."""

    version_nibble: int
    wire_armed: bool
    quarantine_lock: bool
    navidson_latched: bool
    algedonic_latched: bool
    pass_grace: bool
    epoch_lsb: int
    active_port: int
    navidson_count: int
    spike_count: int
    mono_tick_lsb: int

    @classmethod
    def unpack(cls, raw: bytes | int) -> CoasterSPITelemetry:
        word = struct.unpack(">Q", raw)[0] if isinstance(raw, (bytes, bytearray)) else int(raw)
        magic = (word >> 60) & 0xF
        if magic not in (0xA, 0xB):
            raise ValueError(f"Invalid Coaster SPI magic nibble 0x{magic:x}; expected 0xA or 0xB")
        flags = (word >> 56) & 0xF
        epoch_lsb = (word >> 48) & 0xFF
        active_port = (word >> 32) & 0xFFFF
        if magic == 0xB:
            nav_cnt = (word >> 24) & 0xFF
            spk_cnt = (word >> 16) & 0xFF
            algedonic = bool(flags & 0x1)
            grace = False
        else:
            nav_cnt = (word >> 16) & 0xFFFF
            spk_cnt = 0
            algedonic = False
            grace = bool(flags & 0x1)
        return cls(
            version_nibble=magic,
            wire_armed=bool(flags & 0x8),
            quarantine_lock=bool(flags & 0x4),
            navidson_latched=bool(flags & 0x2),
            algedonic_latched=algedonic,
            pass_grace=grace,
            epoch_lsb=epoch_lsb,
            active_port=active_port,
            navidson_count=nav_cnt,
            spike_count=spk_cnt,
            mono_tick_lsb=word & 0xFFFF,
        )


def pack_coaster_spi_cmd(opcode: int, arg: int = 0) -> bytes:
    """Pack an 8-bit opcode + 56-bit argument into an MSB-first 8-byte MOSI frame."""
    if not (0 <= opcode <= 0xFF):
        raise ValueError("SPI opcode must fit in 8 bits")
    if not (0 <= arg < (1 << 56)):
        raise ValueError("SPI argument must fit in 56 bits")
    word = ((opcode & 0xFF) << 56) | (arg & ((1 << 56) - 1))
    return struct.pack(">Q", word)


@dataclass(frozen=True)
class BoundaryObservation:
    boot_epoch: int
    mono_tick: int
    domain: DomainKind
    target_id: str
    features: tuple[float, ...]              # 8D boundary window
    claimed_ts_ns: int | None = None
    peer_clock_claims_ns: Mapping[str, int | None] | None = None
    dst_port: int | None = None
    cell_id: int = 0
    dye_uuid_seen: str | None = None
    action_class: str = "wire.flow"
    solar_charge_ratio: float = 0.85


@dataclass(frozen=True)
class CoasterCycleResult:
    wire_action: WireAction
    safety_decision: SafetyGateDecision
    plasticity_mode: PlasticityMode
    archetype: PuckArchetype
    umbra_verdict: WTPVerdict
    two_courts: TwoCourtsVerdict
    setpoints: TissueSetpoints
    surprisal: SurprisalVerdict
    mesh_frame_bytes: bytes
    evidence_event_hash: str | None


class CoasterOrgan:
    """Self-contained inline hardware/software organ sitting between network and users."""

    def __init__(
        self,
        *,
        node_id: str,
        node_secret: bytes,
        db_path: str = ":memory:",
        capabilities: OrganCapability = (
            OrganCapability.GATE_WIRE
            | OrganCapability.WITNESS_LEDGER
            | OrganCapability.MANIFOLD_SCORER
            | OrganCapability.EXOSOME_PEER
        ),
        config: OrganismConfig | None = None,
        seed: int = 1337,
    ) -> None:
        if len(node_secret) < 16:
            raise ValueError("node_secret must be >= 16 bytes")
        self.node_id = node_id
        self._secret = node_secret
        self.node_id8 = hashlib.blake2s(node_id.encode("utf-8"), digest_size=8).digest()
        self.config = config or OrganismConfig()

        self.ledger = GermlineLedger(db_path=db_path, config=self.config)
        self.swarm = SporeSwarm(
            node_id=node_id,
            node_secret=node_secret,
            capabilities=capabilities,
            config=self.config,
        )
        self.umbra = UmbraEngine(local_node_id=node_id, config=self.config)
        self.sovereign_clock = UmbraSovereignClock(
            local_machine_id=node_id,
            master_key=node_secret,
            config=self.config,
        )
        self.manifold = ManifoldEngine(config=self.config, seed=seed)
        self.endocrine = EndocrineSystem(config=self.config)
        self.labyrinth = LabyrinthEngine(master_key=node_secret, config=self.config)
        self.repertoire = EvolutionaryRepertoire(config=self.config)
        self.specialization = StemSpecialization()
        self.safety_gate = AutonomicSafetyGate(config=self.config)

        self._clean_latent_history: list[tuple[float, ...]] = []
        self._clean_feature_history: list[tuple[float, ...]] = []

    def graft_spore(
        self,
        ticket: SporeTicket,
        *,
        child_node_id: str,
        child_pubkey_hex: str,
        requested_caps: OrganCapability,
        current_slot: int,
    ) -> KinshipEdge:
        """Graft a new sensor/puck spore and immediately add it to the Umbra witness set."""
        edge = self.swarm.accept_graft(
            ticket,
            child_node_id=child_node_id,
            child_pubkey_hex=child_pubkey_hex,
            requested_caps=requested_caps,
            current_slot=current_slot,
        )
        self.umbra.register_peer(child_node_id)
        self.sovereign_clock.register_machine_id(child_node_id)
        return edge

    def sever_spore(self, peer_node_id: str) -> tuple[bool, DQPState]:
        """Unilaterally sever a kinship edge; peer transitions toward OFFLINE, never DRIFTED."""
        ok = self.swarm.sever_edge(peer_node_id)
        st = DQPState.OFFLINE
        for _ in range(self.config.dqp_offline_absent):
            st = self.umbra.mark_peer_absent(peer_node_id)
        return ok, st

    def step(self, obs: BoundaryObservation) -> CoasterCycleResult:
        """Execute one full `sense -> model -> refine -> safety_gate -> act` cycle."""
        slot = obs.mono_tick // max(1, self.config.epoch_duration_ticks)

        # 1. Umbra multi-source clock fusion & zero-NTP sovereign fallback
        local_claim_ns = obs.claimed_ts_ns
        if local_claim_ns is None:
            peer_valid = {
                k: int(v)
                for k, v in (obs.peer_clock_claims_ns or {}).items()
                if v is not None and int(v) > 0
            }
            sov: SovereignTimeVerdict = self.sovereign_clock.resolve_time(peer_valid)
            local_claim_ns = sov.authoritative_ns

        claims: dict[str, int | None] = {self.node_id: local_claim_ns}
        if obs.peer_clock_claims_ns:
            for pid, pclaim in obs.peer_clock_claims_ns.items():
                claims[pid] = pclaim
        _, umbra_verdict, dqp_states = self.umbra.evaluate_claims(claims)
        any_drifted = any(s == DQPState.DRIFTED for s in dqp_states.values())

        # 2. Labyrinth perimeter & UV dye-pack witness checks (World-Court Lambda_x)
        retired_wall_hit = False
        if obs.dst_port is not None:
            w_cls = self.labyrinth.classify_wall_touch(
                current_slot=int(slot),
                cell_id=obs.cell_id,
                dst_port=obs.dst_port,
            )
            retired_wall_hit = w_cls == "tripwire_retired_wall"

        dye_burned = False
        if obs.dye_uuid_seen is not None:
            dye_burned = self.labyrinth.verify_dye_uuid(obs.dye_uuid_seen) is not None

        # 3. Expected-presence survival silence scoring
        silence_z = self.manifold.silence.silence_z_score(obs.mono_tick)
        self.manifold.silence.record_event(obs.action_class, obs.mono_tick)

        # 4. Predictive-Coding Manifold (`MicroVAE` + `BoundaryWACGAN` + Grounding)
        world_hostile = retired_wall_hit or dye_burned or any_drifted
        surprisal = self.manifold.observe_window(
            obs.features,
            provenance="observed",
            hostile_corroboration=world_hostile,
            plasticity_allowed=True,
        )

        # Check active Exosome antibody repertoire against current 16D latent representation
        ab_hits = self.repertoire.match_and_mature(
            surprisal.latent_mu, world_corroborated=world_hostile
        )
        world_corroborated = world_hostile or (len(ab_hits) > 0)

        # 5. Compute 5-axis z-score vector (scaled by somatic specialization gain)
        gain = self.specialization.sensitivity_gain()
        temporal_z = (4.0 if (not umbra_verdict.accepted or any_drifted) else abs(obs.features[7])) * gain
        behavioral_z = min(10.0, surprisal.surprisal_nelbo * 2.5 * gain)
        relational_z = (4.5 if (retired_wall_hit or dye_burned) else abs(obs.features[3])) * gain
        fab_z = max(surprisal.fabrication_z, 4.2 if ab_hits else 0.0)
        axes_z = (
            round(temporal_z, 4),
            round(behavioral_z, 4),
            round(relational_z, 4),
            round(silence_z, 4),
            round(fab_z, 4),
        )

        # 6. Endocrine homeostasis & Somatic stem-puck specialization
        novelty_norm = min(1.0, surprisal.predictive_gain_l * 4.0)
        setpoints = self.endocrine.step(
            axes_z=axes_z,
            solar_charge_ratio=obs.solar_charge_ratio,
            novelty_score=novelty_norm,
        )
        active_witnesses = len(self.swarm.active_organs(OrganCapability.WITNESS_LEDGER))
        archetype = self.specialization.update(
            surprisal_nelbo=surprisal.surprisal_nelbo,
            perimeter_hit=(retired_wall_hit or dye_burned),
            is_rf_domain=(obs.domain == DomainKind.RF),
            active_witness_peers=active_witnesses,
        )

        # Record clean baseline history when calm & uncorroborated; rehearse WACGAN on solar surplus
        if surprisal.plasticity_mode in (PlasticityMode.HABITUATE, PlasticityMode.ADAPT_SOMA) and not setpoints.convergence_alert:
            self._clean_latent_history.append(surprisal.latent_mu)
            self._clean_feature_history.append(obs.features)
            if len(self._clean_latent_history) > 64:
                self._clean_latent_history = self._clean_latent_history[-64:]
                self._clean_feature_history = self._clean_feature_history[-64:]
            if setpoints.retrain_permitted and len(self._clean_feature_history) >= 8 and (obs.mono_tick % 5 == 0):
                self.manifold.wacgan.train_rehearsal_round(
                    self._clean_feature_history[-8:], self.manifold.vae.clean_mean
                )

        # If hostile surprisal fired, mint a local Exosome antibody (never normalizing the baseline!)
        if surprisal.plasticity_mode == PlasticityMode.IMMUNIZE_FREEZE and not ab_hits:
            local_exo = Exosome.sign_new(
                peer_key=self._secret,
                sender_id=self.node_id,
                epoch_slot=int(slot),
                kind="anomaly_centroid",
                centroid=surprisal.latent_mu,
                match_radius=self.config.default_match_radius,
            )
            self.repertoire.integrate_exosome(
                local_exo,
                peer_key=self._secret,
                clean_self_windows=self._clean_latent_history,
                corroborated=True,
            )

        # 7. Two-Courts Verdict & Policy Action Proposal
        two_courts = TwoCourtsVerdict.classify(
            tau_ticks=0,
            court_a_self=1 if setpoints.convergence_alert else 0,
            court_x_world=1 if world_corroborated else 0,
            channel=obs.domain.name.lower(),
        )

        if dye_burned or (setpoints.convergence_alert and world_corroborated):
            proposed = WireAction.QUARANTINE
        elif retired_wall_hit:
            proposed = WireAction.ROTATE_WALL
        elif setpoints.convergence_alert:
            proposed = WireAction.THROTTLE
        else:
            proposed = WireAction.PASS

        safety = self.safety_gate.apply(
            proposed=proposed,
            target_id=obs.target_id,
            mono_tick=obs.mono_tick,
            cortisol=self.endocrine.state.cortisol,
            convergence_alert=setpoints.convergence_alert,
        )

        # 8. Predictive-Coding Storage Discipline + D91 Evidence Anchoring:
        # Routine habituated windows do NOT bloat the Germline ledger; genuine surprisal,
        # convergence, or world-corroborated events seal full `observed` custody rows.
        ev_hash: str | None = None
        ev_ref = b"\x00" * 32
        if safety.action != WireAction.PASS or surprisal.plasticity_mode != PlasticityMode.HABITUATE:
            ev = self.ledger.append(
                boot_epoch=obs.boot_epoch,
                mono_tick=obs.mono_tick,
                actor=self.node_id,
                action=f"{obs.action_class}:{safety.action.name.lower()}",
                target=obs.target_id,
                domain=obs.domain.name.lower(),
                provenance="observed",
                claimed_ts_ns=umbra_verdict.accepted_ts_ns or obs.claimed_ts_ns,
                umbra_grade=umbra_verdict.umbra_grade,
                peer_anchor_hash=self.umbra.cht.tip_hash(),
                payload={
                    "archetype": archetype.value,
                    "axes_z": list(axes_z),
                    "plasticity": surprisal.plasticity_mode.value,
                    "wire_action": safety.action.name,
                },
            )
            ev_hash = ev.event_hash
            ev_ref = bytes.fromhex(ev.event_hash)
            self.umbra.cht.commit_entry(
                leader_id=self.node_id,
                payload_digest=ev.event_hash,
                audit_ts_claim_ns=obs.claimed_ts_ns,
            )

        # 9. Emit exact 96-byte binary MeshFrame carrying the live MicroVAE 16xint8 sketch
        fkind = (
            FrameKind.DYE_BURN
            if dye_burned
            else (FrameKind.CONVERGENCE if setpoints.convergence_alert else FrameKind.OBSERVATION)
        )
        flags = (
            (0x01 if safety.action == WireAction.QUARANTINE else 0)
            | (0x02 if not umbra_verdict.accepted else 0)
            | (0x04 if setpoints.deep_sleep_perch else 0)
        )
        epoch_key = self.labyrinth.epoch_key(int(slot))
        frame = MeshFrame(
            frame_kind=fkind,
            domain=obs.domain,
            flags=flags,
            node_id=self.node_id8,
            boot_epoch=obs.boot_epoch,
            mono_tick=obs.mono_tick,
            axes_z=axes_z,
            latent_sketch=surprisal.latent_sketch_i8,
            evidence_ref=ev_ref,
        )
        wire96 = frame.pack(epoch_key)

        return CoasterCycleResult(
            wire_action=safety.action,
            safety_decision=safety,
            plasticity_mode=surprisal.plasticity_mode,
            archetype=archetype,
            umbra_verdict=umbra_verdict,
            two_courts=two_courts,
            setpoints=setpoints,
            surprisal=surprisal,
            mesh_frame_bytes=wire96,
            evidence_event_hash=ev_hash,
        )

    def verify_delivery_claim(self, frame_bytes: bytes, slot: int) -> bool:
        """Agentworld D91 delivery-lane law: verify frame's `evidence_ref` exists in observed ledger."""
        epoch_key = self.labyrinth.epoch_key(slot)
        decoded = MeshFrame.unpack(frame_bytes, epoch_key)
        if decoded.evidence_ref == b"\x00" * 32:
            return False
        target_hex = decoded.evidence_ref.hex()
        observed_rows = self.ledger.query_evidence(limit=10_000)
        return any(r.event_hash == target_hex and r.provenance == "observed" for r in observed_rows)

    def bud_seed_pack(self, transfer_key: bytes, current_slot: int) -> ExosomeSeedPack:
        """Export a zero-PII transferable immunity + manifold seed for a new or relocated puck."""
        return self.repertoire.export_seed_pack(
            transfer_key=transfer_key,
            origin_archetype=self.specialization.archetype,
            epoch_slot=current_slot,
            manifold_prior=self.manifold.vae.export_prior_summary(),
        )

    def graft_seed_pack(self, pack: ExosomeSeedPack, transfer_key: bytes) -> tuple[int, int]:
        """Bootstrap a puck from a peer's ExosomeSeedPack without bypassing local ThymusGate."""
        accepted, rejected = self.repertoire.import_seed_pack(
            pack,
            transfer_key=transfer_key,
            clean_self_windows=self._clean_latent_history,
        )
        self.manifold.vae.import_prior_summary(pack.manifold_prior)
        return accepted, rejected
