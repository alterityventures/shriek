"""TIC Evolutionary Exosomes, Stem-Puck Specialization & Autonomic SafetyGate (`organism/evolution.py`).

Unifies three adaptive mechanisms from the Agentworld + TIC Exosoma lineage:
  1. `TwoCourtsVerdict` (`tau`, `Lambda_a`, `Lambda_x`): Decomposes anomalies
     into detection latency, self-court (thymic compatibility with local life),
     and world-court (independent witness/labyrinth/dye corroboration), flagging
     opposite-sign composite channel flips before acting.
  2. `EvolutionaryRepertoire` & `ExosomeSeedPack`: Clonal affinity maturation on
     real catches, Still's Nostalgia Bound (`T - l >= 0`) apoptotic pruning of
     stale antibodies, and zero-PII transferable Seed Packs (`shriek-seed://v2/`)
     for gifting or relocating pucks without cold-start blindness.
  3. `StemSpecialization` & `AutonomicSafetyGate`: Identical blank stem pucks
     differentiate into household membranes, perimeter sentinels, canopy scouts,
     or witness anchors purely from local feedback, guarded by a deterministic
     post-policy `AutonomicSafetyGate` (cooldowns, coerced-entrainment defense,
     and strict LLM lockout during acute dysregulation).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Any, Sequence

from .config import OrganismConfig
from .exosome import Exosome, ThymusGate


class PuckArchetype(str, Enum):
    STEM = "stem"
    HOUSEHOLD_MEMBRANE = "household_membrane"
    PERIMETER_SENTINEL = "perimeter_sentinel"
    CANOPY_SCOUT = "canopy_scout"
    WITNESS_ANCHOR = "witness_anchor"


class WireAction(IntEnum):
    PASS = 0
    THROTTLE = 1
    ROTATE_WALL = 2
    QUARANTINE = 3


@dataclass(frozen=True)
class TwoCourtsVerdict:
    tau_ticks: int
    court_a_self: int               # -1=autoimmune hit, 0=neutral, +1=orthogonal to clean self
    court_x_world: int              # +1=world corroborated, 0=uncorroborated, -1=contradicted
    channel: str
    is_composite_sign_flip: bool

    @classmethod
    def classify(
        cls,
        *,
        tau_ticks: int,
        court_a_self: int,
        court_x_world: int,
        channel: str = "wire+umbra",
    ) -> TwoCourtsVerdict:
        ca = -1 if court_a_self < 0 else (1 if court_a_self > 0 else 0)
        cx = -1 if court_x_world < 0 else (1 if court_x_world > 0 else 0)
        return cls(
            tau_ticks=max(0, int(tau_ticks)),
            court_a_self=ca,
            court_x_world=cx,
            channel=channel,
            is_composite_sign_flip=(ca * cx < 0),
        )


@dataclass
class ActiveAntibody:
    exosome: Exosome
    predictive_info_l: float
    metabolic_cost_t: float = 0.0
    catches: int = 0
    corroborated: bool = False

    @property
    def net_surplus(self) -> float:
        return round(self.predictive_info_l - self.metabolic_cost_t, 6)


@dataclass(frozen=True)
class ExosomeSeedPack:
    """Transferable zero-PII immunity + manifold prior bundle (`shriek-seed://v2/...`)."""

    origin_archetype: str
    epoch_slot: int
    antibodies: tuple[dict[str, Any], ...]
    manifold_prior: dict[str, list[float]]
    mac_hex: str

    def to_compact_uri(self) -> str:
        raw = json.dumps(
            {
                "a": self.origin_archetype,
                "b": list(self.antibodies),
                "e": self.epoch_slot,
                "m": self.mac_hex,
                "p": self.manifold_prior,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        b64 = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        return f"shriek-seed://v2/{b64}"

    @classmethod
    def from_compact_uri(cls, uri: str) -> ExosomeSeedPack:
        prefix = "shriek-seed://v2/"
        if not uri.startswith(prefix):
            raise ValueError("Unsupported seed URI scheme")
        b64 = uri[len(prefix) :]
        pad = "=" * ((4 - len(b64) % 4) % 4)
        obj = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
        return cls(
            origin_archetype=str(obj["a"]),
            epoch_slot=int(obj["e"]),
            antibodies=tuple(obj["b"]),
            manifold_prior=dict(obj["p"]),
            mac_hex=str(obj["m"]),
        )


class EvolutionaryRepertoire:
    """Clonal selection + TIC Nostalgia-bounded immune memory built atop ThymusGate."""

    def __init__(self, config: OrganismConfig | None = None) -> None:
        self.config = config or OrganismConfig()
        self.thymus = ThymusGate(self.config)
        self.antibodies: list[ActiveAntibody] = []
        self.pruned_apoptosis_count: int = 0

    def integrate_exosome(
        self,
        exosome: Exosome,
        *,
        peer_key: bytes,
        clean_self_windows: Sequence[Sequence[float]],
        corroborated: bool = False,
    ) -> tuple[bool, str, TwoCourtsVerdict]:
        """Run thymic self-court + integrate into metabolically tracked repertoire."""
        prev_len = len(self.thymus.repertoire)
        ok, reason = self.thymus.evaluate_and_integrate(
            exosome, peer_key=peer_key, clean_self_windows=clean_self_windows
        )
        if not ok:
            ca = -1 if "autoimmune" in reason else 0
            verdict = TwoCourtsVerdict.classify(
                tau_ticks=0,
                court_a_self=ca,
                court_x_world=1 if corroborated else 0,
                channel="exosome_thymus",
            )
            return False, reason, verdict

        if exosome.kind == "anomaly_centroid" and len(self.thymus.repertoire) > prev_len:
            sanitized = self.thymus.repertoire[-1]
            init_l = self.config.exosome_confirm_credit * (1.0 if corroborated else 0.5)
            self.antibodies.append(
                ActiveAntibody(
                    exosome=sanitized,
                    predictive_info_l=init_l,
                    metabolic_cost_t=0.0,
                    catches=0,
                    corroborated=corroborated,
                )
            )
            self._enforce_capacity()

        verdict = TwoCourtsVerdict.classify(
            tau_ticks=0,
            court_a_self=1,
            court_x_world=1 if corroborated else 0,
            channel="exosome_thymus",
        )
        return True, reason, verdict

    def match_and_mature(self, latent_vec: Sequence[float], *, world_corroborated: bool = False) -> list[ActiveAntibody]:
        """Check latent vector against active repertoire; reward predictive catches (`+l`)."""
        matched: list[ActiveAntibody] = []
        for ab in self.antibodies:
            c = ab.exosome.centroid
            if len(c) != len(latent_vec):
                continue
            dist = math.sqrt(sum((a - b) ** 2 for a, b in zip(c, latent_vec)))
            if dist <= ab.exosome.match_radius:
                ab.catches += 1
                gain = self.config.exosome_confirm_credit * (1.0 if world_corroborated else 0.35)
                ab.predictive_info_l += gain
                if world_corroborated:
                    ab.corroborated = True
                matched.append(ab)
        return matched

    def step_metabolism(self) -> int:
        """Apply Still's Nostalgia Bound (`T - l >= 0` violation -> apoptosis)."""
        rent = self.config.nostalgia_rent_per_epoch
        survivors: list[ActiveAntibody] = []
        pruned = 0
        for ab in self.antibodies:
            ab.metabolic_cost_t += rent
            if ab.net_surplus >= 0.0:
                survivors.append(ab)
            else:
                pruned += 1
        self.antibodies = survivors
        self.thymus.repertoire = [ab.exosome for ab in survivors]
        self.pruned_apoptosis_count += pruned
        return pruned

    def _enforce_capacity(self) -> None:
        cap = self.config.max_active_repertoire
        if len(self.antibodies) > cap:
            self.antibodies.sort(key=lambda a: a.net_surplus, reverse=True)
            dropped = len(self.antibodies) - cap
            self.antibodies = self.antibodies[:cap]
            self.thymus.repertoire = [ab.exosome for ab in self.antibodies]
            self.pruned_apoptosis_count += dropped

    def export_seed_pack(
        self,
        *,
        transfer_key: bytes,
        origin_archetype: PuckArchetype,
        epoch_slot: int,
        manifold_prior: dict[str, list[float]],
    ) -> ExosomeSeedPack:
        """Bud a sanitized zero-PII seed pack containing only net-positive antibodies + priors."""
        vetted = [
            {
                "centroid": list(ab.exosome.centroid),
                "indicator_digest": ab.exosome.indicator_digest,
                "kind": ab.exosome.kind,
                "match_radius": ab.exosome.match_radius,
                "sender_id": ab.exosome.sender_id,
            }
            for ab in self.antibodies
            if ab.net_surplus >= 0.0
        ]
        body = json.dumps(
            {
                "a": origin_archetype.value,
                "b": vetted,
                "e": epoch_slot,
                "p": manifold_prior,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        mac = hashlib.blake2s(body, key=transfer_key[:32], digest_size=16, person=b"SHK-SEED").hexdigest()
        return ExosomeSeedPack(
            origin_archetype=origin_archetype.value,
            epoch_slot=epoch_slot,
            antibodies=tuple(vetted),
            manifold_prior=manifold_prior,
            mac_hex=mac,
        )

    def import_seed_pack(
        self,
        pack: ExosomeSeedPack,
        *,
        transfer_key: bytes,
        clean_self_windows: Sequence[Sequence[float]],
    ) -> tuple[int, int]:
        """Verify seed MAC and filter every inherited antibody through local thymic selection."""
        body = json.dumps(
            {
                "a": pack.origin_archetype,
                "b": list(pack.antibodies),
                "e": pack.epoch_slot,
                "p": pack.manifold_prior,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        expected = hashlib.blake2s(body, key=transfer_key[:32], digest_size=16, person=b"SHK-SEED").hexdigest()
        if not hmac.compare_digest(pack.mac_hex, expected):
            raise ValueError("ExosomeSeedPack MAC verification failed")

        accepted = 0
        rejected = 0
        for item in pack.antibodies:
            exo = Exosome.sign_new(
                peer_key=transfer_key,
                sender_id=str(item["sender_id"]),
                epoch_slot=pack.epoch_slot,
                kind=str(item["kind"]),
                centroid=item["centroid"],
                match_radius=float(item["match_radius"]),
                indicator_digest=str(item.get("indicator_digest", "")),
            )
            ok, _, _ = self.integrate_exosome(
                exo,
                peer_key=transfer_key,
                clean_self_windows=clean_self_windows,
                corroborated=True,
            )
            if ok:
                accepted += 1
            else:
                rejected += 1
        return accepted, rejected


class StemSpecialization:
    """Feedback-driven somatic differentiation from identical blank stem pucks."""

    def __init__(self) -> None:
        self.archetype: PuckArchetype = PuckArchetype.STEM
        self.steps: int = 0
        self.ewma_surprisal: float = 0.25
        self.ewma_perimeter_hits: float = 0.0
        self.ewma_rf_ratio: float = 0.0
        self.ewma_witness_peers: float = 0.0

    def update(
        self,
        *,
        surprisal_nelbo: float,
        perimeter_hit: bool,
        is_rf_domain: bool,
        active_witness_peers: int,
    ) -> PuckArchetype:
        alpha = 0.15
        self.steps += 1
        self.ewma_surprisal = (1.0 - alpha) * self.ewma_surprisal + alpha * surprisal_nelbo
        self.ewma_perimeter_hits = (1.0 - alpha) * self.ewma_perimeter_hits + alpha * (1.0 if perimeter_hit else 0.0)
        self.ewma_rf_ratio = (1.0 - alpha) * self.ewma_rf_ratio + alpha * (1.0 if is_rf_domain else 0.0)
        self.ewma_witness_peers = (1.0 - alpha) * self.ewma_witness_peers + alpha * float(active_witness_peers)

        if self.steps < 6:
            self.archetype = PuckArchetype.STEM
        elif self.ewma_rf_ratio >= 0.70:
            self.archetype = PuckArchetype.CANOPY_SCOUT
        elif self.ewma_perimeter_hits >= 0.25:
            self.archetype = PuckArchetype.PERIMETER_SENTINEL
        elif self.ewma_witness_peers >= 1.8 and self.ewma_surprisal <= 0.35:
            self.archetype = PuckArchetype.WITNESS_ANCHOR
        elif self.ewma_surprisal <= 0.30 and self.ewma_perimeter_hits < 0.10:
            self.archetype = PuckArchetype.HOUSEHOLD_MEMBRANE
        return self.archetype

    def sensitivity_gain(self) -> float:
        """Archetype-specific sensitivity multiplier (tight household membrane vs noisy lab)."""
        if self.archetype == PuckArchetype.HOUSEHOLD_MEMBRANE:
            return 1.25
        if self.archetype == PuckArchetype.PERIMETER_SENTINEL:
            return 1.15
        if self.archetype == PuckArchetype.CANOPY_SCOUT:
            return 0.90
        return 1.0


@dataclass(frozen=True)
class SafetyGateDecision:
    action: WireAction
    downgraded_reason: str | None
    semantic_worker_allowed: bool
    coerced_entrainment_detected: bool


def detect_coerced_entrainment(trigger_ticks: Sequence[int], threshold: float = 0.92) -> bool:
    """Detect synthetic lockstep external pacing trying to herd/oscillate puck reflexes."""
    if len(trigger_ticks) < 4:
        return False
    intervals = [trigger_ticks[i] - trigger_ticks[i - 1] for i in range(1, len(trigger_ticks))]
    if any(dt <= 0 for dt in intervals):
        return False
    mean_dt = sum(intervals) / len(intervals)
    if mean_dt <= 0.0:
        return False
    variance = sum((dt - mean_dt) ** 2 for dt in intervals) / len(intervals)
    cv = math.sqrt(variance) / mean_dt
    regularity = 1.0 / (1.0 + cv * 10.0)
    return regularity >= threshold


class AutonomicSafetyGate:
    """Deterministic post-policy gate enforcing cooldowns, anti-herding, and LLM lockout."""

    def __init__(self, config: OrganismConfig | None = None) -> None:
        self.config = config or OrganismConfig()
        self._halted: bool = False
        self._last_action: dict[str, tuple[int, WireAction]] = {}
        self._external_trigger_ticks: list[int] = []
        self.audit_log: list[dict[str, Any]] = []

    def halt(self) -> None:
        self._halted = True

    def resume(self) -> None:
        self._halted = False

    def apply(
        self,
        *,
        proposed: WireAction,
        target_id: str,
        mono_tick: int,
        cortisol: float,
        convergence_alert: bool,
    ) -> SafetyGateDecision:
        # Never call semantic/LLM workers during acute dysregulation: deterministic templates/wire only!
        llm_ok = (not self._halted) and (not convergence_alert) and (cortisol < 0.70)

        if self._halted:
            self._record(mono_tick, target_id, proposed, WireAction.PASS, "operator_halted")
            return SafetyGateDecision(WireAction.PASS, "operator_halted", False, False)

        if proposed != WireAction.PASS:
            self._external_trigger_ticks.append(mono_tick)
            if len(self._external_trigger_ticks) > 12:
                self._external_trigger_ticks = self._external_trigger_ticks[-12:]

        coerced = detect_coerced_entrainment(
            self._external_trigger_ticks, self.config.coerced_sync_threshold
        )

        # Anti-herding: if an attacker paces probes to force continuous ROTATE_WALL oscillation,
        # refuse forced rotation churn and hold steady THROTTLE/QUARANTINE autonomously.
        effective = proposed
        reason: str | None = None
        if coerced and proposed == WireAction.ROTATE_WALL:
            effective = WireAction.THROTTLE
            reason = "coerced_entrainment_clamped"

        # Per-target cooldown (bypassed immediately if proposed severity strictly escalates!)
        prev = self._last_action.get(target_id)
        if prev is not None and effective != WireAction.PASS:
            prev_tick, prev_act = prev
            if (mono_tick - prev_tick) < self.config.safety_cooldown_ticks and effective <= prev_act:
                effective = WireAction.PASS
                reason = "cooldown_suppressed"

        if effective != WireAction.PASS:
            self._last_action[target_id] = (mono_tick, effective)

        self._record(mono_tick, target_id, proposed, effective, reason)
        return SafetyGateDecision(
            action=effective,
            downgraded_reason=reason,
            semantic_worker_allowed=llm_ok,
            coerced_entrainment_detected=coerced,
        )

    def _record(
        self,
        mono_tick: int,
        target_id: str,
        proposed: WireAction,
        effective: WireAction,
        reason: str | None,
    ) -> None:
        self.audit_log.append(
            {
                "tick": mono_tick,
                "target": target_id,
                "proposed": proposed.name,
                "effective": effective.name,
                "reason": reason,
            }
        )
        if len(self.audit_log) > 256:
            self.audit_log = self.audit_log[-256:]
