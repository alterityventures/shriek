"""Runtime-loadable configuration for the Shriek v2 organism.

Follows the house rule: nothing hardcoded in engine logic. Every threshold,
epoch cadence, norm bound, and power setpoint lives in OrganismConfig and can
be loaded from or serialized to JSON at runtime.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class OrganismConfig:
    # --- Germline / Umbra causal clock & quorum bounds ---
    max_claimed_skew_ticks: int = 300_000_000_000  # ns (~300s) before clock_discord flag
    hash_person: bytes = b"SHRIEK-UMBRA-V2"
    umbra_honest_eps_ns: int = 50_000_000          # 50ms honest source error bound (eHon)
    umbra_wtp_window_ns: int = 100_000_000         # 100ms WTP cluster acceptance window (DeltaT)
    umbra_byzantine_f_max: int = 1                 # max faulty witnesses tolerated in quorum
    umbra_internal_instances: int = 4              # active Lorenz micro-instances on cold boot
    umbra_include_control: bool = True             # +1 unloaded negative-control timer instance (4+1=5)
    umbra_lorenz_boot_steps: int = 512             # reversible Lorenz turns per active instance (<1000ms)
    umbra_cluster_margin_ns: int = 1_000_000_000   # 1000ms max drift & cluster agreement margin
    dqp_drag_quorum: int = 3                       # q consecutive DRAGGED -> DRIFTED
    dqp_reentry_healthy: int = 4                   # r consecutive HEALTHY -> ACTIVE
    dqp_offline_absent: int = 3                    # OMax consecutive ABSENT -> OFFLINE (never DRIFTED)

    # --- TIC / Context bounds (Still's Nostalgia Bound T - l >= 0) ---
    max_worker_context_tokens: int = 4096
    min_worker_context_tokens: int = 512
    base_observer_rate_hz: float = 0.2             # 1/5s calm baseline
    max_observer_rate_hz: float = 10.0             # high-cortisol fast relaxation (a_2 >> a_1)

    # --- Endocrine / Phototropic homeostasis ---
    hormone_decay_alpha: float = 0.25              # EWMA smoothing per tick
    solar_retrain_floor: float = 0.65              # >=65% charge/MPPT surplus required for batch train
    solar_conserve_ceiling: float = 0.25           # <=25% enters deep-sleep conservation
    convergence_axes_required: int = 2             # >=2 orthogonal axes above z_threshold to alert
    convergence_z_threshold: float = 3.0

    # --- Manifold (MicroVAE + BoundaryWACGAN + Surprisal + Grounding) ---
    manifold_input_dim: int = 8
    manifold_hidden_dim: int = 24
    manifold_latent_dim: int = 16                  # matches 16 x int8 MeshFrame.latent_sketch
    vae_kl_beta: float = 0.08
    vae_learning_rate: float = 0.025
    surprisal_habituate_floor: float = 0.20        # low NELBO -> O(1) habituate, zero plastic churn
    surprisal_novelty_ceiling: float = 1.10        # high NELBO threshold for somatic/immune split
    nostalgia_info_floor: float = 0.005            # min forward predictive gain Delta_l to learn
    grounding_max_internal_ratio: float = 2.0      # max internal/exogenous ratio before grounding
    grounding_min_latent_variance: float = 0.12    # latent variance floor before anti-collapse walk
    grounding_anneal_rate: float = 0.05            # synaptic downscaling step during grounding
    grounding_walk_windows: int = 4                # fresh observed windows required to exit grounding
    wacgan_clip_bound: float = 0.25                # 1-Lipschitz critic weight clip [-c, c]
    wacgan_learning_rate: float = 0.03
    silence_alpha_floor: float = 0.005             # survival probability S_c(dt) alarm floor

    # --- Labyrinth (n-1 projection & clock-warp watermark) ---
    epoch_duration_ticks: int = 60_000_000_000     # 60s per wall-rotation slot (ns ticks)
    grace_past_slots: int = 1                      # allow 1 prior slot for in-flight frames
    port_range_min: int = 20000
    port_range_max: int = 60999
    clock_warp_amp_sec: float = 1.75               # sub-TLS-breakage warp amplitude for sandboxes
    clock_warp_period_sec: float = 47.0            # prime-ish period to avoid 60s beacon aliasing
    personas: tuple[str, ...] = (
        "openbsd-7.6-sparc64",
        "linux-6.12-riscv64-musl",
        "linux-6.6-s390x-gnu",
        "freebsd-14-powerpc64",
        "ecp5-rtl-fsm-v2",
    )

    # --- Exosome / Thymic selection / TIC Apoptosis & SafetyGate ---
    max_exosome_l2_norm: float = 8.0               # Byzantine norm clip on peer latent centroids
    default_match_radius: float = 1.5              # Euclidean radius for anomaly centroid match
    max_self_fpr: float = 0.01                     # Reject peer exosome if >1% hits on clean self
    nostalgia_rent_per_epoch: float = 0.15         # metabolic rent T charged per epoch
    exosome_confirm_credit: float = 1.0            # predictive gain l credited on real catch
    max_active_repertoire: int = 64
    safety_cooldown_ticks: int = 5_000_000_000     # 5s per-target action cooldown
    coerced_sync_threshold: float = 0.92           # lockstep external pacing rejection threshold

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> OrganismConfig:
        valid = {f.name for f in fields(cls)}
        filtered: dict[str, Any] = {}
        for k, v in raw.items():
            if k not in valid:
                continue
            if k == "hash_person" and isinstance(v, str):
                filtered[k] = v.encode("utf-8")
            elif k == "personas" and isinstance(v, list):
                filtered[k] = tuple(str(x) for x in v)
            else:
                filtered[k] = v
        return cls(**filtered)

    @classmethod
    def load_json(cls, path: Path) -> OrganismConfig:
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["hash_person"] = self.hash_person.decode("utf-8", errors="replace")
        d["personas"] = list(self.personas)
        return d
