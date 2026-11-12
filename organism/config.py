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
    # --- Germline / Umbra causal clock bounds ---
    max_claimed_skew_ticks: int = 300_000_000_000  # ns (~300s) before clock_discord flag
    hash_person: bytes = b"SHRIEK-UMBRA-V2"

    # --- TIC / Context bounds (Still's Nostalgia Bound T - l >= 0) ---
    max_worker_context_tokens: int = 4096
    min_worker_context_tokens: int = 512
    base_observer_rate_hz: float = 0.2          # 1/5s calm baseline
    max_observer_rate_hz: float = 10.0          # high-cortisol fast relaxation (a_2 >> a_1)

    # --- Endocrine / Phototropic homeostasis ---
    hormone_decay_alpha: float = 0.25           # EWMA smoothing per tick
    solar_retrain_floor: float = 0.65           # >=65% charge/MPPT surplus required for batch train
    solar_conserve_ceiling: float = 0.25        # <=25% enters deep-sleep conservation
    convergence_axes_required: int = 2          # >=2 orthogonal axes above z_threshold to alert
    convergence_z_threshold: float = 3.0

    # --- Labyrinth (n-1 projection & clock-warp watermark) ---
    epoch_duration_ticks: int = 60_000_000_000  # 60s per wall-rotation slot (ns ticks)
    grace_past_slots: int = 1                   # allow 1 prior slot for in-flight frames
    port_range_min: int = 20000
    port_range_max: int = 60999
    clock_warp_amp_sec: float = 1.75            # sub-TLS-breakage warp amplitude for sandboxes
    clock_warp_period_sec: float = 47.0         # prime-ish period to avoid 60s beacon aliasing
    personas: tuple[str, ...] = (
        "openbsd-7.6-sparc64",
        "linux-6.12-riscv64-musl",
        "linux-6.6-s390x-gnu",
        "freebsd-14-powerpc64",
        "ecp5-rtl-fsm-v2",
    )

    # --- Exosome / Thymic negative selection ---
    max_exosome_l2_norm: float = 8.0            # Byzantine norm clip on peer latent centroids
    default_match_radius: float = 1.5           # Euclidean radius for anomaly centroid match
    max_self_fpr: float = 0.01                  # Reject peer exosome if >1% hits on clean self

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
