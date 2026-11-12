"""Endocrine Homeostasis — scalar chemical-style regulation & TIC rate gating.

Replaces brittle static playbooks with four continuous scalar levels in [0, 1]:
  - `cortisol`  (threat/convergence pressure -> contracts surface, raises observer rate a_2)
  - `melatonin` (energy scarcity / quiet -> conserves watts, defers batch compute)
  - `insulin`   (context/claim cap -> enforces Still's Nostalgia Bound T - l >= 0)
  - `growth`    (phototropic surplus + novelty -> authorizes sandbox manifold/bitstream synthesis)
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from .config import OrganismConfig


def _clamp01(x: float) -> float:
    return 0.0 if x < 0.0 else (1.0 if x > 1.0 else x)


@dataclass(frozen=True)
class EndocrineState:
    cortisol: float = 0.05
    melatonin: float = 0.20
    insulin: float = 0.10
    growth: float = 0.30


@dataclass(frozen=True)
class TissueSetpoints:
    observer_rate_hz: float          # TIC relaxation rate a_2
    wall_rotation_ticks: int         # Labyrinth epoch duration (shrinks under threat)
    worker_context_cap_tokens: int   # Hard token ceiling (shrinks under insulin/cortisol)
    retrain_permitted: bool          # Phototropic batch VAE/WACGAN & bitstream synthesis gate
    deep_sleep_perch: bool           # Canopy ESP32 ultra-low-duty mode
    convergence_alert: bool          # True when >= N orthogonal axes breach threshold


class EndocrineSystem:
    """Continuous scalar regulator mapping multi-axis telemetry + solar state to tissue setpoints."""

    def __init__(self, config: OrganismConfig | None = None, initial: EndocrineState | None = None) -> None:
        self.config = config or OrganismConfig()
        self.state = initial or EndocrineState()

    def step(
        self,
        *,
        axes_z: tuple[float, float, float, float, float],
        solar_charge_ratio: float,
        novelty_score: float = 0.0,
    ) -> TissueSetpoints:
        cfg = self.config
        alpha = cfg.hormone_decay_alpha
        solar = _clamp01(solar_charge_ratio)
        novelty = _clamp01(novelty_score)

        breaches = sum(1 for z in axes_z if abs(z) >= cfg.convergence_z_threshold)
        convergence_alert = breaches >= cfg.convergence_axes_required
        peak_z = max((abs(z) for z in axes_z), default=0.0)

        # Target hormone concentrations from instantaneous physical inputs
        target_cortisol = _clamp01(
            (0.65 if convergence_alert else 0.0) + 0.35 * math.tanh(peak_z / max(cfg.convergence_z_threshold, 0.5))
        )
        target_melatonin = _clamp01(1.0 - solar) * (0.3 if convergence_alert else 1.0)
        target_insulin = _clamp01(0.5 * target_cortisol + 0.5 * target_melatonin)
        target_growth = _clamp01(solar * (0.4 + 0.6 * novelty) * (1.0 - target_cortisol))

        # Smooth EWMA transition (except acute convergence spikes, which jump immediately)
        next_cortisol = max(
            target_cortisol if convergence_alert else 0.0,
            (1.0 - alpha) * self.state.cortisol + alpha * target_cortisol,
        )
        next_melatonin = (1.0 - alpha) * self.state.melatonin + alpha * target_melatonin
        next_insulin = (1.0 - alpha) * self.state.insulin + alpha * target_insulin
        next_growth = (1.0 - alpha) * self.state.growth + alpha * target_growth

        self.state = EndocrineState(
            cortisol=_clamp01(next_cortisol),
            melatonin=_clamp01(next_melatonin),
            insulin=_clamp01(next_insulin),
            growth=_clamp01(next_growth),
        )

        # Derive tissue setpoints from TIC laws
        # 1. Observer relaxation rate a_2 scales up with cortisol, throttles slightly only in deep night calm
        rate_span = cfg.max_observer_rate_hz - cfg.base_observer_rate_hz
        obs_rate = cfg.base_observer_rate_hz + rate_span * (self.state.cortisol ** 1.2)
        if not convergence_alert and solar <= cfg.solar_conserve_ceiling:
            obs_rate *= 0.5

        # 2. Labyrinth wall rotation speeds up up to 6x under high cortisol
        rot_scale = max(0.15, 1.0 - 0.85 * self.state.cortisol)
        wall_ticks = max(1_000_000_000, int(cfg.epoch_duration_ticks * rot_scale))

        # 3. Context cap contracts under insulin pressure (prevents full-context drift under stress)
        ctx_span = cfg.max_worker_context_tokens - cfg.min_worker_context_tokens
        ctx_cap = int(cfg.max_worker_context_tokens - ctx_span * (0.6 * self.state.insulin))
        ctx_cap = max(cfg.min_worker_context_tokens, min(cfg.max_worker_context_tokens, ctx_cap))

        # 4. Phototropic compute: retrain only when solar surplus exceeds floor AND organism is calm
        retrain_ok = (solar >= cfg.solar_retrain_floor) and (not convergence_alert) and (self.state.cortisol < 0.45)
        deep_sleep = (solar <= cfg.solar_conserve_ceiling) and (not convergence_alert)

        return TissueSetpoints(
            observer_rate_hz=round(obs_rate, 4),
            wall_rotation_ticks=wall_ticks,
            worker_context_cap_tokens=ctx_cap,
            retrain_permitted=retrain_ok,
            deep_sleep_perch=deep_sleep,
            convergence_alert=convergence_alert,
        )
