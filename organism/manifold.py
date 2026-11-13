"""Manifold & Predictive-Coding Engine (`organism/manifold.py`).

Pure Python 3.10+ standard library implementation of Shriek's plastic sensory
cortex for low-wattage inline hardware (zero CUDA / PyTorch runtime dependency):

  1. `MicroVAE`: Exact analytical Variational Autoencoder mapping multi-domain
     boundary windows `x` into a 16-dimensional Gaussian latent `(mu, logvar)`,
     emitting NELBO surprisal (`-log p(x)` upper bound) and quantizing `mu`
     directly into `MeshFrame`'s 16 x int8 `latent_sketch`. Hard-fenced so ONLY
     `provenance == 'observed'` windows can ever update weights.
  2. `BoundaryWACGAN`: Conditional adversarial boundary synthesizer + 1-Lipschitz
     weight-clipped Wasserstein critic + 5-family auxiliary threat classifier
     (`CLOCK_DRAG`, `SCRIPTED_BURST`, `LABYRINTH_PROBE`, `COVERT_BEACON`,
     `SILENCE_KILL`). All generated vectors carry `provenance='synthesized'`.
  3. `SurvivalSilenceTracker`: Per-action-class exponential survival model
     `S_c(dt) = exp(-lambda_c * dt)` emitting the orthogonal silence z-score.
  4. `ManifoldEngine`: Implements the 4-way Predictive-Coding Surprisal Gate
     (`HABITUATE`, `ADAPT_SOMA`, `IMMUNIZE_FREEZE`, `DROP_STATIC`) plus the
     Anti-Rumination "Walk in the Park" reflex (`OPEN_AIR_GROUNDING`) when
     internal refinement churn outpaces fresh exogenous reality or latent
     variance pinches toward collapse.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass
from enum import Enum, IntEnum
from typing import Sequence

from .config import OrganismConfig
from .germline import ProvenanceError


class PlasticityMode(str, Enum):
    HABITUATE = "habituate"                  # Expected input: O(1) pass, zero plastic churn
    ADAPT_SOMA = "adapt_soma"                # Coherent benign shift (Delta_l > 0): update VAE
    IMMUNIZE_FREEZE = "immunize_freeze"      # Hostile breach: freeze baseline, mint antibody
    DROP_STATIC = "drop_static"              # Uncompressible white noise (Delta_l <= 0): ignore
    OPEN_AIR_GROUNDING = "open_air_grounding"  # "Walk in the park": freeze refine, anneal priors


class ThreatFamily(IntEnum):
    CLOCK_DRAG = 0
    SCRIPTED_BURST = 1
    LABYRINTH_PROBE = 2
    COVERT_BEACON = 3
    SILENCE_KILL = 4


@dataclass(frozen=True)
class SynthWindow:
    features: tuple[float, ...]
    family: ThreatFamily
    seed: int
    provenance: str = "synthesized"


@dataclass(frozen=True)
class SurprisalVerdict:
    surprisal_nelbo: float
    recon_mse: float
    kl_div: float
    latent_norm: float
    mean_latent_var: float
    predictive_gain_l: float
    fabrication_z: float
    predicted_threat: ThreatFamily
    plasticity_mode: PlasticityMode
    latent_mu: tuple[float, ...]
    latent_sketch_i8: tuple[int, ...]


def _clamp(val: float, lo: float, hi: float) -> float:
    return lo if val < lo else (hi if val > hi else val)


def _dot(a: Sequence[float], b: Sequence[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na <= 1e-9 or nb <= 1e-9:
        return 0.0
    return _dot(a, b) / (na * nb)


def _softmax(logits: Sequence[float]) -> list[float]:
    m = max(logits)
    exps = [math.exp(_clamp(v - m, -30.0, 30.0)) for v in logits]
    s = sum(exps) or 1.0
    return [e / s for e in exps]


class MicroVAE:
    """Analytical Variational Autoencoder with 16D latent sketch quantization."""

    def __init__(self, config: OrganismConfig | None = None, seed: int = 1337) -> None:
        self.config = config or OrganismConfig()
        self.in_dim = self.config.manifold_input_dim
        self.hid_dim = self.config.manifold_hidden_dim
        self.lat_dim = self.config.manifold_latent_dim
        self._rng = random.Random(seed)

        s_eh = math.sqrt(2.0 / (self.in_dim + self.hid_dim))
        s_hl = math.sqrt(2.0 / (self.hid_dim + self.lat_dim))

        self.w_enc = [[self._rng.uniform(-s_eh, s_eh) for _ in range(self.in_dim)] for _ in range(self.hid_dim)]
        self.b_enc = [0.0 for _ in range(self.hid_dim)]

        self.w_mu = [[self._rng.uniform(-s_hl, s_hl) for _ in range(self.hid_dim)] for _ in range(self.lat_dim)]
        self.b_mu = [0.0 for _ in range(self.lat_dim)]

        self.w_lv = [[self._rng.uniform(-0.15, 0.15) for _ in range(self.hid_dim)] for _ in range(self.lat_dim)]
        self.b_lv = [-0.4 for _ in range(self.lat_dim)]  # initial var ~ exp(-0.4) ~= 0.67

        self.w_dec1 = [[self._rng.uniform(-s_hl, s_hl) for _ in range(self.lat_dim)] for _ in range(self.hid_dim)]
        self.b_dec1 = [0.0 for _ in range(self.hid_dim)]

        self.w_dec2 = [[self._rng.uniform(-s_eh, s_eh) for _ in range(self.hid_dim)] for _ in range(self.in_dim)]
        self.b_dec2 = [0.0 for _ in range(self.in_dim)]

        self.clean_mean = [0.0 for _ in range(self.in_dim)]
        self.steps_trained = 0

    def encode(self, x: Sequence[float]) -> tuple[list[float], list[float], list[float]]:
        if len(x) != self.in_dim:
            raise ValueError(f"Expected input dim {self.in_dim}, got {len(x)}")
        h = [math.tanh(_dot(self.w_enc[i], x) + self.b_enc[i]) for i in range(self.hid_dim)]
        mu = [_dot(self.w_mu[j], h) + self.b_mu[j] for j in range(self.lat_dim)]
        lv = [_clamp(_dot(self.w_lv[j], h) + self.b_lv[j], -6.0, 3.0) for j in range(self.lat_dim)]
        return h, mu, lv

    def decode(self, z: Sequence[float]) -> tuple[list[float], list[float]]:
        hd = [math.tanh(_dot(self.w_dec1[i], z) + self.b_dec1[i]) for i in range(self.hid_dim)]
        x_hat = [_dot(self.w_dec2[k], hd) + self.b_dec2[k] for k in range(self.in_dim)]
        return hd, x_hat

    def evaluate(self, x: Sequence[float]) -> tuple[float, float, float, list[float], list[float], list[float]]:
        """Deterministic evaluation at z = mu -> (nelbo, recon_mse, kl_div, mu, var, residual)."""
        _, mu, lv = self.encode(x)
        _, x_hat = self.decode(mu)
        residual = [float(x[k]) - x_hat[k] for k in range(self.in_dim)]
        recon_mse = sum(r * r for r in residual) / self.in_dim
        var = [math.exp(v) for v in lv]
        kl = 0.5 * sum(mu[j] * mu[j] + var[j] - 1.0 - lv[j] for j in range(self.lat_dim)) / self.lat_dim
        nelbo = recon_mse + self.config.vae_kl_beta * kl
        return nelbo, recon_mse, kl, mu, var, residual

    def quantize_sketch(self, mu: Sequence[float]) -> tuple[int, ...]:
        """Quantize latent mean into a 16-element signed int8 MeshFrame sketch."""
        out: list[int] = []
        for j in range(16):
            val = mu[j] if j < len(mu) else 0.0
            q = int(round(96.0 * math.tanh(val * 0.5)))
            out.append(max(-128, min(127, q)))
        return tuple(out)

    def train_step(self, x: Sequence[float], *, provenance: str = "observed", lr: float | None = None) -> float:
        """Single stochastic reparameterized NELBO gradient step. Strictly blocks non-observed inputs."""
        if provenance != "observed":
            raise ProvenanceError(
                f"MicroVAE baseline plasticity refuses provenance='{provenance}' (must be 'observed')"
            )
        step_lr = self.config.vae_learning_rate if lr is None else lr
        beta = self.config.vae_kl_beta

        h_enc, mu, lv = self.encode(x)
        std = [math.exp(0.5 * v) for v in lv]
        eps = [self._rng.gauss(0.0, 1.0) for _ in range(self.lat_dim)]
        z = [mu[j] + std[j] * eps[j] for j in range(self.lat_dim)]
        h_dec, x_hat = self.decode(z)

        # Losses & output gradients
        diff = [x_hat[k] - float(x[k]) for k in range(self.in_dim)]
        recon_mse = sum(d * d for d in diff) / self.in_dim
        var = [s * s for s in std]
        kl = 0.5 * sum(mu[j] * mu[j] + var[j] - 1.0 - lv[j] for j in range(self.lat_dim)) / self.lat_dim

        # Coordinate-wise reconstruction gradient (independent of in_dim so lr scales cleanly)
        g_xhat = [_clamp(d, -2.0, 2.0) for d in diff]

        # Backprop through decoder layer 2 (h_dec -> x_hat)
        g_hdec = [0.0 for _ in range(self.hid_dim)]
        for k in range(self.in_dim):
            gk = g_xhat[k]
            for i in range(self.hid_dim):
                g_hdec[i] += self.w_dec2[k][i] * gk
                self.w_dec2[k][i] -= step_lr * gk * h_dec[i]
            self.b_dec2[k] -= step_lr * gk

        # Backprop through tanh + decoder layer 1 (z -> h_dec)
        g_z = [0.0 for _ in range(self.lat_dim)]
        for i in range(self.hid_dim):
            gi = _clamp(g_hdec[i] * (1.0 - h_dec[i] * h_dec[i]), -2.0, 2.0)
            for j in range(self.lat_dim):
                g_z[j] += self.w_dec1[i][j] * gi
                self.w_dec1[i][j] -= step_lr * gi * z[j]
            self.b_dec1[i] -= step_lr * gi

        # Backprop through reparameterization + KL into (mu, lv)
        g_mu = [_clamp(g_z[j] + (beta / self.lat_dim) * mu[j], -2.0, 2.0) for j in range(self.lat_dim)]
        g_lv = [
            _clamp(0.5 * g_z[j] * std[j] * eps[j] + (0.5 * beta / self.lat_dim) * (var[j] - 1.0), -2.0, 2.0)
            for j in range(self.lat_dim)
        ]

        g_henc = [0.0 for _ in range(self.hid_dim)]
        for j in range(self.lat_dim):
            gm = g_mu[j]
            gl = g_lv[j]
            for i in range(self.hid_dim):
                g_henc[i] += self.w_mu[j][i] * gm + self.w_lv[j][i] * gl
                self.w_mu[j][i] -= step_lr * gm * h_enc[i]
                self.w_lv[j][i] -= step_lr * gl * h_enc[i]
            self.b_mu[j] -= step_lr * gm
            self.b_lv[j] = _clamp(self.b_lv[j] - step_lr * gl, -6.0, 3.0)

        # Backprop through encoder tanh + w_enc
        for i in range(self.hid_dim):
            ge = _clamp(g_henc[i] * (1.0 - h_enc[i] * h_enc[i]), -2.0, 2.0)
            for k in range(self.in_dim):
                self.w_enc[i][k] -= step_lr * ge * float(x[k])
            self.b_enc[i] -= step_lr * ge

        # Update running clean feature center
        alpha = 0.05 if self.steps_trained > 0 else 1.0
        for k in range(self.in_dim):
            self.clean_mean[k] = (1.0 - alpha) * self.clean_mean[k] + alpha * float(x[k])
        self.steps_trained += 1
        return recon_mse + beta * kl

    def anneal_toward_prior(self, rate: float | None = None) -> None:
        """Synaptic downscaling ('walk in the park'): gently relaxes over-tightened weights/variance."""
        r = _clamp(self.config.grounding_anneal_rate if rate is None else rate, 0.0, 0.5)
        keep = 1.0 - r
        for j in range(self.lat_dim):
            # Relax pinched log-variance back toward isotropic unit variance (log(1) == 0.0)
            self.b_lv[j] = keep * self.b_lv[j]
            for i in range(self.hid_dim):
                self.w_lv[j][i] *= keep
                self.w_mu[j][i] *= (1.0 - 0.25 * r)

    def export_prior_summary(self) -> dict[str, list[float]]:
        """Sanitized aggregate prior (zero raw traffic) for transferable Seed Packs."""
        return {
            "clean_mean": [round(v, 5) for v in self.clean_mean],
            "b_mu": [round(v, 5) for v in self.b_mu],
            "b_dec2": [round(v, 5) for v in self.b_dec2],
        }

    def import_prior_summary(self, summary: dict[str, Sequence[float]]) -> None:
        cm = summary.get("clean_mean")
        if cm and len(cm) == self.in_dim:
            self.clean_mean = [float(v) for v in cm]
            self.b_dec2 = [float(v) for v in cm]


class BoundaryWACGAN:
    """1-Lipschitz Wasserstein critic + 5-class auxiliary threat classifier & boundary generator.

    Generates synthetic adversarial boundary probes (`provenance='synthesized'`)
    around the clean manifold so the critic learns sharp decision boundaries
    during daytime solar surplus without ever touching `observed` evidence tables.
    """

    NUM_CLASSES = len(ThreatFamily)

    def __init__(self, config: OrganismConfig | None = None, seed: int = 2026) -> None:
        self.config = config or OrganismConfig()
        self.in_dim = self.config.manifold_input_dim
        self.hid_dim = 16
        self._rng = random.Random(seed)
        c = self.config.wacgan_clip_bound

        self.w1 = [[self._rng.uniform(-c, c) for _ in range(self.in_dim)] for _ in range(self.hid_dim)]
        self.b1 = [0.0 for _ in range(self.hid_dim)]
        # Wasserstein scalar critic head (higher = more synthetic/adversarial)
        self.w_wass = [self._rng.uniform(-c, c) for _ in range(self.hid_dim)]
        self.b_wass = 0.0
        # Auxiliary threat-mechanic classifier head
        self.w_cls = [[self._rng.uniform(-0.3, 0.3) for _ in range(self.hid_dim)] for _ in range(self.NUM_CLASSES)]
        self.b_cls = [0.0 for _ in range(self.NUM_CLASSES)]

    def synthesize(
        self,
        family: ThreatFamily,
        *,
        clean_center: Sequence[float],
        seed: int | None = None,
    ) -> SynthWindow:
        """Deterministically synthesize a boundary threat vector outside `clean_center`."""
        s = self._rng.randint(1, 10_000_000) if seed is None else int(seed)
        local_rng = random.Random(s)
        base = [float(clean_center[k]) if k < len(clean_center) else 0.0 for k in range(self.in_dim)]
        out = [b + local_rng.gauss(0.0, 0.12) for b in base]

        # Canonical feature layout (8D):
        # [0]=pkt_rate, [1]=byte_asym, [2]=dst_entropy, [3]=port_novelty,
        # [4]=sni_entropy, [5]=jitter, [6]=rf_density, [7]=clock_skew
        if family == ThreatFamily.CLOCK_DRAG and self.in_dim >= 8:
            out[7] += local_rng.uniform(2.8, 4.5)
            out[5] -= local_rng.uniform(1.2, 2.0)
        elif family == ThreatFamily.SCRIPTED_BURST and self.in_dim >= 6:
            out[0] += local_rng.uniform(3.0, 5.0)
            out[5] -= local_rng.uniform(2.0, 3.2)  # collapsed human jitter
        elif family == ThreatFamily.LABYRINTH_PROBE and self.in_dim >= 4:
            out[2] += local_rng.uniform(2.5, 4.0)
            out[3] += local_rng.uniform(3.0, 5.0)
        elif family == ThreatFamily.COVERT_BEACON and self.in_dim >= 6:
            out[1] += local_rng.uniform(2.6, 4.0)
            out[4] += local_rng.uniform(2.2, 3.6)
            out[5] -= local_rng.uniform(1.8, 2.8)
        elif family == ThreatFamily.SILENCE_KILL and self.in_dim >= 7:
            out[0] -= local_rng.uniform(2.5, 4.0)
            out[6] -= local_rng.uniform(2.0, 3.5)

        return SynthWindow(
            features=tuple(round(v, 5) for v in out),
            family=family,
            seed=s,
            provenance="synthesized",
        )

    def train_rehearsal_round(self, observed_clean: Sequence[Sequence[float]], clean_center: Sequence[float]) -> float:
        """Train 1-Lipschitz Wasserstein critic + auxiliary classifier on clean vs synthesized boundary."""
        if not observed_clean:
            return 0.0
        lr = self.config.wacgan_learning_rate
        clip_c = self.config.wacgan_clip_bound
        w_gap_total = 0.0

        for idx, x_real in enumerate(observed_clean):
            fam = ThreatFamily(idx % self.NUM_CLASSES)
            synth = self.synthesize(fam, clean_center=clean_center)
            x_fake = synth.features

            # Forward real
            h_r = [math.tanh(_dot(self.w1[i], x_real) + self.b1[i]) for i in range(self.hid_dim)]
            w_r = _dot(self.w_wass, h_r) + self.b_wass

            # Forward fake
            h_f = [math.tanh(_dot(self.w1[i], x_fake) + self.b1[i]) for i in range(self.hid_dim)]
            w_f = _dot(self.w_wass, h_f) + self.b_wass
            logits_f = [_dot(self.w_cls[c], h_f) + self.b_cls[c] for c in range(self.NUM_CLASSES)]
            probs_f = _softmax(logits_f)

            # Maximize (w_f - w_r) - CE(probs_f, fam)
            w_gap_total += (w_f - w_r)

            g_hr = [-self.w_wass[i] for i in range(self.hid_dim)]
            g_hf = [self.w_wass[i] for i in range(self.hid_dim)]

            # Update Wasserstein head (clipped for 1-Lipschitz Kantorovich-Rubinstein bound)
            for i in range(self.hid_dim):
                self.w_wass[i] = _clamp(self.w_wass[i] + lr * (h_f[i] - h_r[i]), -clip_c, clip_c)
            self.b_wass = _clamp(self.b_wass + lr * 0.1, -clip_c, clip_c)

            # Auxiliary classifier cross-entropy gradient on synthesized threat class
            for c in range(self.NUM_CLASSES):
                err_c = probs_f[c] - (1.0 if c == int(fam) else 0.0)
                for i in range(self.hid_dim):
                    g_hf[i] -= err_c * self.w_cls[c][i]
                    self.w_cls[c][i] -= lr * err_c * h_f[i]
                self.b_cls[c] -= lr * err_c

            # Update shared trunk with 1-Lipschitz weight clipping
            for i in range(self.hid_dim):
                dr = g_hr[i] * (1.0 - h_r[i] * h_r[i])
                df = g_hf[i] * (1.0 - h_f[i] * h_f[i])
                for k in range(self.in_dim):
                    upd = dr * float(x_real[k]) + df * float(x_fake[k])
                    self.w1[i][k] = _clamp(self.w1[i][k] + lr * upd, -clip_c, clip_c)
                self.b1[i] = _clamp(self.b1[i] + lr * (dr + df), -clip_c, clip_c)

        return w_gap_total / len(observed_clean)

    def score(self, x: Sequence[float]) -> tuple[float, ThreatFamily, tuple[float, ...]]:
        """Return (fabrication_z, top_threat_family, class_probabilities)."""
        h = [math.tanh(_dot(self.w1[i], x) + self.b1[i]) for i in range(self.hid_dim)]
        w_raw = _dot(self.w_wass, h) + self.b_wass
        logits = [_dot(self.w_cls[c], h) + self.b_cls[c] for c in range(self.NUM_CLASSES)]
        probs = _softmax(logits)
        top_idx = max(range(self.NUM_CLASSES), key=lambda i: probs[i])
        # Map Lipschitz critic score into calibrated positive z-score scale
        fab_z = max(0.0, w_raw * 6.0)
        return round(fab_z, 4), ThreatFamily(top_idx), tuple(round(p, 4) for p in probs)


class SurvivalSilenceTracker:
    """Per-action-class expected-presence survival scorer `S_c(dt) = exp(-lambda_c * dt)`."""

    def __init__(self, config: OrganismConfig | None = None) -> None:
        self.config = config or OrganismConfig()
        self._last_tick: dict[str, int] = {}
        self._mean_interval_ticks: dict[str, float] = {}
        self._obs_count: dict[str, int] = {}

    def record_event(self, action_class: str, mono_tick: int) -> None:
        prev = self._last_tick.get(action_class)
        if prev is not None and mono_tick > prev:
            dt = float(mono_tick - prev)
            n = self._obs_count.get(action_class, 0)
            if n == 0:
                self._mean_interval_ticks[action_class] = dt
            else:
                self._mean_interval_ticks[action_class] = 0.8 * self._mean_interval_ticks[action_class] + 0.2 * dt
            self._obs_count[action_class] = n + 1
        self._last_tick[action_class] = mono_tick

    def silence_z_score(self, mono_tick: int) -> float:
        """Compute peak silence z-score across all established expected-presence classes."""
        peak_z = 0.0
        alarm_nlog = -math.log(max(self.config.silence_alpha_floor, 1e-9))
        for cls_name, last_t in self._last_tick.items():
            if self._obs_count.get(cls_name, 0) < 2:
                continue
            mean_dt = max(self._mean_interval_ticks.get(cls_name, 1.0), 1.0)
            elapsed = max(0.0, float(mono_tick - last_t))
            # -ln S(dt) = elapsed / mean_dt; scale so S(dt) == alpha maps to convergence_z_threshold
            nlog_s = elapsed / mean_dt
            z = (nlog_s / alarm_nlog) * self.config.convergence_z_threshold
            if z > peak_z:
                peak_z = z
        return round(peak_z, 4)


class ManifoldEngine:
    """Closed-loop predictive-coding sensory organ with 'walk in the park' anti-collapse."""

    def __init__(self, config: OrganismConfig | None = None, seed: int = 1337) -> None:
        self.config = config or OrganismConfig()
        self.vae = MicroVAE(self.config, seed=seed)
        self.wacgan = BoundaryWACGAN(self.config, seed=seed + 17)
        self.silence = SurvivalSilenceTracker(self.config)

        self._prev_residual: list[float] | None = None
        self.exogenous_observed_count: int = 0
        self.internal_refinement_count: int = 0
        self._grounding_remaining: int = 0

    @property
    def grounding_active(self) -> bool:
        return self._grounding_remaining > 0

    def record_internal_churn(self, steps: int = 1) -> bool:
        """Account for internal synthesis/inference passes; triggers 'walk in the park' if excessive."""
        self.internal_refinement_count += max(0, steps)
        ratio = self.internal_refinement_count / float(max(1, self.exogenous_observed_count))
        if ratio > self.config.grounding_max_internal_ratio:
            self._enter_grounding()
        return self.grounding_active

    def _enter_grounding(self) -> None:
        self._grounding_remaining = max(self._grounding_remaining, self.config.grounding_walk_windows)
        self.vae.anneal_toward_prior()

    def observe_window(
        self,
        features: Sequence[float],
        *,
        provenance: str = "observed",
        hostile_corroboration: bool = False,
        plasticity_allowed: bool = True,
    ) -> SurprisalVerdict:
        """Process a feature window through `input -> model -> refine -> output`."""
        if provenance != "observed":
            raise ProvenanceError("ManifoldEngine.observe_window only accepts provenance='observed'")

        nelbo, recon_mse, kl, mu, var, residual = self.vae.evaluate(features)
        mean_var = sum(var) / max(1, len(var))
        lat_norm = math.sqrt(sum(m * m for m in mu))
        sketch = self.vae.quantize_sketch(mu)
        fab_z, top_threat, _ = self.wacgan.score(features)

        # Estimate TIC forward predictive information gain Delta_l from residual coherence:
        # Coherent environmental shift produces positively aligned consecutive residuals;
        # memoryless white static flips signs randomly (cosine <= 0 -> Delta_l == 0).
        if self._prev_residual is None:
            coherence = 0.5
        else:
            coherence = _cosine(residual, self._prev_residual)
        self._prev_residual = residual
        pred_gain_l = max(0.0, coherence * recon_mse)

        # Fresh exogenous reality arrived
        self.exogenous_observed_count += 1

        # Check variance-pinch / rumination collapse ("walk in the park" trigger)
        if mean_var < self.config.grounding_min_latent_variance:
            self._enter_grounding()

        if self._grounding_remaining > 0:
            # Walk in the park: NO refinement, gently relax pinched priors, absorb real world
            self.vae.anneal_toward_prior()
            self._grounding_remaining -= 1
            if self._grounding_remaining == 0:
                # Reset internal churn debt after completing the grounding walk
                self.internal_refinement_count = 0
            mode = PlasticityMode.OPEN_AIR_GROUNDING
        elif hostile_corroboration:
            # Never normalize an attack into the baseline! Freeze VAE, route to immune repertoire
            mode = PlasticityMode.IMMUNIZE_FREEZE
        elif nelbo <= self.config.surprisal_habituate_floor and self.vae.steps_trained >= 5:
            # Already predicted -> habituate (zero plastic compute, zero forgetting)
            mode = PlasticityMode.HABITUATE
        elif self.vae.steps_trained < 5 or pred_gain_l >= self.config.nostalgia_info_floor:
            # Cold-start bootstrap OR coherent environmental shift with positive predictive gain
            mode = PlasticityMode.ADAPT_SOMA
            if plasticity_allowed:
                self.vae.train_step(features, provenance="observed")
        else:
            # High instantaneous entropy with zero forward predictive mutual info -> white static
            mode = PlasticityMode.DROP_STATIC

        return SurprisalVerdict(
            surprisal_nelbo=round(nelbo, 5),
            recon_mse=round(recon_mse, 5),
            kl_div=round(kl, 5),
            latent_norm=round(lat_norm, 4),
            mean_latent_var=round(mean_var, 4),
            predictive_gain_l=round(pred_gain_l, 5),
            fabrication_z=fab_z,
            predicted_threat=top_threat,
            plasticity_mode=mode,
            latent_mu=tuple(round(m, 5) for m in mu),
            latent_sketch_i8=sketch,
        )
