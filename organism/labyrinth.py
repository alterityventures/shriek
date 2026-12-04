"""(n-1)-Dimensional Labyrinth, Clock-Warp Watermark, and RFC 9562 UUIDv8 Dye-Packs.

Holds the n-th hidden coordinate (keyed master seed `master_key` + Umbra epoch
slot) so untrusted sandboxes and perimeter probes experience non-stationary
walls, polyglot ISA personas, and phase-modulated clocks while the Witness
un-projects every observation deterministically in O(1).
"""
from __future__ import annotations

import hashlib
import hmac
import math
import struct
import uuid
from dataclasses import dataclass
from typing import Literal

from .config import OrganismConfig

DyeMode = Literal["v8_legacy", "v8_whitened", "v4_camouflaged"]


@dataclass(frozen=True)
class WallSlice:
    slot: int
    cell_id: int
    port: int
    ipv6_iid_hex: str
    persona: str
    clock_phase_rad: float


@dataclass(frozen=True)
class DyeStamp:
    uuid_str: str
    cell_id: int
    slot: int
    nonce14: int
    mode: DyeMode = "v8_legacy"

    def sanitized_attribution(self) -> dict[str, str | int]:
        """Return R-a safe attribution metadata without exposing the raw UUID string."""
        burn_digest = hashlib.sha256(self.uuid_str.encode("utf-8")).hexdigest()[:16]
        return {
            "mode": self.mode,
            "cell_id": self.cell_id,
            "slot": self.slot,
            "nonce14": self.nonce14,
            "burn_digest_sha256_16": burn_digest,
        }


# The Navidson constant (5/8 = 0.625): normalized threshold where interior monotonic bulk time
# exceeds exterior horizon wall-clock claims ("5/8 of an inch is a lot when you balk on leap seconds").
NAVIDSON_FIVE_EIGHTHS: float = 0.625


@dataclass(frozen=True)
class NavidsonSurvey:
    """Interior-bulk vs. exterior-horizon metric survey (`House of Leaves` 5/8 gauge).

    Compares elapsed interior oscillator time (`mono_delta_ns`) against exterior wall-clock
    claims (`claimed_delta_ns`) alongside vanished-hallway touches (`retired_wall`):
      - `discrepancy_ns`: signed `mono_delta_ns - claimed_delta_ns` (>0 when interior lived
        longer than the exterior clock admits, e.g. leap-second step or NTP drag).
      - `ppm_skew`: relative clock-drag / leap-smear rate in parts per million.
      - `five_eighths_ratio`: `abs(discrepancy_ns) / tolerance_ns` (>= 0.625 trips anomaly).
      - `vanished_hallway`: True when `dst_port` strikes a retired Labyrinth doorway.
      - `anomaly`: True iff `five_eighths_ratio >= 0.625` or `vanished_hallway` is True.
    """
    mono_delta_ns: int
    claimed_delta_ns: int
    discrepancy_ns: int
    ppm_skew: float
    five_eighths_ratio: float
    vanished_hallway: bool
    anomaly: bool


# Fixed-point Q16.32 arithmetic: zero IEEE-754 FPU drift across x86, ARM, RISC-V, ESP32, and ECP5 FPGA RTL.
_FP_SHIFT = 32
_FP_ONE = 1 << _FP_SHIFT
_DT_SHIFT = 7  # dt = 1/128 = 0.0078125s (pure bit-shift in hardware, zero division)


def _fp_from_float(v: float) -> int:
    return int(round(v * _FP_ONE))


def _fp_to_float(x: int) -> float:
    return x / _FP_ONE


def _fp_mul(a: int, b: int) -> int:
    return (a * b) >> _FP_SHIFT


@dataclass(frozen=True)
class LorenzConstants:
    """Secret chaotic constants + initial state derived inside the strange-attractor basin."""
    sigma_fp: int
    rho_fp: int
    beta_fp: int
    logistic_r_fp: int
    x0_fp: int
    y0_fp: int
    z0_fp: int
    u0_fp: int


class LorenzMaelstrom:
    """Bit-exact fixed-point Lorenz + Li-Yorke chaotic flow with Takens-resistant boundary whitening.

    - To an external observer lacking (sigma, rho, beta, x0): positive Lyapunov divergence
      plus keyed output whitening produces an aperiodic, broadband maelstrom with zero FFT lines.
    - To the instigator holding the secret constants: `comoving_residual()` subtracts the exact
      Q16.32 integer RK4 trajectory so the room is dead still (0, 0, 0).
    """

    def __init__(self, master_key: bytes, super_epoch: int = 0) -> None:
        if len(master_key) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        self._key = master_key
        self.super_epoch = super_epoch
        self.constants = self._derive_constants(master_key, super_epoch)

    @staticmethod
    def _derive_constants(key: bytes, super_epoch: int) -> LorenzConstants:
        seed = hashlib.blake2b(
            struct.pack(">Q", super_epoch & 0xFFFFFFFFFFFFFFFF),
            key=key[:64],
            digest_size=32,
            person=b"SHK-LORZ",
        ).digest()
        u = struct.unpack(">8I", seed)
        # Pin strictly inside the proven chaotic strange-attractor regime (positive Lyapunov exponent):
        # sigma in [9.75, 11.25], rho in [27.0, 30.0], beta in [2.50, 2.85], logistic r in [3.96, 3.999]
        sigma = 9.75 + 1.50 * (u[0] / 0xFFFFFFFF)
        rho = 27.0 + 3.00 * (u[1] / 0xFFFFFFFF)
        beta = 2.50 + 0.35 * (u[2] / 0xFFFFFFFF)
        log_r = 3.96 + 0.039 * (u[3] / 0xFFFFFFFF)
        x0 = -12.0 + 24.0 * (u[4] / 0xFFFFFFFF) or 1.25
        y0 = -12.0 + 24.0 * (u[5] / 0xFFFFFFFF) or -2.5
        z0 = 15.0 + 18.0 * (u[6] / 0xFFFFFFFF)
        u0 = 0.15 + 0.70 * (u[7] / 0xFFFFFFFF)
        return LorenzConstants(
            sigma_fp=_fp_from_float(sigma),
            rho_fp=_fp_from_float(rho),
            beta_fp=_fp_from_float(beta),
            logistic_r_fp=_fp_from_float(log_r),
            x0_fp=_fp_from_float(x0),
            y0_fp=_fp_from_float(y0),
            z0_fp=_fp_from_float(z0),
            u0_fp=_fp_from_float(u0),
        )

    def _deriv(self, x: int, y: int, z: int) -> tuple[int, int, int]:
        c = self.constants
        dx = _fp_mul(c.sigma_fp, y - x)
        dy = _fp_mul(x, c.rho_fp - z) - y
        dz = _fp_mul(x, y) - _fp_mul(c.beta_fp, z)
        return (dx, dy, dz)

    def step_rk4(self, state: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
        """Advance (x, y, z, u) one bit-exact RK4 + Li-Yorke logistic step (dt = 2^-7)."""
        x, y, z, u = state
        k1x, k1y, k1z = self._deriv(x, y, z)
        k2x, k2y, k2z = self._deriv(
            x + (k1x >> (_DT_SHIFT + 1)),
            y + (k1y >> (_DT_SHIFT + 1)),
            z + (k1z >> (_DT_SHIFT + 1)),
        )
        k3x, k3y, k3z = self._deriv(
            x + (k2x >> (_DT_SHIFT + 1)),
            y + (k2y >> (_DT_SHIFT + 1)),
            z + (k2z >> (_DT_SHIFT + 1)),
        )
        k4x, k4y, k4z = self._deriv(
            x + (k3x >> _DT_SHIFT),
            y + (k3y >> _DT_SHIFT),
            z + (k3z >> _DT_SHIFT),
        )

        nx = x + (((k1x + 2 * k2x + 2 * k3x + k4x) >> _DT_SHIFT) // 6)
        ny = y + (((k1y + 2 * k2y + 2 * k3y + k4y) >> _DT_SHIFT) // 6)
        nz = z + (((k1z + 2 * k2z + 2 * k3z + k4z) >> _DT_SHIFT) // 6)

        # Coupled Li-Yorke chaotic logistic map u_{n+1} = r * u_n * (1 - u_n) with tiny z feedback
        u_pert = (u + ((nz & 0xFFFF) << 8)) & (_FP_ONE - 1)
        if u_pert <= 1024 or u_pert >= (_FP_ONE - 1024):
            u_pert = _FP_ONE >> 2
        nu = _fp_mul(self.constants.logistic_r_fp, _fp_mul(u_pert, _FP_ONE - u_pert))
        return (nx, ny, nz, nu)

    def trajectory(self, steps: int, burn_in: int = 128) -> list[tuple[int, int, int, int]]:
        """Generate `steps` post-burn-in Q16.32 states along the attractor."""
        c = self.constants
        st = (c.x0_fp, c.y0_fp, c.z0_fp, c.u0_fp)
        for _ in range(burn_in):
            st = self.step_rk4(st)
        out: list[tuple[int, int, int, int]] = []
        for _ in range(steps):
            st = self.step_rk4(st)
            out.append(st)
        return out

    def comoving_residual(
        self, observed_trajectory_xyz: list[tuple[int, int, int]], burn_in: int = 128
    ) -> list[tuple[int, int, int]]:
        """Transform observed chaotic coordinates into the instigator's co-moving frame.

        With the true constants, every tuple equals (0, 0, 0) — dead still.
        """
        ref = self.trajectory(len(observed_trajectory_xyz), burn_in=burn_in)
        return [
            (obs[0] - r[0], obs[1] - r[1], obs[2] - r[2])
            for obs, r in zip(observed_trajectory_xyz, ref)
        ]

    def whitened_port(self, state: tuple[int, int, int, int], port_min: int = 20000, port_max: int = 60999) -> int:
        """Project internal chaotic state through keyed BLAKE2s whitening to defeat Takens embedding."""
        packed = struct.pack(">qqqq", state[0], state[1], state[2], state[3])
        digest = hashlib.blake2s(packed, key=self._key[:32], digest_size=8, person=b"SHK-WHIT").digest()
        val = int.from_bytes(digest, "big")
        return port_min + (val % (port_max - port_min + 1))

    def chaotic_clock_offset_sec(self, step_idx: int, max_amp_sec: float = 1.5, burn_in: int = 128) -> float:
        """Broadband chaotic clock offset (zero single-tone FFT spike; invertible by instigator)."""
        st = self.trajectory(step_idx + 1, burn_in=burn_in)[-1]
        x_norm = max(-1.0, min(1.0, _fp_to_float(st[0]) / 25.0))
        return max_amp_sec * x_norm

    # --- Exact Reversible Triangular Lorenz-Torus Bijection (work backward to initial conditions) ---
    # Classical dissipative Lorenz has div(F) = -(sigma + 1 + beta) < 0, so naive -dt integration
    # explodes as exp(+14.6 * T). Splitting the Lorenz bilinear couplings (sigma*y, x*(rho - z), x*y)
    # across a 3-stage volume-preserving integer torus (det J == 1 mod 2^64) gives BOTH:
    #   1. Exponential Lyapunov avalanche if (sigma, rho, beta) is off by even 1 LSB, AND
    #   2. Bit-exact O(steps) inversion back to initial conditions (x0, y0, z0) for the instigator.

    @staticmethod
    def _rotl64(val: int, r: int) -> int:
        v = val & 0xFFFFFFFFFFFFFFFF
        return ((v << r) | (v >> (64 - r))) & 0xFFFFFFFFFFFFFFFF

    def _delta1(self, y: int, z: int) -> int:
        # Coupled Lorenz sigma*(y - z) + folded quadratic cross-term on 64-bit ring
        s = (self.constants.sigma_fp << 17) | 1
        mix = ((s * ((y - z) & 0xFFFFFFFFFFFFFFFF)) ^ self._rotl64(y * (z | 1), 23)) & 0xFFFFFFFFFFFFFFFF
        return self._rotl64(mix, 13)

    def _delta2(self, x_new: int, z: int) -> int:
        # Lorenz bilinear x * (rho - z) coupling on 64-bit ring
        r = (self.constants.rho_fp << 17) | 1
        rz = (r - z) & 0xFFFFFFFFFFFFFFFF
        mix = ((x_new * (rz | 1)) ^ (r * self._rotl64(x_new ^ z, 19))) & 0xFFFFFFFFFFFFFFFF
        return self._rotl64(mix, 29)

    def _delta3(self, x_new: int, y_new: int) -> int:
        # Lorenz bilinear x * y - beta coupling on 64-bit ring
        b = (self.constants.beta_fp << 17) | 1
        xy = (x_new * (y_new | 1)) & 0xFFFFFFFFFFFFFFFF
        mix = ((xy - b * (x_new ^ y_new)) ^ self._rotl64(xy, 31)) & 0xFFFFFFFFFFFFFFFF
        return self._rotl64(mix, 17)

    def evolve_reversible(
        self, initial_xyz: tuple[int, int, int], steps: int
    ) -> tuple[int, int, int]:
        """Advance a 192-bit initial condition (x0, y0, z0) forward `steps` chaotic turns."""
        M = 0xFFFFFFFFFFFFFFFF
        x, y, z = initial_xyz[0] & M, initial_xyz[1] & M, initial_xyz[2] & M
        for _ in range(steps):
            x = (x + self._delta1(y, z)) & M
            y = (y + self._delta2(x, z)) & M
            z = (z + self._delta3(x, y)) & M
        return (x, y, z)

    def rewind_to_initial(
        self, final_xyz: tuple[int, int, int], steps: int
    ) -> tuple[int, int, int]:
        """Work backward from `final_xyz` to exact initial conditions (x0, y0, z0) using (sigma, rho, beta)."""
        M = 0xFFFFFFFFFFFFFFFF
        x, y, z = final_xyz[0] & M, final_xyz[1] & M, final_xyz[2] & M
        for _ in range(steps):
            z = (z - self._delta3(x, y)) & M
            y = (y - self._delta2(x, z)) & M
            x = (x - self._delta1(y, z)) & M
        return (x, y, z)


class AriadneThread:
    """Continuous 1D reversible braid anchoring the instigator back to the Labyrinth entrance.

    While outsiders observe only disconnected (n-1)-dimensional horizon shadows,
    holding AriadneThread lets the organism spin forward `turns` chaotic crossings
    (D1 -> D2 -> D3) and unwind home (D3 -> D2 -> D1) to `entrance_xyz` with 0 bit error.
    """

    def __init__(
        self,
        master_key: bytes,
        super_epoch: int = 0,
        entrance_xyz: tuple[int, int, int] | None = None,
    ) -> None:
        self.maelstrom = LorenzMaelstrom(master_key=master_key, super_epoch=super_epoch)
        if entrance_xyz is None:
            digest = hashlib.blake2b(
                struct.pack(">Q", super_epoch & 0xFFFFFFFFFFFFFFFF),
                key=master_key[:64],
                digest_size=24,
                person=b"SHK-ARIA",
            ).digest()
            self.entrance_xyz: tuple[int, int, int] = struct.unpack(">QQQ", digest)
        else:
            M = 0xFFFFFFFFFFFFFFFF
            self.entrance_xyz = (
                entrance_xyz[0] & M,
                entrance_xyz[1] & M,
                entrance_xyz[2] & M,
            )

    def spin_forward(self, turns: int) -> tuple[int, int, int]:
        """Advance from `entrance_xyz` along the 3-strand braid for `turns` crossings."""
        return self.maelstrom.evolve_reversible(self.entrance_xyz, steps=turns)

    def unwind_to_entrance(self, current_xyz: tuple[int, int, int], turns: int) -> tuple[int, int, int]:
        """Pull Ariadne's thread in reverse crossing order (D3 -> D2 -> D1) back toward entrance."""
        return self.maelstrom.rewind_to_initial(current_xyz, steps=turns)

    def verify_thread(self, current_xyz: tuple[int, int, int], turns: int) -> bool:
        """Return True iff `current_xyz` unwinds bit-for-bit back to `entrance_xyz`."""
        return self.unwind_to_entrance(current_xyz, turns) == self.entrance_xyz


class LabyrinthEngine:
    """Deterministic keyed projection engine for shifting walls, clock warps, and dye stamps."""

    def __init__(self, master_key: bytes, config: OrganismConfig | None = None) -> None:
        if len(master_key) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        self._key = master_key
        self.config = config or OrganismConfig()

    def slot_for_tick(self, mono_tick: int) -> int:
        return mono_tick // self.config.epoch_duration_ticks

    def epoch_key(self, slot: int) -> bytes:
        """Derive a per-slot 32-byte key for MeshFrame wire MACs."""
        msg = struct.pack(">Q", slot & 0xFFFFFFFFFFFFFFFF)
        return hashlib.blake2b(msg, key=self._key[:64], digest_size=32, person=b"SHK-EPOK").digest()

    def slice_for(self, slot: int, cell_id: int = 0) -> WallSlice:
        cfg = self.config
        msg = struct.pack(">QH", slot & 0xFFFFFFFFFFFFFFFF, cell_id & 0xFFFF)
        prf = hashlib.blake2b(msg, key=self._key[:64], digest_size=32, person=b"SHK-LABY").digest()

        raw_u32, raw_iid, raw_persona, raw_phase = struct.unpack(">Q8sII", prf[:24])
        port_span = cfg.port_range_max - cfg.port_range_min + 1
        port = cfg.port_range_min + (raw_u32 % port_span)
        persona = cfg.personas[raw_persona % len(cfg.personas)]
        phase = (raw_phase / 0xFFFFFFFF) * (2.0 * math.pi)

        return WallSlice(
            slot=slot,
            cell_id=cell_id,
            port=int(port),
            ipv6_iid_hex=raw_iid.hex(),
            persona=persona,
            clock_phase_rad=phase,
        )

    def classify_wall_touch(self, *, current_slot: int, cell_id: int, dst_port: int, lookback: int = 8) -> str:
        """Classify a connection attempt against current, grace, or retired wall slots."""
        if dst_port == self.slice_for(current_slot, cell_id).port:
            return "active_wall"
        for delta in range(1, self.config.grace_past_slots + 1):
            if current_slot - delta >= 0 and dst_port == self.slice_for(current_slot - delta, cell_id).port:
                return "grace_wall"
        for delta in range(self.config.grace_past_slots + 1, lookback + 1):
            if current_slot - delta >= 0 and dst_port == self.slice_for(current_slot - delta, cell_id).port:
                return "tripwire_retired_wall"
        return "dark_wall"

    def navidson_survey(
        self,
        *,
        mono_delta_ns: int,
        claimed_delta_ns: int,
        tolerance_ns: int = 50_000_000,
        current_slot: int | None = None,
        cell_id: int = 0,
        dst_port: int | None = None,
    ) -> NavidsonSurvey:
        """Measure interior-vs-exterior metric discrepancy ('5/8 of an inch' Navidson gauge).

        Catches unannounced leap-second steps (`1_000_000_000 ns`), sustained 24-hour leap-smears
        (`~11.57 ppm` drag), NTP rollback/spoofing, and probes touching vanished Labyrinth doorways.
        """
        if tolerance_ns <= 0:
            raise ValueError("tolerance_ns must be positive")
        disc = int(mono_delta_ns) - int(claimed_delta_ns)
        denom = max(1, abs(int(mono_delta_ns)))
        ppm = round((abs(disc) / denom) * 1_000_000.0, 6)
        ratio = round(abs(disc) / float(tolerance_ns), 6)
        vanished = False
        if current_slot is not None and dst_port is not None:
            vanished = (
                self.classify_wall_touch(
                    current_slot=current_slot,
                    cell_id=cell_id,
                    dst_port=dst_port,
                )
                == "tripwire_retired_wall"
            )
        return NavidsonSurvey(
            mono_delta_ns=int(mono_delta_ns),
            claimed_delta_ns=int(claimed_delta_ns),
            discrepancy_ns=disc,
            ppm_skew=ppm,
            five_eighths_ratio=ratio,
            vanished_hallway=vanished,
            anomaly=(ratio >= NAVIDSON_FIVE_EIGHTHS) or vanished,
        )

    # --- Broken-Clock Watermark: t' = t + A * sin(omega * t + phi_cell) ---

    def virtual_time(self, real_sec: float, *, slot: int, cell_id: int) -> float:
        cfg = self.config
        omega = (2.0 * math.pi) / cfg.clock_warp_period_sec
        # Keep A*omega < 0.8 so dt'/dt > 0 everywhere (strictly monotonic & invertible!)
        amp = min(cfg.clock_warp_amp_sec, 0.75 / omega)
        phi = self.slice_for(slot, cell_id).clock_phase_rad
        return real_sec + amp * math.sin(omega * real_sec + phi)

    def real_time_from_virtual(self, virt_sec: float, *, slot: int, cell_id: int) -> float:
        """Invert t' = f(t) to machine precision via Newton-Raphson."""
        cfg = self.config
        omega = (2.0 * math.pi) / cfg.clock_warp_period_sec
        amp = min(cfg.clock_warp_amp_sec, 0.75 / omega)
        phi = self.slice_for(slot, cell_id).clock_phase_rad
        t = virt_sec
        for _ in range(12):
            err = (t + amp * math.sin(omega * t + phi)) - virt_sec
            deriv = 1.0 + amp * omega * math.cos(omega * t + phi)
            t -= err / deriv
            if abs(err) < 1e-12:
                break
        return t

    def watermark_score(self, arrival_real_secs: list[float], *, slot: int, cell_id: int) -> float:
        """Return Pearson correlation [-1..1] between observed inter-arrival jitter and cell's warp curve.

        A sleeper/implant inside `cell_id` sleeping fixed virtual intervals Delta produces
        real arrivals whose jitter correlates near +1.0 with that cell's inverse warp.
        """
        if len(arrival_real_secs) < 4:
            return 0.0
        cfg = self.config
        omega = (2.0 * math.pi) / cfg.clock_warp_period_sec
        phi = self.slice_for(slot, cell_id).clock_phase_rad

        real_deltas = [arrival_real_secs[i + 1] - arrival_real_secs[i] for i in range(len(arrival_real_secs) - 1)]
        pred_modulation = [
            -(math.sin(omega * arrival_real_secs[i + 1] + phi) - math.sin(omega * arrival_real_secs[i] + phi))
            for i in range(len(arrival_real_secs) - 1)
        ]

        mean_d = sum(real_deltas) / len(real_deltas)
        mean_p = sum(pred_modulation) / len(pred_modulation)
        num = sum((d - mean_d) * (p - mean_p) for d, p in zip(real_deltas, pred_modulation))
        den_d = math.sqrt(sum((d - mean_d) ** 2 for d in real_deltas))
        den_p = math.sqrt(sum((p - mean_p) ** 2 for p in pred_modulation))
        if den_d < 1e-12 or den_p < 1e-12:
            return 0.0
        return round(num / (den_d * den_p), 6)

    # --- RFC 9562 UUIDv8 / UUIDv4-Camouflaged Cryptographic UV Dye-Packs ---

    _DYE_MODES: tuple[DyeMode, ...] = ("v8_legacy", "v8_whitened", "v4_camouflaged")
    _TAG60_MASK: int = (1 << 60) - 1
    _HDR62_MASK: int = (1 << 62) - 1

    def mint_dye_uuid(
        self,
        *,
        cell_id: int,
        slot: int,
        nonce14: int = 0,
        mode: DyeMode = "v8_legacy",
    ) -> DyeStamp:
        """Mint a valid RFC 9562 Dye-Pack UUID (`v8_legacy`, `v8_whitened`, or `v4_camouflaged`)."""
        if mode not in self._DYE_MODES:
            raise ValueError(f"Unsupported dye mode: {mode!r}")

        c16 = cell_id & 0xFFFF
        s32 = slot & 0xFFFFFFFF
        n14 = nonce14 & 0x3FFF
        plain_hdr62 = (c16 << 46) | (s32 << 14) | n14

        tag60 = self._dye_tag60(c16, s32, n14, mode=mode)
        if mode == "v8_legacy":
            hdr62 = plain_hdr62
            version = 0x8
        elif mode == "v8_whitened":
            hdr62 = plain_hdr62 ^ self._dye_mask62(tag60)
            version = 0x8
        else:
            hdr62 = plain_hdr62 ^ self._dye_mask62(tag60)
            version = 0x4

        # Layout (128 bits):
        # bits 127..80 (48 bits): hdr62[61..14]
        # bits 79..76  (4 bits) : version (0x8 or 0x4)
        # bits 75..64  (12 bits): hdr62[13..2]
        # bits 63..62  (2 bits) : variant = 0b10 (RFC 9562 / RFC 4122)
        # bits 61..60  (2 bits) : hdr62[1..0]
        # bits 59..0   (60 bits): keyed BLAKE2s tag60
        custom_a = (hdr62 >> 14) & 0xFFFFFFFFFFFF
        ver_and_b = (version << 12) | ((hdr62 >> 2) & 0xFFF)
        var_and_c = (0b10 << 62) | ((hdr62 & 0b11) << 60) | tag60
        int128 = (custom_a << 80) | (ver_and_b << 64) | var_and_c
        u = str(uuid.UUID(int=int128))
        return DyeStamp(uuid_str=u, cell_id=c16, slot=s32, nonce14=n14, mode=mode)

    def verify_dye_uuid(
        self,
        candidate: str,
        mode: DyeMode | None = None,
    ) -> DyeStamp | None:
        """Verify an RFC 9562 Dye-Pack UUID; return DyeStamp iff the 60-bit BLAKE2s tag matches."""
        if mode is not None and mode not in self._DYE_MODES:
            raise ValueError(f"Unsupported dye mode: {mode!r}")

        try:
            u = uuid.UUID(candidate)
        except (ValueError, AttributeError, TypeError):
            return None
        if u.variant != uuid.RFC_4122:
            return None

        val = u.int
        custom_a = (val >> 80) & 0xFFFFFFFFFFFF
        ver_and_b = (val >> 64) & 0xFFFF
        var_and_c = val & 0xFFFFFFFFFFFFFFFF
        hdr62 = (custom_a << 14) | ((ver_and_b & 0xFFF) << 2) | ((var_and_c >> 60) & 0b11)
        tag60 = var_and_c & self._TAG60_MASK

        if mode is not None:
            modes_to_check: tuple[DyeMode, ...] = (mode,)
        elif u.version == 8:
            modes_to_check = ("v8_whitened", "v8_legacy")
        elif u.version == 4:
            modes_to_check = ("v4_camouflaged",)
        else:
            return None

        for cand_mode in modes_to_check:
            expected_version = 4 if cand_mode == "v4_camouflaged" else 8
            if u.version != expected_version:
                continue
            if cand_mode == "v8_legacy":
                plain_hdr62 = hdr62
            else:
                plain_hdr62 = hdr62 ^ self._dye_mask62(tag60)
            c16 = (plain_hdr62 >> 46) & 0xFFFF
            s32 = (plain_hdr62 >> 14) & 0xFFFFFFFF
            n14 = plain_hdr62 & 0x3FFF
            expected_tag = self._dye_tag60(c16, s32, n14, mode=cand_mode)
            if hmac.compare_digest(tag60.to_bytes(8, "big"), expected_tag.to_bytes(8, "big")):
                return DyeStamp(
                    uuid_str=str(u),
                    cell_id=c16,
                    slot=s32,
                    nonce14=n14,
                    mode=cand_mode,
                )
        return None

    def _dye_tag60(self, c16: int, s32: int, n14: int, *, mode: DyeMode = "v8_legacy") -> int:
        if mode == "v8_legacy":
            person = b"SHK-DYE8"
        elif mode == "v8_whitened":
            person = b"SHK-DYEW"
        elif mode == "v4_camouflaged":
            person = b"SHK-DYE4"
        else:
            raise ValueError(f"Unsupported dye mode: {mode!r}")
        hdr = struct.pack(">HIH", c16, s32, n14)
        digest = hashlib.blake2s(hdr, key=self._key[:32], digest_size=8, person=person).digest()
        return int.from_bytes(digest, "big") & self._TAG60_MASK

    def _dye_mask62(self, tag60: int) -> int:
        digest = hashlib.blake2s(
            tag60.to_bytes(8, "big"),
            key=self._key[:32],
            digest_size=8,
            person=b"SHK-MASK",
        ).digest()
        return int.from_bytes(digest, "big") & self._HDR62_MASK
