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

from .config import OrganismConfig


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


class LabyrinthEngine:
    """Deterministic keyed projection engine for shifting walls, clock warps, and dye stamps."""

    def __init__(self, master_key: bytes, config: OrganismConfig | None = None) -> None:
        if len(master_key) < 16:
            raise ValueError("master_key must be at least 16 bytes")
        self._key = master_key
        self.config = config or OrganismConfig()

    def slot_for_tick(self, mono_tick: int) -> int:
        return mono_tick // self.config.epoch_duration_ticks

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

    # --- RFC 9562 UUIDv8 Cryptographic UV Dye-Packs ---

    def mint_dye_uuid(self, *, cell_id: int, slot: int, nonce14: int = 0) -> DyeStamp:
        """Mint a valid RFC 9562 UUIDv8 embedding (cell_id:16, slot:32, nonce:14, tag:60)."""
        c16 = cell_id & 0xFFFF
        s32 = slot & 0xFFFFFFFF
        n14 = nonce14 & 0x3FFF
        tag60 = self._dye_tag60(c16, s32, n14)

        # Layout (128 bits):
        # bits 127..80 (48 bits): c16 (16) || s32 (32)
        # bits 79..76  (4 bits) : version = 0x8 (UUIDv8)
        # bits 75..64  (12 bits): high 12 bits of n14
        # bits 63..62  (2 bits) : variant = 0b10
        # bits 61..60  (2 bits) : low 2 bits of n14
        # bits 59..0   (60 bits): keyed BLAKE2s tag60
        custom_a = (c16 << 32) | s32
        ver_and_b = (0x8 << 12) | ((n14 >> 2) & 0xFFF)
        var_and_c = (0b10 << 62) | ((n14 & 0b11) << 60) | tag60
        int128 = (custom_a << 80) | (ver_and_b << 64) | var_and_c
        u = str(uuid.UUID(int=int128))
        return DyeStamp(uuid_str=u, cell_id=c16, slot=s32, nonce14=n14)

    def verify_dye_uuid(self, candidate: str) -> DyeStamp | None:
        """Verify an RFC 9562 UUIDv8 string; return DyeStamp iff the 60-bit HMAC tag matches."""
        try:
            u = uuid.UUID(candidate)
        except ValueError:
            return None
        if u.version != 8 or u.variant != uuid.RFC_4122:
            return None

        val = u.int
        custom_a = (val >> 80) & 0xFFFFFFFFFFFF
        ver_and_b = (val >> 64) & 0xFFFF
        var_and_c = val & 0xFFFFFFFFFFFFFFFF

        c16 = (custom_a >> 32) & 0xFFFF
        s32 = custom_a & 0xFFFFFFFF
        n14 = ((ver_and_b & 0xFFF) << 2) | ((var_and_c >> 60) & 0b11)
        tag60 = var_and_c & ((1 << 60) - 1)

        expected = self._dye_tag60(c16, s32, n14)
        if not hmac.compare_digest(tag60.to_bytes(8, "big"), expected.to_bytes(8, "big")):
            return None
        return DyeStamp(uuid_str=str(u), cell_id=c16, slot=s32, nonce14=n14)

    def _dye_tag60(self, c16: int, s32: int, n14: int) -> int:
        hdr = struct.pack(">HIH", c16, s32, n14)
        digest = hashlib.blake2s(hdr, key=self._key[:32], digest_size=8, person=b"SHK-DYE8").digest()
        return int.from_bytes(digest, "big") & ((1 << 60) - 1)
