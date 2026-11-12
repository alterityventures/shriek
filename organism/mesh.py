"""Binary Stigmergic Mesh Frame — exact 96-byte zero-prose wire packet.

Mesh peers exchange fixed-width numeric/digest frames over LoRa, Reticulum,
serial diodes, or fiber. Because the wire format contains zero variable-length
or text fields, prompt-injection contagion and recursive summary collapse
cannot propagate across the mesh.
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass
from enum import IntEnum

MAGIC = b"SHK"
WIRE_VERSION = 2
FRAME_BYTES = 96
MAC_BYTES = 10

# 3s (3) + B (1) + B (1) + B (1) + H (2) + 8s (8) + I (4) + Q (8) + 5h (10) + 16b (16) + 32s (32) + 10s (10) = 96
WIRE_STRUCT = struct.Struct(">3sBBBH8sIQ5h16b32s10s")
assert WIRE_STRUCT.size == FRAME_BYTES, f"Expected {FRAME_BYTES}B, got {WIRE_STRUCT.size}B"


class FrameKind(IntEnum):
    OBSERVATION = 1
    CONVERGENCE = 2
    DYE_BURN = 3
    HEARTBEAT = 4


class DomainKind(IntEnum):
    RF = 1
    WIRE = 2
    HOST = 3
    AIRLOCK = 4
    IDENTITY = 5
    POWER = 6


def _float_to_q88(val: float) -> int:
    scaled = int(round(val * 256.0))
    return max(-32768, min(32767, scaled))


def _q88_to_float(raw: int) -> float:
    return round(raw / 256.0, 4)


def _compute_mac10(epoch_key: bytes, body86: bytes) -> bytes:
    h = hashlib.blake2s(body86, key=epoch_key[:32], digest_size=MAC_BYTES, person=b"SHK-MESH")
    return h.digest()


@dataclass(frozen=True)
class MeshFrame:
    frame_kind: FrameKind
    domain: DomainKind
    flags: int
    node_id: bytes                       # 8 bytes
    boot_epoch: int
    mono_tick: int
    axes_z: tuple[float, float, float, float, float]
    latent_sketch: tuple[int, ...]       # 16 signed int8 values [-128..127]
    evidence_ref: bytes = b"\x00" * 32   # 32-byte digest

    def pack(self, epoch_key: bytes) -> bytes:
        if len(self.node_id) != 8:
            raise ValueError(f"node_id must be 8 bytes, got {len(self.node_id)}")
        if len(self.axes_z) != 5:
            raise ValueError(f"axes_z must have 5 elements, got {len(self.axes_z)}")
        if len(self.latent_sketch) != 16:
            raise ValueError(f"latent_sketch must have 16 int8 elements, got {len(self.latent_sketch)}")
        if len(self.evidence_ref) != 32:
            raise ValueError(f"evidence_ref must be 32 bytes, got {len(self.evidence_ref)}")
        if not epoch_key:
            raise ValueError("epoch_key must be non-empty")

        q_axes = [_float_to_q88(v) for v in self.axes_z]
        clamped_lat = [max(-128, min(127, int(v))) for v in self.latent_sketch]

        prelim = WIRE_STRUCT.pack(
            MAGIC,
            WIRE_VERSION,
            int(self.frame_kind),
            int(self.domain),
            self.flags & 0xFFFF,
            self.node_id,
            self.boot_epoch & 0xFFFFFFFF,
            self.mono_tick & 0xFFFFFFFFFFFFFFFF,
            *q_axes,
            *clamped_lat,
            self.evidence_ref,
            b"\x00" * MAC_BYTES,
        )
        body86 = prelim[:-MAC_BYTES]
        tag10 = _compute_mac10(epoch_key, body86)
        return body86 + tag10

    @classmethod
    def unpack(cls, raw: bytes, epoch_key: bytes) -> MeshFrame:
        if len(raw) != FRAME_BYTES:
            raise ValueError(f"Invalid MeshFrame size {len(raw)} != {FRAME_BYTES}")
        body86, tag10 = raw[:-MAC_BYTES], raw[-MAC_BYTES:]
        expected = _compute_mac10(epoch_key, body86)
        if not hmac.compare_digest(tag10, expected):
            raise ValueError("MeshFrame MAC verification failed")

        unpacked = WIRE_STRUCT.unpack(raw)
        magic, ver, fkind, dom, flags, node_id, boot_epoch, mono_tick = unpacked[:8]
        if magic != MAGIC or ver != WIRE_VERSION:
            raise ValueError(f"Unsupported frame header magic={magic!r} ver={ver}")

        q_axes = unpacked[8:13]
        latent = unpacked[13:29]
        ev_ref = unpacked[29]

        return cls(
            frame_kind=FrameKind(fkind),
            domain=DomainKind(dom),
            flags=int(flags),
            node_id=bytes(node_id),
            boot_epoch=int(boot_epoch),
            mono_tick=int(mono_tick),
            axes_z=tuple(_q88_to_float(x) for x in q_axes),  # type: ignore[arg-type]
            latent_sketch=tuple(int(x) for x in latent),
            evidence_ref=bytes(ev_ref),
        )
