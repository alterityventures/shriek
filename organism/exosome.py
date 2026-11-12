"""Horizontal Inter-Organism Learning — Exosome Exchange & Thymic Negative Selection.

Allows separate organisms across allied sites to share adaptive immunity
(anomaly latent centroids, burned dye digests) without sharing raw private
telemetry and without allowing a compromised peer to cause autoimmune false
positives or poison local manifold priors.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
from dataclasses import dataclass
from typing import Sequence

from .config import OrganismConfig


def _l2_norm(vec: Sequence[float]) -> float:
    return math.sqrt(sum(x * x for x in vec))


def _euclidean(a: Sequence[float], b: Sequence[float]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def _clip_vector(vec: Sequence[float], max_norm: float) -> tuple[float, ...]:
    n = _l2_norm(vec)
    if n <= max_norm or n == 0.0:
        return tuple(round(float(x), 6) for x in vec)
    scale = max_norm / n
    return tuple(round(float(x) * scale, 6) for x in vec)


@dataclass(frozen=True)
class Exosome:
    sender_id: str
    epoch_slot: int
    kind: str                        # 'anomaly_centroid' | 'dye_burn'
    centroid: tuple[float, ...]
    match_radius: float
    indicator_digest: str
    signature_hex: str

    @classmethod
    def sign_new(
        cls,
        *,
        peer_key: bytes,
        sender_id: str,
        epoch_slot: int,
        kind: str,
        centroid: Sequence[float],
        match_radius: float,
        indicator_digest: str = "",
    ) -> Exosome:
        c_tup = tuple(round(float(x), 6) for x in centroid)
        sig = cls._compute_sig(peer_key, sender_id, epoch_slot, kind, c_tup, match_radius, indicator_digest)
        return cls(
            sender_id=sender_id,
            epoch_slot=epoch_slot,
            kind=kind,
            centroid=c_tup,
            match_radius=round(float(match_radius), 6),
            indicator_digest=indicator_digest,
            signature_hex=sig,
        )

    def verify_signature(self, peer_key: bytes) -> bool:
        expected = self._compute_sig(
            peer_key,
            self.sender_id,
            self.epoch_slot,
            self.kind,
            self.centroid,
            self.match_radius,
            self.indicator_digest,
        )
        return hmac.compare_digest(self.signature_hex, expected)

    @staticmethod
    def _compute_sig(
        peer_key: bytes,
        sender_id: str,
        epoch_slot: int,
        kind: str,
        centroid: tuple[float, ...],
        match_radius: float,
        indicator_digest: str,
    ) -> str:
        canonical = json.dumps(
            {
                "c": centroid,
                "d": indicator_digest,
                "e": epoch_slot,
                "k": kind,
                "r": round(float(match_radius), 6),
                "s": sender_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.blake2s(canonical, key=peer_key[:32], digest_size=16, person=b"SHK-EXOS").hexdigest()


class ThymusGate:
    """Lymph-node quarantine & negative-selection filter for incoming peer Exosomes."""

    def __init__(self, config: OrganismConfig | None = None) -> None:
        self.config = config or OrganismConfig()
        self.repertoire: list[Exosome] = []
        self.burned_indicators: set[str] = set()

    def evaluate_and_integrate(
        self,
        exosome: Exosome,
        *,
        peer_key: bytes,
        clean_self_windows: Sequence[Sequence[float]],
    ) -> tuple[bool, str]:
        """Verify, norm-clip, and run thymic negative selection against clean self history."""
        if not exosome.verify_signature(peer_key):
            return (False, "rejected:bad_signature")

        if exosome.kind == "dye_burn":
            if len(exosome.indicator_digest) < 16:
                return (False, "rejected:invalid_indicator_digest")
            self.burned_indicators.add(exosome.indicator_digest)
            return (True, "integrated:dye_burn")

        if exosome.kind != "anomaly_centroid":
            return (False, f"rejected:unsupported_kind:{exosome.kind}")

        if not exosome.centroid:
            return (False, "rejected:empty_centroid")

        # 1. Byzantine L2 norm clip so no captured peer can push extreme coordinates
        clipped = _clip_vector(exosome.centroid, self.config.max_exosome_l2_norm)
        radius = min(exosome.match_radius, self.config.default_match_radius * 2.0)
        if radius <= 0.0:
            return (False, "rejected:non_positive_radius")

        # 2. Thymic negative selection: test candidate antibody against clean self-tissue
        if clean_self_windows:
            dim = len(clipped)
            valid_self = [w for w in clean_self_windows if len(w) == dim]
            if valid_self:
                self_hits = sum(1 for w in valid_self if _euclidean(clipped, w) <= radius)
                self_fpr = self_hits / len(valid_self)
                if self_fpr > self.config.max_self_fpr:
                    return (False, f"rejected:autoimmune_self_reactivity:fpr={self_fpr:.4f}")

        sanitized = Exosome(
            sender_id=exosome.sender_id,
            epoch_slot=exosome.epoch_slot,
            kind=exosome.kind,
            centroid=clipped,
            match_radius=radius,
            indicator_digest=exosome.indicator_digest,
            signature_hex=exosome.signature_hex,
        )
        self.repertoire.append(sanitized)
        return (True, "integrated:anomaly_centroid")

    def matches_repertoire(self, window_vec: Sequence[float]) -> list[Exosome]:
        """Return any integrated peer antibodies triggered by `window_vec`."""
        return [
            exo
            for exo in self.repertoire
            if len(exo.centroid) == len(window_vec) and _euclidean(exo.centroid, window_vec) <= exo.match_radius
        ]
