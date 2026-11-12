"""Swarmable Spore Onboarding & Declared-Consent Mesh Grafting (`organism/spore.py`).

"Like IoT, used for good not evil":
  1. Zero vendor cloud, zero accounts, zero ambient capture: nodes join solely
     via short-lived, single-use physical/OOB `SporeTicket` introductions
     (QR / USB / NFC / local link).
  2. Sovereign child identity: joining derives a pairwise edge key without ever
     handing parent master secrets to the new puck or granting parent root
     control over the child.
  3. Declared consent & open exit: every kinship edge is explicit, capability-
     scoped (bitmask of what signals cross the membrane), and unilaterally
     revocable by either side at any tick (`sever_edge`).
  4. Plug-and-play organ discovery: sensors (`ESP32` RF pucks), wire gates,
     witnesses, and steward relays auto-compose from a 16-bit capability mask.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
from dataclasses import dataclass
from enum import IntFlag

from .config import OrganismConfig


class OrganCapability(IntFlag):
    SENSE_RF = 1 << 0          # Passive Wi-Fi / BLE / 802.15.4 / Sub-GHz sweep
    GATE_WIRE = 1 << 1         # Inline PF / FPGA packet referee
    WITNESS_LEDGER = 1 << 2    # Append-only Umbra causal storage
    AIRLOCK_PARSE = 1 << 3     # Boxed N-version file/stream dissector
    MANIFOLD_SCORER = 1 << 4   # Local VAE / survival / convergence engine
    EXOSOME_PEER = 1 << 5      # Horizontal antibody exchange (zero raw traffic)
    STEWARD_ALERT = 1 << 6     # Receives kinship convergence pings for care circle


@dataclass(frozen=True)
class SporeTicket:
    parent_node_id: str
    issued_slot: int
    expires_slot: int
    allowed_caps: int
    nonce_hex: str
    token_mac_hex: str

    def to_compact_uri(self) -> str:
        payload = json.dumps(
            {
                "c": int(self.allowed_caps),
                "e": self.expires_slot,
                "i": self.issued_slot,
                "m": self.token_mac_hex,
                "n": self.nonce_hex,
                "p": self.parent_node_id,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        return f"shriek-spore://v2/{b64}"

    @classmethod
    def from_compact_uri(cls, uri: str) -> SporeTicket:
        prefix = "shriek-spore://v2/"
        if not uri.startswith(prefix):
            raise ValueError("Unsupported spore URI scheme")
        b64 = uri[len(prefix) :]
        pad = "=" * ((4 - len(b64) % 4) % 4)
        raw = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
        return cls(
            parent_node_id=str(raw["p"]),
            issued_slot=int(raw["i"]),
            expires_slot=int(raw["e"]),
            allowed_caps=int(raw["c"]),
            nonce_hex=str(raw["n"]),
            token_mac_hex=str(raw["m"]),
        )


@dataclass(frozen=True)
class KinshipEdge:
    peer_node_id: str
    capabilities: OrganCapability
    established_slot: int
    pairwise_key_hex: str        # Scoped strictly to this single dyad
    active: bool = True


class SporeSwarm:
    """Manages zero-cloud spore introductions, auto-grafting organs, and declared-consent edges."""

    def __init__(
        self,
        *,
        node_id: str,
        node_secret: bytes,
        capabilities: OrganCapability,
        config: OrganismConfig | None = None,
    ) -> None:
        if len(node_secret) < 16:
            raise ValueError("node_secret must be >= 16 bytes")
        self.node_id = node_id
        self._secret = node_secret
        self.capabilities = capabilities
        self.config = config or OrganismConfig()
        self._consumed_nonces: set[str] = set()
        self.edges: dict[str, KinshipEdge] = {}

    def mint_spore_ticket(
        self,
        *,
        current_slot: int,
        ttl_slots: int = 15,
        allowed_caps: OrganCapability = OrganCapability.SENSE_RF | OrganCapability.EXOSOME_PEER,
        entropy_seed: bytes = b"default-oob-seed",
    ) -> SporeTicket:
        if ttl_slots <= 0:
            raise ValueError("ttl_slots must be positive")
        expires = current_slot + ttl_slots
        nonce_hex = hashlib.blake2s(
            entropy_seed + struct.pack(">Q", current_slot),
            key=self._secret[:32],
            digest_size=8,
            person=b"SHK-NONC",
        ).hexdigest()
        mac_hex = self._ticket_mac(self.node_id, current_slot, expires, int(allowed_caps), nonce_hex)
        return SporeTicket(
            parent_node_id=self.node_id,
            issued_slot=current_slot,
            expires_slot=expires,
            allowed_caps=int(allowed_caps),
            nonce_hex=nonce_hex,
            token_mac_hex=mac_hex,
        )

    def accept_graft(
        self,
        ticket: SporeTicket,
        *,
        child_node_id: str,
        child_pubkey_hex: str,
        requested_caps: OrganCapability,
        current_slot: int,
    ) -> KinshipEdge:
        """Redeem a single-use SporeTicket and establish a capability-scoped pairwise edge."""
        if ticket.parent_node_id != self.node_id:
            raise ValueError("Ticket was not issued by this node")
        if current_slot < ticket.issued_slot or current_slot > ticket.expires_slot:
            raise ValueError("SporeTicket expired or outside causal slot window")
        if ticket.nonce_hex in self._consumed_nonces:
            raise ValueError("SporeTicket already redeemed (single-use enforced)")

        expected_mac = self._ticket_mac(
            ticket.parent_node_id,
            ticket.issued_slot,
            ticket.expires_slot,
            ticket.allowed_caps,
            ticket.nonce_hex,
        )
        if not hmac.compare_digest(ticket.token_mac_hex, expected_mac):
            raise ValueError("SporeTicket MAC invalid")

        # Negotiated capabilities = intersection of ticket allowance and child organ hardware
        granted_bits = int(requested_caps) & int(ticket.allowed_caps)
        if granted_bits == 0:
            raise ValueError("Zero overlapping capabilities between ticket and child organ")

        self._consumed_nonces.add(ticket.nonce_hex)

        # Derive pairwise dyad key — child never learns parent's _secret or other peers' keys
        kdf_material = f"{self.node_id}|{child_node_id}|{child_pubkey_hex}|{ticket.nonce_hex}".encode("utf-8")
        pairwise_hex = hashlib.blake2b(
            kdf_material, key=self._secret[:64], digest_size=32, person=b"SHK-DYAD"
        ).hexdigest()

        edge = KinshipEdge(
            peer_node_id=child_node_id,
            capabilities=OrganCapability(granted_bits),
            established_slot=current_slot,
            pairwise_key_hex=pairwise_hex,
            active=True,
        )
        self.edges[child_node_id] = edge
        return edge

    def sever_edge(self, peer_node_id: str) -> bool:
        """Unilateral declared-consent exit: immediately revokes pairwise edge without side effects."""
        existing = self.edges.get(peer_node_id)
        if existing is None or not existing.active:
            return False
        self.edges[peer_node_id] = KinshipEdge(
            peer_node_id=existing.peer_node_id,
            capabilities=existing.capabilities,
            established_slot=existing.established_slot,
            pairwise_key_hex="0" * 64,
            active=False,
        )
        return True

    def active_organs(self, capability: OrganCapability) -> list[KinshipEdge]:
        return [
            e for e in self.edges.values() if e.active and (e.capabilities & capability) == capability
        ]

    def _ticket_mac(self, parent: str, issued: int, expires: int, caps: int, nonce_hex: str) -> str:
        msg = f"{parent}|{issued}|{expires}|{caps}|{nonce_hex}".encode("utf-8")
        return hashlib.blake2s(msg, key=self._secret[:32], digest_size=16, person=b"SHK-SPOR").hexdigest()
