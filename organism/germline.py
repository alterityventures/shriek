"""Conserved Germline Ledger — append-only Umbra causal chain & provenance wall.

Enforces three non-negotiable germline laws in storage physics rather than
prompt conventions:
  1. Append-only immutability: SQLite BEFORE UPDATE / BEFORE DELETE triggers
     abort any mutation or deletion of recorded events.
  2. Never trust a clock: ordering is anchored on (boot_epoch, mono_tick,
     prev_hash, peer_anchor_hash). Wall-clock `claimed_ts_ns` is stored strictly
     as an unverified claim; inversions or skew light up `clock_discord`.
  3. Hard provenance separation: rows carry `provenance` in
     {'observed', 'inferred', 'synthesized'}. `query_evidence()` enforces
     `provenance = 'observed'` in the data-access layer so synthetic WACGAN rows
     and model inferences can NEVER contaminate evidential exports or re-enter
     primary baseline training.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import OrganismConfig

VALID_PROVENANCES = frozenset({"observed", "inferred", "synthesized"})
GENESIS_HASH = "0" * 64


class ProvenanceError(ValueError):
    """Raised when an invalid or disallowed provenance class is supplied."""


class TamperError(RuntimeError):
    """Raised when causal hash-chain verification detects tampering or gaps."""


@dataclass(frozen=True)
class CausalEvent:
    seq: int
    boot_epoch: int
    mono_tick: int
    claimed_ts_ns: int | None
    clock_discord: bool
    actor: str
    action: str
    target: str | None
    domain: str
    provenance: str
    umbra_grade: str
    peer_anchor_hash: str | None
    payload: dict[str, Any]
    prev_hash: str
    event_hash: str


def _canonical_digest(
    person: bytes,
    prev_hash: str,
    boot_epoch: int,
    mono_tick: int,
    claimed_ts_ns: int | None,
    actor: str,
    action: str,
    target: str | None,
    domain: str,
    provenance: str,
    umbra_grade: str,
    peer_anchor_hash: str | None,
    payload_json: str,
) -> str:
    h = hashlib.blake2b(digest_size=32, person=person[:16])
    record = "|".join(
        [
            prev_hash,
            str(boot_epoch),
            str(mono_tick),
            "" if claimed_ts_ns is None else str(claimed_ts_ns),
            actor,
            action,
            "" if target is None else target,
            domain,
            provenance,
            umbra_grade,
            "" if peer_anchor_hash is None else peer_anchor_hash,
            payload_json,
        ]
    )
    h.update(record.encode("utf-8"))
    return h.hexdigest()


class GermlineLedger:
    """Append-only causal event store with cryptographic hash chaining."""

    def __init__(self, db_path: str | Path = ":memory:", config: OrganismConfig | None = None) -> None:
        self.config = config or OrganismConfig()
        self._conn = sqlite3.connect(str(db_path))
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS germline_events (
                seq              INTEGER PRIMARY KEY AUTOINCREMENT,
                boot_epoch       INTEGER NOT NULL CHECK (boot_epoch >= 0),
                mono_tick        INTEGER NOT NULL CHECK (mono_tick >= 0),
                claimed_ts_ns    INTEGER,
                clock_discord    INTEGER NOT NULL CHECK (clock_discord IN (0, 1)),
                actor            TEXT NOT NULL,
                action           TEXT NOT NULL,
                target           TEXT,
                domain           TEXT NOT NULL,
                provenance       TEXT NOT NULL CHECK (provenance IN ('observed', 'inferred', 'synthesized')),
                umbra_grade      TEXT NOT NULL CHECK (umbra_grade IN ('A', 'B', 'C', 'D', 'E')),
                peer_anchor_hash TEXT,
                payload_json     TEXT NOT NULL,
                prev_hash        TEXT NOT NULL,
                event_hash       TEXT NOT NULL UNIQUE
            );

            CREATE TRIGGER IF NOT EXISTS prevent_germline_update
            BEFORE UPDATE ON germline_events
            BEGIN
                SELECT RAISE(ABORT, 'GERMLINE_IMMUTABLE: UPDATE forbidden on germline_events');
            END;

            CREATE TRIGGER IF NOT EXISTS prevent_germline_delete
            BEFORE DELETE ON germline_events
            BEGIN
                SELECT RAISE(ABORT, 'GERMLINE_IMMUTABLE: DELETE forbidden on germline_events');
            END;
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def tip(self) -> tuple[int, int, int, str]:
        """Return (seq, boot_epoch, mono_tick, event_hash) of the chain tip."""
        row = self._conn.execute(
            "SELECT seq, boot_epoch, mono_tick, event_hash FROM germline_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return (0, 0, 0, GENESIS_HASH)
        return (int(row["seq"]), int(row["boot_epoch"]), int(row["mono_tick"]), str(row["event_hash"]))

    def append(
        self,
        *,
        boot_epoch: int,
        mono_tick: int,
        actor: str,
        action: str,
        domain: str,
        provenance: str = "observed",
        target: str | None = None,
        claimed_ts_ns: int | None = None,
        umbra_grade: str = "C",
        peer_anchor_hash: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> CausalEvent:
        if provenance not in VALID_PROVENANCES:
            raise ProvenanceError(f"Invalid provenance '{provenance}'; expected one of {sorted(VALID_PROVENANCES)}")

        last_seq, last_epoch, last_tick, prev_hash = self.tip()
        if last_seq > 0:
            if boot_epoch < last_epoch:
                raise TamperError(f"boot_epoch regression: {boot_epoch} < {last_epoch}")
            if boot_epoch == last_epoch and mono_tick < last_tick:
                raise TamperError(f"mono_tick regression within epoch {boot_epoch}: {mono_tick} < {last_tick}")

        # Detect wall-clock fabrication / strip / backward step relative to previous observed claim
        clock_discord = False
        if claimed_ts_ns is not None:
            if claimed_ts_ns <= 0:
                clock_discord = True
            else:
                prev_claim_row = self._conn.execute(
                    "SELECT claimed_ts_ns, boot_epoch, mono_tick FROM germline_events "
                    "WHERE claimed_ts_ns IS NOT NULL ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                if prev_claim_row is not None:
                    prev_claim = int(prev_claim_row["claimed_ts_ns"])
                    if claimed_ts_ns < prev_claim:
                        clock_discord = True
                    elif int(prev_claim_row["boot_epoch"]) == boot_epoch:
                        mono_delta = mono_tick - int(prev_claim_row["mono_tick"])
                        claim_delta = claimed_ts_ns - prev_claim
                        if abs(claim_delta - mono_delta) > self.config.max_claimed_skew_ticks:
                            clock_discord = True

        payload_obj = payload or {}
        payload_json = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"))
        ev_hash = _canonical_digest(
            self.config.hash_person,
            prev_hash,
            boot_epoch,
            mono_tick,
            claimed_ts_ns,
            actor,
            action,
            target,
            domain,
            provenance,
            umbra_grade,
            peer_anchor_hash,
            payload_json,
        )

        cur = self._conn.execute(
            """
            INSERT INTO germline_events (
                boot_epoch, mono_tick, claimed_ts_ns, clock_discord,
                actor, action, target, domain, provenance, umbra_grade,
                peer_anchor_hash, payload_json, prev_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                boot_epoch,
                mono_tick,
                claimed_ts_ns,
                1 if clock_discord else 0,
                actor,
                action,
                target,
                domain,
                provenance,
                umbra_grade,
                peer_anchor_hash,
                payload_json,
                prev_hash,
                ev_hash,
            ),
        )
        self._conn.commit()
        seq = int(cur.lastrowid)
        return CausalEvent(
            seq=seq,
            boot_epoch=boot_epoch,
            mono_tick=mono_tick,
            claimed_ts_ns=claimed_ts_ns,
            clock_discord=clock_discord,
            actor=actor,
            action=action,
            target=target,
            domain=domain,
            provenance=provenance,
            umbra_grade=umbra_grade,
            peer_anchor_hash=peer_anchor_hash,
            payload=payload_obj,
            prev_hash=prev_hash,
            event_hash=ev_hash,
        )

    def query_evidence(self, domain: str | None = None, limit: int = 1000) -> list[CausalEvent]:
        """Hard-fenced evidential reader: NEVER returns synthesized or inferred rows."""
        if domain is None:
            rows = self._conn.execute(
                "SELECT * FROM germline_events WHERE provenance = 'observed' ORDER BY seq ASC LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM germline_events WHERE provenance = 'observed' AND domain = ? ORDER BY seq ASC LIMIT ?",
                (domain, limit),
            ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def verify_chain(self) -> int:
        """Re-compute every BLAKE2b link and monotonic invariant from genesis."""
        rows = self._conn.execute("SELECT * FROM germline_events ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        last_epoch = 0
        last_tick = 0
        for idx, r in enumerate(rows, start=1):
            if int(r["seq"]) != idx:
                raise TamperError(f"Sequence gap at row {idx}: seq={r['seq']}")
            if r["prev_hash"] != expected_prev:
                raise TamperError(f"Broken prev_hash at seq={idx}")
            ep = int(r["boot_epoch"])
            tk = int(r["mono_tick"])
            if idx > 1 and (ep < last_epoch or (ep == last_epoch and tk < last_tick)):
                raise TamperError(f"Monotonic order violated at seq={idx}")
            recomputed = _canonical_digest(
                self.config.hash_person,
                str(r["prev_hash"]),
                ep,
                tk,
                None if r["claimed_ts_ns"] is None else int(r["claimed_ts_ns"]),
                str(r["actor"]),
                str(r["action"]),
                None if r["target"] is None else str(r["target"]),
                str(r["domain"]),
                str(r["provenance"]),
                str(r["umbra_grade"]),
                None if r["peer_anchor_hash"] is None else str(r["peer_anchor_hash"]),
                str(r["payload_json"]),
            )
            if recomputed != r["event_hash"]:
                raise TamperError(f"Digest mismatch at seq={idx}")
            expected_prev = recomputed
            last_epoch = ep
            last_tick = tk
        return len(rows)

    @staticmethod
    def _row_to_event(r: sqlite3.Row) -> CausalEvent:
        return CausalEvent(
            seq=int(r["seq"]),
            boot_epoch=int(r["boot_epoch"]),
            mono_tick=int(r["mono_tick"]),
            claimed_ts_ns=None if r["claimed_ts_ns"] is None else int(r["claimed_ts_ns"]),
            clock_discord=bool(r["clock_discord"]),
            actor=str(r["actor"]),
            action=str(r["action"]),
            target=None if r["target"] is None else str(r["target"]),
            domain=str(r["domain"]),
            provenance=str(r["provenance"]),
            umbra_grade=str(r["umbra_grade"]),
            peer_anchor_hash=None if r["peer_anchor_hash"] is None else str(r["peer_anchor_hash"]),
            payload=json.loads(str(r["payload_json"])),
            prev_hash=str(r["prev_hash"]),
            event_hash=str(r["event_hash"]),
        )
