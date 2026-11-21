"""Umbra Temporal-Integrity Suite (`organism/umbra.py`).

Implements the four composable Umbra temporal-consensus and verdict protocols
for addable, transferable mesh pucks:
  1. DQP (Drift Quarantine Protocol): 5-state per-source quarantine automaton
     (`ACTIVE`, `OFFLINE`, `WARNED`, `DRIFTED`, `REENTRY`) enforcing:
       - `InvNoFalsePos`: absence/unplugging (`ABSENT`) goes `OFFLINE`, NEVER
         `DRIFTED` (a relocated or powered-down puck is never punished as hostile).
       - `InvContainment`: `q` consecutive `DRAGGED` readings quarantine as `DRIFTED`.
       - `InvReentry`: `DRIFTED` sources never release on a timer; only `r`
         consecutive `HEALTHY` readings earn re-entry to `ACTIVE`.
  2. MSTF (Multi-Source Time Fusion): Marzullo interval intersection with
     plausibility pre-filtering (`InvHonestKept`) and zero-epoch rejection.
  3. WTP (Witnessed Timestamping): Cluster-quorum acceptance `qW = w - f_max`
     over `DeltaT`-bounded intervals, automatically upgrading Umbra grades from
     `'C'` (single-puck claim, `w=1`) to `'B'`/`'A'` as spores graft in, while
     separating source error, delivery skew, and timestamp error.
  4. CHT (Clock-Free Ordering): Ordinal height + hash chain where wall time is
     strictly audit metadata and local timeouts license ONLY empty liveness skips.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import re
import threading
import time
from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Sequence

from .config import OrganismConfig
from .labyrinth import LorenzMaelstrom


class DriftReading(str, Enum):
    ABSENT = "absent"
    HEALTHY = "healthy"
    WARN = "warn"
    DRAGGED = "dragged"


class DQPState(str, Enum):
    ACTIVE = "active"
    OFFLINE = "offline"
    WARNED = "warned"
    DRIFTED = "drifted"
    REENTRY = "reentry"


@dataclass
class DQPNodeTracker:
    """State machine for a single peer or clock source under RFC-DQP-007."""

    source_id: str
    state: DQPState = DQPState.ACTIVE
    consec_dragged: int = 0
    consec_healthy: int = 0
    consec_absent: int = 0
    ever_dragged: bool = False

    def observe(self, reading: DriftReading, config: OrganismConfig) -> DQPState:
        if reading == DriftReading.ABSENT:
            self.consec_absent += 1
            self.consec_healthy = 0
            # Crucial DQP rule: absence while DRIFTED/REENTRY stays quarantined
            # ("the machine answers evidence, it never times out"); absence while
            # honest transitions to OFFLINE, NEVER DRIFTED (InvNoFalsePos).
            if self.state not in (DQPState.DRIFTED, DQPState.REENTRY):
                self.consec_dragged = 0
                if self.consec_absent >= config.dqp_offline_absent:
                    self.state = DQPState.OFFLINE
        elif reading == DriftReading.DRAGGED:
            self.ever_dragged = True
            self.consec_dragged += 1
            self.consec_healthy = 0
            self.consec_absent = 0
            if self.state == DQPState.REENTRY or self.consec_dragged >= config.dqp_drag_quorum:
                self.state = DQPState.DRIFTED
            else:
                self.state = DQPState.WARNED
        elif reading == DriftReading.WARN:
            self.consec_healthy = 0
            self.consec_absent = 0
            if self.state == DQPState.DRIFTED:
                self.state = DQPState.DRIFTED
            elif self.state == DQPState.REENTRY:
                self.state = DQPState.DRIFTED
            else:
                self.state = DQPState.WARNED
        elif reading == DriftReading.HEALTHY:
            self.consec_absent = 0
            self.consec_dragged = 0
            self.consec_healthy += 1
            if self.state in (DQPState.DRIFTED, DQPState.REENTRY):
                if self.consec_healthy >= config.dqp_reentry_healthy:
                    self.state = DQPState.ACTIVE
                else:
                    self.state = DQPState.REENTRY
            else:
                self.state = DQPState.ACTIVE
        else:
            raise ValueError(f"Unsupported DriftReading: {reading}")

        # Runtime invariant check: InvNoFalsePos
        if not self.ever_dragged and self.state == DQPState.DRIFTED:
            raise AssertionError("DQP InvNoFalsePos violated: source quarantined without ever dragging")
        return self.state


@dataclass(frozen=True)
class MSTFResult:
    accepted: bool
    lo_ns: int
    hi_ns: int
    midpoint_ns: int
    witness_count: int
    dropped_sources: tuple[str, ...]


def mstf_fuse(
    readings_ns: Mapping[str, int | None],
    dqp_states: Mapping[str, DQPState] | None = None,
    config: OrganismConfig | None = None,
) -> MSTFResult:
    """Fuse multi-source clock claims via plausibility pre-filtering + Marzullo intersection."""
    cfg = config or OrganismConfig()
    eps = cfg.umbra_honest_eps_ns
    states = dqp_states or {}

    valid: list[tuple[str, int]] = []
    dropped: list[str] = []
    for src, val in sorted(readings_ns.items()):
        st = states.get(src, DQPState.ACTIVE)
        if val is None or val <= 0 or st in (DQPState.DRIFTED, DQPState.REENTRY, DQPState.OFFLINE):
            dropped.append(src)
        else:
            valid.append((src, int(val)))

    if not valid:
        return MSTFResult(False, 0, 0, 0, 0, tuple(dropped))

    # Plausibility pre-filter (InvHonestKept): honest clocks sit within 2*eps of each other.
    # Require intersection with at least `need` peers when >=3 sources exist.
    n = len(valid)
    need = max(1, n - cfg.umbra_byzantine_f_max) if n >= 3 else 1
    kept: list[tuple[str, int]] = []
    for src, t_i in valid:
        neighbors = sum(1 for _, t_j in valid if abs(t_i - t_j) <= 2 * eps)
        if neighbors >= need:
            kept.append((src, t_i))
        else:
            dropped.append(src)

    if not kept:
        return MSTFResult(False, 0, 0, 0, 0, tuple(dropped))

    # Marzullo's algorithm over [t - eps, t + eps]
    endpoints: list[tuple[int, int]] = []
    for _, t_i in kept:
        endpoints.append((t_i - eps, -1))  # start of interval (-1 sorts before +1 at ties)
        endpoints.append((t_i + eps, +1))  # end of interval
    endpoints.sort()

    best_cnt = 0
    cur_cnt = 0
    best_lo = 0
    best_hi = 0
    for pos, delta in endpoints:
        if delta == -1:
            cur_cnt += 1
            if cur_cnt > best_cnt:
                best_cnt = cur_cnt
                best_lo = pos
        else:
            if cur_cnt == best_cnt and cur_cnt > 0:
                best_hi = pos
            cur_cnt -= 1

    quorum_req = max(1, len(kept) - cfg.umbra_byzantine_f_max) if len(kept) >= 3 else len(kept)
    accepted = best_cnt >= quorum_req and best_lo <= best_hi
    mid = (best_lo + best_hi) // 2 if accepted else 0
    return MSTFResult(
        accepted=accepted,
        lo_ns=best_lo if accepted else 0,
        hi_ns=best_hi if accepted else 0,
        midpoint_ns=mid,
        witness_count=best_cnt if accepted else 0,
        dropped_sources=tuple(dropped),
    )


@dataclass(frozen=True)
class WTPVerdict:
    accepted: bool
    accepted_ts_ns: int | None
    umbra_grade: str                 # 'A' (quorum>=3), 'B' (dual), 'C' (single claim), 'D' (discord), 'E' (invalid)
    committee_size: int
    quorum_required: int
    cluster_size: int
    source_error_bound_ns: int
    delivery_skew_ns: int
    timestamp_error_bound_ns: int


def wtp_accept(
    witness_readings_ns: Sequence[int | None],
    *,
    delivery_skews_ns: Sequence[int] | None = None,
    config: OrganismConfig | None = None,
) -> WTPVerdict:
    """Cluster-quorum witnessed timestamp acceptance (`RFC-WTP-005`)."""
    cfg = config or OrganismConfig()
    w = len(witness_readings_ns)
    max_skew = max((abs(int(s)) for s in delivery_skews_ns), default=0) if delivery_skews_ns else 0
    src_err = cfg.umbra_honest_eps_ns
    delta_t = cfg.umbra_wtp_window_ns

    present = sorted(int(r) for r in witness_readings_ns if r is not None and int(r) > 0)
    if w == 0 or not present:
        return WTPVerdict(
            accepted=False,
            accepted_ts_ns=None,
            umbra_grade="E",
            committee_size=w,
            quorum_required=1,
            cluster_size=0,
            source_error_bound_ns=src_err,
            delivery_skew_ns=max_skew,
            timestamp_error_bound_ns=src_err + delta_t,
        )

    # Single-host mode (w == 1): explicitly graded 'C' (single-source claim, not quorum)
    if w == 1:
        return WTPVerdict(
            accepted=True,
            accepted_ts_ns=present[0],
            umbra_grade="C",
            committee_size=1,
            quorum_required=1,
            cluster_size=1,
            source_error_bound_ns=src_err,
            delivery_skew_ns=max_skew,
            timestamp_error_bound_ns=src_err,
        )

    q_w = 2 if w == 2 else max(2, w - cfg.umbra_byzantine_f_max)

    # Sliding window over sorted readings to find maximal DeltaT-bounded cluster
    best_cluster: list[int] = []
    right = 0
    for left in range(len(present)):
        while right < len(present) and (present[right] - present[left]) <= delta_t:
            right += 1
        window = present[left:right]
        if len(window) > len(best_cluster):
            best_cluster = window

    if len(best_cluster) < q_w:
        return WTPVerdict(
            accepted=False,
            accepted_ts_ns=None,
            umbra_grade="D",
            committee_size=w,
            quorum_required=q_w,
            cluster_size=len(best_cluster),
            source_error_bound_ns=src_err,
            delivery_skew_ns=max_skew,
            timestamp_error_bound_ns=src_err + delta_t,
        )

    m_idx = len(best_cluster) // 2
    if len(best_cluster) % 2 == 1:
        median_ts = best_cluster[m_idx]
    else:
        median_ts = (best_cluster[m_idx - 1] + best_cluster[m_idx]) // 2

    grade = "A" if len(best_cluster) >= 3 else "B"
    # Triangle-inequality bound |T(h) - t_h| <= eHon + DeltaT (separate from delivery skew)
    ts_bound = src_err + delta_t
    return WTPVerdict(
        accepted=True,
        accepted_ts_ns=median_ts,
        umbra_grade=grade,
        committee_size=w,
        quorum_required=q_w,
        cluster_size=len(best_cluster),
        source_error_bound_ns=src_err,
        delivery_skew_ns=max_skew,
        timestamp_error_bound_ns=ts_bound,
    )


@dataclass(frozen=True)
class CHTRound:
    height: int
    leader_id: str
    is_timeout_skip: bool
    payload_digest: str
    audit_ts_claim_ns: int | None
    prev_round_hash: str
    round_hash: str


class CHTHeightChain:
    """Clock-Free Ordering chain (`RFC-CHT-008`): position defines validity, timeouts only skip."""

    def __init__(self, person: bytes = b"SHK-CHT-V2") -> None:
        self._person = person[:16]
        self.rounds: list[CHTRound] = []

    def tip_hash(self) -> str:
        return self.rounds[-1].round_hash if self.rounds else "0" * 64

    def height(self) -> int:
        return len(self.rounds)

    def commit_entry(
        self,
        *,
        leader_id: str,
        payload_digest: str,
        audit_ts_claim_ns: int | None = None,
    ) -> CHTRound:
        """Commit a valid round; `audit_ts_claim_ns` is excluded from validity checks."""
        return self._append(
            leader_id=leader_id,
            is_timeout_skip=False,
            payload_digest=payload_digest,
            audit_ts_claim_ns=audit_ts_claim_ns,
        )

    def force_timeout_skip(self, *, stalled_leader_id: str, audit_ts_claim_ns: int | None = None) -> CHTRound:
        """Liveness-only timeout ladder (`PropNoDeadWait`): closes stalled height with empty skip."""
        return self._append(
            leader_id=stalled_leader_id,
            is_timeout_skip=True,
            payload_digest="EMPTY_SKIP",
            audit_ts_claim_ns=audit_ts_claim_ns,
        )

    def _append(
        self,
        *,
        leader_id: str,
        is_timeout_skip: bool,
        payload_digest: str,
        audit_ts_claim_ns: int | None,
    ) -> CHTRound:
        h_idx = len(self.rounds) + 1
        prev = self.tip_hash()
        # Validity digest deliberately binds height + prev + leader + skip + payload (clock-free!)
        msg = f"{h_idx}|{prev}|{leader_id}|{int(is_timeout_skip)}|{payload_digest}".encode("utf-8")
        r_hash = hashlib.blake2b(msg, digest_size=32, person=self._person).hexdigest()
        rnd = CHTRound(
            height=h_idx,
            leader_id=leader_id,
            is_timeout_skip=is_timeout_skip,
            payload_digest=payload_digest,
            audit_ts_claim_ns=audit_ts_claim_ns,
            prev_round_hash=prev,
            round_hash=r_hash,
        )
        self.rounds.append(rnd)
        return rnd


class UmbraEngine:
    """Coordinator tying SporeSwarm peer clocks to DQP, MSTF, WTP, and CHT."""

    def __init__(self, local_node_id: str, config: OrganismConfig | None = None) -> None:
        self.local_node_id = local_node_id
        self.config = config or OrganismConfig()
        self.trackers: dict[str, DQPNodeTracker] = {
            local_node_id: DQPNodeTracker(source_id=local_node_id)
        }
        self.cht = CHTHeightChain()

    def register_peer(self, peer_id: str) -> None:
        assert_umbra_machine_id(peer_id)
        if peer_id not in self.trackers:
            self.trackers[peer_id] = DQPNodeTracker(source_id=peer_id)

    def mark_peer_absent(self, peer_id: str) -> DQPState:
        """Record an unplugged/silent peer: transitions toward OFFLINE, never DRIFTED."""
        self.register_peer(peer_id)
        return self.trackers[peer_id].observe(DriftReading.ABSENT, self.config)

    def evaluate_claims(
        self,
        peer_claims_ns: Mapping[str, int | None],
        *,
        delivery_skews_ns: Mapping[str, int] | None = None,
    ) -> tuple[MSTFResult, WTPVerdict, dict[str, DQPState]]:
        """Update DQP states from cross-source residuals, then fuse via MSTF and grade via WTP."""
        for src in peer_claims_ns:
            self.register_peer(src)

        current_states = {k: t.state for k, t in self.trackers.items()}
        fusion = mstf_fuse(peer_claims_ns, current_states, self.config)

        # Update DQP trackers whenever >=2 active witnesses form a reference anchor
        eps = self.config.umbra_honest_eps_ns
        for src, claim in peer_claims_ns.items():
            tracker = self.trackers[src]
            if claim is None:
                tracker.observe(DriftReading.ABSENT, self.config)
            elif claim <= 0:
                tracker.observe(DriftReading.DRAGGED, self.config)
            elif fusion.accepted and fusion.witness_count >= 2:
                residual = abs(int(claim) - fusion.midpoint_ns)
                if residual <= eps * 2:
                    tracker.observe(DriftReading.HEALTHY, self.config)
                elif residual <= eps * 4:
                    tracker.observe(DriftReading.WARN, self.config)
                else:
                    tracker.observe(DriftReading.DRAGGED, self.config)
            else:
                # Single-source or unanchored: cannot prove drag, keep non-dragged
                if tracker.state == DQPState.OFFLINE:
                    tracker.observe(DriftReading.HEALTHY, self.config)

        # Build eligible committee readings (exclude DRIFTED / REENTRY sources)
        committee_vals: list[int | None] = []
        skews: list[int] = []
        for src, claim in sorted(peer_claims_ns.items()):
            st = self.trackers[src].state
            if st in (DQPState.DRIFTED, DQPState.REENTRY):
                continue
            committee_vals.append(claim)
            if delivery_skews_ns and src in delivery_skews_ns:
                skews.append(delivery_skews_ns[src])

        verdict = wtp_accept(committee_vals, delivery_skews_ns=skews, config=self.config)
        updated_states = {k: t.state for k, t in self.trackers.items()}
        return fusion, verdict, updated_states


FORBIDDEN_NON_UMBRA_TOKENS: tuple[str, ...] = (
    "ntp",
    "sntp",
    "gps",
    "gnss",
    "nmea",
    "ptp",
    "chrony",
    "timesyncd",
)


def assert_umbra_machine_id(machine_id: str) -> str:
    """Hard sovereign fence: reject any NTP, GPS, GNSS, or PTP time source unconditionally."""
    cleaned = machine_id.strip()
    if not cleaned:
        raise ValueError("machine_id must be non-empty")
    alpha_tokens = set(re.split(r"[^a-z]+", cleaned.lower()))
    hit = alpha_tokens.intersection(FORBIDDEN_NON_UMBRA_TOKENS)
    if hit:
        raise ValueError(
            f"Forbidden external non-Umbra clock source '{cleaned}' ({sorted(hit)[0]}): "
            "zero NTP / zero GPS permitted"
        )
    return cleaned


@dataclass(frozen=True)
class LorenzBootReport:
    active_machine_ids: tuple[str, ...]
    control_machine_id: str | None
    baseline_ns: int
    active_spread_ns: int
    control_span_ns: int
    mean_lorenz_span_ns: int
    total_elapsed_ns: int
    lorenz_steps: int
    lorenz_final_xyz: tuple[int, int, int]


@dataclass(frozen=True)
class SovereignTimeVerdict:
    authoritative_ns: int
    source: str                      # 'internal_lorenz_quorum' | 'umbra_cluster_majority'
    agreeing_machine_ids: tuple[str, ...]
    ignored_unknown_ids: tuple[str, ...]
    cluster_spread_ns: int


class UmbraSovereignClock:
    """Non-adversarial, zero-NTP, zero-GPS Umbra clock keyed strictly by known `machine_id`s.

    1. Cold boot spins `4` internal Lorenz micro-instances (+ `1` unloaded negative-control
       instance by default = `5` odd internal `machine_id`s) for `< 1000 ms`, verifies bit-exact
       reversible Lorenz agreement, trusts them explicitly, and averages their monotonic ticks.
    2. Never consults any non-Umbra cluster (`NTP`/`GPS` raise `ValueError`; unknown `machine_id`s
       are ignored; known `machine_id`s get `1` deduplicated vote each and are NEVER excluded).
    3. Whenever strictly more known Umbra `machine_id`s return timestamps within `margin_ns`,
       their straight arithmetic average becomes the authoritative time.
    """

    def __init__(
        self,
        *,
        local_machine_id: str,
        master_key: bytes,
        known_machine_ids: Sequence[str] = (),
        config: OrganismConfig | None = None,
    ) -> None:
        if len(master_key) < 16:
            raise ValueError("master_key must be >= 16 bytes")
        self.local_machine_id = assert_umbra_machine_id(local_machine_id)
        self._master_key = master_key
        self.config = config or OrganismConfig()

        k = max(1, int(self.config.umbra_internal_instances))
        self.active_internal_ids: tuple[str, ...] = tuple(
            f"{self.local_machine_id}:u{i}" for i in range(k)
        )
        self.control_internal_id: str | None = (
            f"{self.local_machine_id}:ctrl" if self.config.umbra_include_control else None
        )
        self.internal_ids: tuple[str, ...] = (
            self.active_internal_ids + ((self.control_internal_id,) if self.control_internal_id else ())
        )

        self.known_machine_ids: set[str] = set(self.internal_ids)
        for mid in known_machine_ids:
            self.register_machine_id(mid)

        self._boot_perf_ns: int | None = None
        self._epoch_offset_ns: int = 0
        self.last_boot_report: LorenzBootReport | None = None

    def register_machine_id(self, machine_id: str) -> None:
        """Add a sibling Umbra node's `machine_id` (1 silicon ID = 1 vote; never excluded)."""
        self.known_machine_ids.add(assert_umbra_machine_id(machine_id))

    def bootstrap_lorenz(self, *, steps: int | None = None) -> LorenzBootReport:
        """Run `4` active Lorenz micro-instances (+ `1` unloaded control) under `< 1000 ms` drift."""
        n_steps = int(steps if steps is not None else self.config.umbra_lorenz_boot_steps)
        max_drift = int(self.config.umbra_cluster_margin_ns)
        total_workers = len(self.internal_ids)
        start_barrier = threading.Barrier(total_workers)

        seed_digest = hashlib.blake2b(self._master_key, digest_size=24, person=b"SHK-BOOT-LRZ").digest()
        ic = (
            int.from_bytes(seed_digest[0:8], "big"),
            int.from_bytes(seed_digest[8:16], "big"),
            int.from_bytes(seed_digest[16:24], "big"),
        )

        def _run_worker(mid: str, is_control: bool) -> tuple[str, int, int, tuple[int, int, int] | None]:
            maelstrom = None if is_control else LorenzMaelstrom(self._master_key, super_epoch=0)
            start_barrier.wait()
            t0 = time.perf_counter_ns()
            if maelstrom is None:
                # Unloaded negative control: zero Lorenz compute, measures bare barrier/timer overhead
                t1 = time.perf_counter_ns()
                return (mid, t0, t1, None)
            spun = maelstrom.evolve_reversible(ic, n_steps)
            rewound = maelstrom.rewind_to_initial(spun, n_steps)
            if rewound != ic:
                raise RuntimeError(f"Lorenz reversibility check failed on {mid}")
            t1 = time.perf_counter_ns()
            return (mid, t0, t1, spun)

        t_wall_start = time.perf_counter_ns()
        with ThreadPoolExecutor(max_workers=total_workers) as pool:
            futs = [
                pool.submit(_run_worker, mid, mid == self.control_internal_id)
                for mid in self.internal_ids
            ]
            results = [f.result() for f in futs]
        t_wall_end = time.perf_counter_ns()

        active_ends: list[int] = []
        active_spans: list[int] = []
        ctrl_span = 0
        all_ends: list[int] = []
        ref_xyz: tuple[int, int, int] | None = None

        for mid, t0, t1, xyz in results:
            all_ends.append(t1)
            if mid == self.control_internal_id:
                ctrl_span = max(0, t1 - t0)
            else:
                active_ends.append(t1)
                active_spans.append(max(0, t1 - t0))
                if xyz is None:
                    raise RuntimeError(f"Missing Lorenz state on active worker {mid}")
                if ref_xyz is None:
                    ref_xyz = xyz
                elif xyz != ref_xyz:
                    raise RuntimeError("Active Lorenz micro-instances diverged in chaotic state")

        total_elapsed = max(0, t_wall_end - t_wall_start)
        active_spread = (max(active_ends) - min(active_ends)) if active_ends else 0
        if total_elapsed >= max_drift or active_spread >= max_drift:
            raise TimeoutError(
                f"Lorenz bootstrap exceeded max drift ({total_elapsed} ns elapsed, "
                f"{active_spread} ns spread >= {max_drift} ns limit)"
            )

        # Trust all internal witnesses explicitly and take their straight integer average
        baseline_ns = sum(all_ends) // len(all_ends)
        self._boot_perf_ns = baseline_ns
        self._epoch_offset_ns = baseline_ns
        mean_lorenz_span = sum(active_spans) // max(1, len(active_spans))

        report = LorenzBootReport(
            active_machine_ids=self.active_internal_ids,
            control_machine_id=self.control_internal_id,
            baseline_ns=baseline_ns,
            active_spread_ns=active_spread,
            control_span_ns=ctrl_span,
            mean_lorenz_span_ns=mean_lorenz_span,
            total_elapsed_ns=total_elapsed,
            lorenz_steps=n_steps,
            lorenz_final_xyz=ref_xyz or ic,
        )
        self.last_boot_report = report
        return report

    def local_now_ns(self) -> int:
        """Current internal monotonic reading derived from the Lorenz boot baseline."""
        if self._boot_perf_ns is None:
            self.bootstrap_lorenz()
        assert self._boot_perf_ns is not None
        elapsed = max(0, time.perf_counter_ns() - self._boot_perf_ns)
        return self._epoch_offset_ns + elapsed

    def resolve_time(
        self,
        peer_readings_ns: Mapping[str, int] | None = None,
        *,
        local_override_ns: int | None = None,
    ) -> SovereignTimeVerdict:
        """Resolve authoritative Umbra time without ever excluding known `machine_id`s.

        - Forbidden sources (`ntp`, `gps`, `ptp`, ...) raise `ValueError` immediately.
        - Unknown `machine_id`s (non-Umbra outsiders) are ignored (`ignored_unknown_ids`).
        - Known `machine_id`s cast at most 1 vote each; if strictly more `machine_id`s agree
          within `umbra_cluster_margin_ns` than our internal cohort alone, their straight
          average becomes our authoritative time.
        """
        cur_local = int(local_override_ns) if local_override_ns is not None else self.local_now_ns()
        margin = int(self.config.umbra_cluster_margin_ns)

        # Seed map with our internal (4 active + 1 control = 5) explicitly trusted witnesses
        votes: dict[str, int] = {mid: cur_local for mid in self.internal_ids}
        ignored: list[str] = []

        if peer_readings_ns:
            for raw_id, raw_ts in sorted(peer_readings_ns.items()):
                mid = assert_umbra_machine_id(raw_id)
                if mid not in self.known_machine_ids:
                    ignored.append(mid)
                    continue
                ts_val = int(raw_ts)
                if ts_val > 0:
                    votes[mid] = ts_val

        # Sliding window over sorted (ts, mid) to find largest cohort within `margin`
        ordered = sorted((ts, mid) for mid, ts in votes.items())
        best_slice: list[tuple[int, str]] = []
        right = 0
        for left in range(len(ordered)):
            while right < len(ordered) and (ordered[right][0] - ordered[left][0]) <= margin:
                right += 1
            window = ordered[left:right]
            if len(window) > len(best_slice):
                best_slice = window

        internal_set = set(self.internal_ids)
        best_ids = tuple(mid for _, mid in best_slice)
        best_vals = [ts for ts, _ in best_slice]
        avg_ns = sum(best_vals) // len(best_vals)
        spread_ns = best_vals[-1] - best_vals[0]

        # Upgrade to external cluster majority whenever more total machine_ids agree than internal alone
        used_cluster = len(best_slice) > len(self.internal_ids) or not set(best_ids).issubset(internal_set)
        if len(best_slice) <= len(self.internal_ids) and set(best_ids) != internal_set:
            # Tie or smaller external group: hold our internal cohort explicitly
            return SovereignTimeVerdict(
                authoritative_ns=cur_local,
                source="internal_lorenz_quorum",
                agreeing_machine_ids=self.internal_ids,
                ignored_unknown_ids=tuple(ignored),
                cluster_spread_ns=0,
            )

        if used_cluster and local_override_ns is None and self._boot_perf_ns is not None:
            # Smoothly align our local offset to the larger agreeing Umbra cluster (zero exclusion!)
            now_perf = time.perf_counter_ns()
            self._boot_perf_ns = now_perf
            self._epoch_offset_ns = avg_ns

        return SovereignTimeVerdict(
            authoritative_ns=avg_ns,
            source="umbra_cluster_majority" if used_cluster else "internal_lorenz_quorum",
            agreeing_machine_ids=best_ids,
            ignored_unknown_ids=tuple(ignored),
            cluster_spread_ns=spread_ns,
        )
