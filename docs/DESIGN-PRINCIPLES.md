# Design Principles (`P-01` – `P-28`), Extensions (`E-1` – `E-6`), and Open Debts (`D-1` – `D-7`)

Distilled engineering constitution governing both streams of `shriek` (`defsec/` and `forensics/`). Nothing here overrides operator judgment; updates are append-only with explicit rationale.

---

## 1. The One Law & Evidence Chain (`P-01` – `P-05`)

- **P-01 — The One Law**: Every transformation is recorded as:
  `INPUT HASH -> tool + version + parameters -> OUTPUT HASH`
  Reproducibility is the difference between evidence and assertion. Corollary: a claim that cannot state its reproduction command does not leave the pipeline. For containerized parsers, the container image digest is part of the `tool + version` unit.
- **P-02 — Hardware Is Not the Evidence; Images Are**: Physical disks, RAM, and hosts rotate or fail. Permanence lives in cryptographically hashed images and manifests carrying source-medium UUID/serial and acquisition timestamp.
- **P-03 — No Image Without an Intake Row**: Unanchored images are quarantine-class, never evidence-class. Intake registers are append-only and hash-chained (row `N` hashes row `N-1`). Corrections append a new row citing the row corrected; history is never overwritten.
- **P-04 — Verification Is Readback, Never Size-Match**: Re-hash by full byte readback at every storage hop before trusting a copy or retiring a source (`write-success != read-success`).
- **P-05 — Dedup by Content Hash, Never Filename**: Filenames and mtimes are mutable claims; SHA-256 digests identify content. Identical bytes across three volumes = one object with three path locations.

---

## 2. Classification & Custody (`P-06` – `P-09`)

- **P-06 — Mark at Index Time, Not Sharing Time**: Sensitivity classes are assigned when material enters the register so no ad-hoc sharing decisions happen under pressure:
  - `CREDENTIAL-CLASS`
  - `CLASS-X` (local-only / hazardous / untrusted-adversarial)
  - `THIRD-PARTY-PII`
  - `SHAREABLE`
- **P-07 — Credentials Are Metadata-Only in Every Analysis Lane**: Credential-bearing files never have secret values emitted into logs, transcripts, or register rows — only pattern categories, byte lengths, and SHA-256 digests are recorded. Archives are listed (TOC), never blind-extracted.
- **P-08 — Quarantine Is the Seal**: Suspect or unknown artifacts reside in read-only, non-executable (`ro,noexec`), hashed-at-birth custody directories.
- **P-09 — Ciphertext-Only Cloud & Externals-First**: Primary host storage holds code, manifests, and active working sets; bulk corpora reside on external `ro,noexec` volumes; cloud storage receives `age`-encrypted ciphertext only (`age-before-cloud`), verified by decrypt-readback test before relying on a backup.

---

## 3. Detection & Response (`P-10` – `P-15`)

- **P-10 — Silence Is Signal; Drift Is the Trigger**: Model expected rhythms (processes, cron heartbeats, sync cycles, revocations) and alarm on their *absence* as well as anomalous additions.
- **P-11 — Convergence, Not Single Alerts**: High-priority alerts require `>= 2` orthogonal deviation signals (temporal, behavioral, relational, silence, fabrication-cost). Single-dimension spikes are logged to the baseline journal rather than paged.
- **P-12 — Two-Speed Trigger Law**: Pre-authorized containment classes execute deterministically; all other anomalies log a `CRITICAL` sealed event row and trigger evidence capture for human review.
- **P-13 — Evidence Capture Never Gates Containment**: When pre-authorized containment fires, lightweight state capture (`ps`, `lsof`, hashes) runs alongside without blocking isolation.
- **P-14 — Learned Components Propose, Deterministic Components Dispose**: Statistical or ML models score and rank anomalies; deterministic playbooks and human policy make enforcement decisions.
- **P-15 — Configuration Sovereignty**: Baseline hashes and allowlists change only through explicit operator authorization.

---

## 4. Tool & Platform Shape (`P-16` – `P-21`)

- **P-16 — Drop-and-Run Core Tools**: Core `defsec/` and `forensics/` scripts are single-file Python 3 stdlib (or static Go) binaries with zero mandatory third-party packages so they run identically on macOS, Linux, Asahi, and Qubes VMs. Heavy dissectors (`pytoolbox`) live in a single lockfile-pinned environment.
- **P-17 — Right-Sized Substrate, No Infrastructure Zoo**: Prefer append-only JSONL/TSV files, SQLite, and in-place DuckDB queries over resident database/message-broker fleets until measured row counts (`>= 10^7` rows) justify a lab-tier server view.
- **P-18 — Self-Sealing Outputs (Eat the Dogfood)**: Every census, seal, and tripwire output writes its own SHA-256 manifest or `.sha256` sidecar from byte one.
- **P-19 — Compartmentalization Is the Membrane**: Separate monitoring, forensic parsing, network egress, and vault storage across isolated VMs/zones (`sys-forensic`, `sys-baseline`, `sys-honey`, `sys-net`, `sys-vault`). Analysis environments remain distinct from watched environments.
- **P-20 — No Beasts on the Evidence Host**: Heavy untrusted parsing and experimental agent sandboxes run in disposable VMs/containers (`--network none`), never directly on the custody host.
- **P-21 — Plain-Shell Capture & Boxed Untrusted Reads**: Live acquisition runs via deterministic shell commands. Unknown or adversary-originated content is never fed directly into an unboxed parser or an LLM context (`D90` prompt-injection fence).

---

## 5. Epistemic Honesty (`P-22` – `P-28`)

- **P-22 — Explicit Provenance Classes**: Every claim is labeled `OBSERVED`, `INFERRED`, `TESTIMONY`, or `OPEN`. In event stores, `provenance IN ('observed', 'synthesized', 'test')` is enforced at the schema and query-view layer: synthesized events are never admissible as evidence.
- **P-23 — Corrections Are Currency**: Verdicts are interim until corroborated; mistakes are corrected via numbered append rows citing the superseded claim. Analyst failure modes (pattern monotheism, constraint overfitting, inevitability addiction, counterfactual collapse, self-opacity) are actively audited.
- **P-24 — `stderr` Is Evidence**: Never silently discard error streams (`2>/dev/null`) in forensic or verification pipelines; capture and count unreadable paths and permission boundaries explicitly.
- **P-25 — Limitations Declared In-Header**: Every instrument states what it *cannot* see (e.g., IMAP flag witnesses cannot observe provider-side tap; 30s `lsof` polling misses sub-second file reads; single-host clocks cannot form an independent Byzantine quorum).
- **P-26 — Assumed Instrument Compromise**: Readings from a potentially compromised live host (`ps`, `lsof`, `find`) are provisional until corroborated from clean boot media or offline image analysis.
- **P-27 — Incidents Graduate Into Standing Rules**: Every operational failure mode (stalled USB bridges, unmounted `/Volumes` stubs, truncated crash lines, multicast IP regex bugs) becomes a tested invariant in the codebase.
- **P-28 — Time Is First-Class**: Timestamps record source clock class (`REALTIME`, `BOOTTIME`, `epoch-pinned`, `fs_mtime_claim`) and confidence; ordering relies on append-chain position (`CHT` rule) rather than trusting mutable wall clocks.

---

## 6. Operational Doctrine Extensions (`E-1` – `E-6`)

- **E-1 — The Wall (Passive-Inward Only)**: Every defensive and deceptive mechanism operates strictly inside owner-authorized systems. Zero outward scanning, callback beacons to external hosts, or active touchback.
- **E-2 — Pre-Registered Trap Fences**: Any decoy or canary file placed on a live host must be pre-registered by SHA-256 and path in an external trap register prior to placement, must be non-executable, and must live outside code repositories.
- **E-3 — Synthetic Deception Never Mixes With Evidence**: Decoy files carry `DECEPTION-CLASS` hashes in the external register so forensic indexers automatically recognize and segregate them from real evidence.
- **E-4 — The Adversary Clock Fence**: Skewed mtime schedules (`skew_clock.sh`) apply *exclusively* inside an explicit external `--honey-dir` (refusing symlinks and path traversal) and never touch real logs, registers, or git repositories.
- **E-5 — Evidence First, Sanitized Research Second**: Any interaction with a decoy surface is sealed as defensive evidence first; downstream analysis consumes only `D90`-sanitized metadata derivatives (marker IDs, never raw untrusted prose).
- **E-6 — Modular Contract Architecture**: Pipeline stages bind to row schemas (contracts) rather than hardcoded tools so dissectors and query engines swap via a one-line pointer in [`forensics/ACTIVE.md`](../forensics/ACTIVE.md).

---

## 7. Known Architectural Debts (`D-1` – `D-7`) for Redesign Review

- **D-1 — Host-Root Circular Trust**: Watchers running on the same host kernel as their local escrow directory share a single kernel compromise domain until offloaded to an append-only remote vault or separate hypervisor domain (`sys-baseline` / OmniOS zone).
- **D-2 — Container Runtime Single Point of Failure**: Local container runtimes (Colima / Lima / Docker Desktop) can stop silently; host watchers must fail-loud (`INSTRUMENT-DOWN` alert) rather than treating a stopped container check as `CLEAN`.
- **D-3 — Polling Blind Windows**: Periodic `lsof` / `stat` sweeps miss sub-second open-read-close operations; closing the gap requires kernel audit streams (`EndpointSecurity` / `auditd` / `osquery` / `fsevents`) in the v2 redesign.
- **D-4 — Atomic Seal-at-Birth Intake**: Intake copying (`coldcopy.sh`), indexing (`object_index.py`), and sealing (`seal.py`) currently run as sequential CLI steps; unifying them into a single transactional intake command closes the window between copy completion and seal creation.
- **D-5 — Keyless / Hardware-Bound Cloud Audit Pulling**: `audit_tripwire.py` runs zero-credential over exports today; live pull mode should bind to RFC 7523 service-account JWTs or Workload Identity Federation rather than long-lived bearer tokens.
- **D-6 — Multi-Observer Witness Hardware**: Upgrading `ts_confidence` via Umbra `WTP`/`MSTF` requires at least one physically independent witness clock (e.g., dedicated NTP/PTP observer node or hardware token timestamping).
- **D-7 — Quarantine Time-Box Automation**: Pre-registered quarantine review deadlines require calendar/digest surfacing so quarantined items do not stagnate silently.
