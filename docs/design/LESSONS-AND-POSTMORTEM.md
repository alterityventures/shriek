# Engineering Lessons & Postmortem Notes for the `shriek` Redesign

Distilled technical lessons from building, operating, and auditing the prior `shrike`, `defsec-swarm`, and `corpus-swarm` iterations (October–November 2026). All personal/case data has been stripped; only reusable systems engineering and security invariants remain.

---

## 1. Structural Root Causes Fixed by `shriek`

### 1.1 Stream Entanglement (`defsec` vs. `forensics`)
- **What went wrong**: Host-defense scripts, experimental watchers, and active forensic case outputs lived in shared directory trees (`analysis/`, `out/`, `Store-V2/`). Forensic artifacts containing third-party PII and untrusted strings sat next to active security code.
- **Redesign rule**: `defsec/` (host/account monitoring + sealing) and `forensics/` (offline/boxed artifact ingestion + dissection) are now completely independent packages, and **all corpus/case data lives outside the git repository**.

### 1.2 Multi-Agent Drift & Self-Triggering Allowlists
- **What went wrong**: Multiple autonomous CLI/daemon agents (`.claude`, `.hermes`, `.gemini`, local model runners) operated across overlapping directories with shared markdown coordination logs (`NOTES.md`, `TASKS.md`).
  - Older tripwires listed an agent runtime as a *forbidden intruder surface*, while a later swarm adopted that same runtime as its *worker substrate* — causing watchers either to alarm on their own workers or to carry broad process-tree exemptions (`pid_is_known` walking PPIDs).
  - Unconstrained background loops accumulated thousands of lines of procedural governance prose ("drain acts") inside `ARCHITECTURE.md` and `NOTES.md`.
- **Redesign rule**:
  - Single human principal (**Carbon**) + single sanctioned assistant (**AGY**).
  - Zero repo-local agent instruction hooks (`CLAUDE.md`, `GEMINI.md`, `AGENTS.md`, `SKILL.md`, `.cursorrules`).
  - Deterministic CLI tools replace autonomous background prose loops.

### 1.3 Prompt-Injection & Untrusted Evidence (`D90` Fence)
- **What went wrong**: Forensic corpora inevitably contain hostile or corrupted files — including prompt-injection strings, polyglot binaries, and decoy instructions — designed to hijack any LLM or unboxed parser that reads them on the host.
- **Redesign rule**: **Boxed-Until-Identified**. Host scripts (`ssd_census.py`, `object_index.py`, `sweep_index.py`) touch *only* `lstat` metadata and raw byte streams into `hashlib.sha256()`. Content inspection (`identify.py`, `perfetto_rig.py`, `regwalk`, `pytoolbox`) runs inside network-isolated, non-root containers (`--network none --read-only`) mounting evidence `:ro`.

---

## 2. Hard-Won Storage, Acquisition & Verification Lessons

### 2.1 `MOUNT-SET != MEDIA-SET` (Unmounted `/Volumes` Stubs)
- **Incident**: Writing to `/Volumes/<ExternalDrive>/...` when the external drive had silently detached created a local directory stub on the internal root volume, filling the internal disk to `100%` (`CASE-DISKFULL`) while bypassing external storage completely.
- **Rule**: Verify attached physical media via OS media/UUID identity (`diskutil info` / `statvfs` device ID comparison against `/` before writing) rather than trusting path existence under `/Volumes/`.

### 2.2 USB Bridge Kernel-Watchdog Stalls (`coldcopy.sh` 45s Rule)
- **Incident**: Bulk transfers onto large external USB/exFAT bridges occasionally wedged I/O for `> 60s`, tripping the macOS kernel watchdog and panicking the host.
- **Rule**: Copy in bounded directory chunks, poll destination volume block growth + `rsync` CPU every `9s`, and kill/retry any `rsync` worker showing `45s` (`5 x 9s`) of zero volume growth + idle CPU — staying safely inside the `60s` kernel watchdog window (`forensics/pipeline/coldcopy.sh`).

### 2.3 Verify Decrypt-Readback *Before* Deleting Plaintext (`C280`)
- **Incident**: Encrypting an archive (`age` / `gpg`) and checking only exit code `0` or file size risks permanent data loss if recipient keys or stream truncation corrupt the ciphertext.
- **Rule**: Never delete a source tree until `(a)` cold-copy SHA-256 readback matches the source index (`P-04`), and `(b)` encrypted archives pass a full test-decrypt SHA-256 verification.

### 2.4 Exporter Transcoding Corruption (`A10`)
- **Incident**: Cloud/chat exporters silently UTF-8-decoded a `64,367`-byte Windows PE binary, replacing non-UTF-8 bytes with `U+FFFD` (`ef bf bd`) and destroying the original binary hash.
- **Rule**: Hash-seal artifacts *before* transport (`seal.py`) and transport binary evidence only inside content-addressed archives or raw byte streams, never through text-oriented APIs.

### 2.5 `stderr` Suppression Hides Security Boundaries (`P-24`)
- **Incident**: Blanket `2>/dev/null` redirections in early shell scripts hid macOS SIP/TCC permission denials, making uninspected directories look `CLEAN` / empty.
- **Rule**: Record `unreadable` / `error_count` explicitly in every census, seal, and index manifest; an uninspected surface must report `ABSENT` or `ERR`, never `CLEAN`.

---

## 3. Code Defects Discovered & Fixed During Porting to `shriek`

Every code asset brought into `shriek` was audited line-by-line and repaired before commit:

| Module in `shriek` | Defect in Legacy Version | Fix Implemented in `shriek` |
|---|---|---|
| [`defsec/audit_tripwire.py`](../../defsec/audit_tripwire.py) | `IP_CLASSES["multicast"]` used `^2[23][0-9]\.`, falsely flagging public APNIC `220.0.0.0/6` (`220.x–223.x`) addresses as multicast; `--since` filter ran *after* `SUSPICIOUS-FLAG` emission. | Tightened multicast regex to RFC 5771 `^(22[4-9]\|23[0-9])\.`, added RFC 1918 `172.16/12` & CGNAT `100.64/10`, and applied `--since` before all alarm checks. |
| [`defsec/seal.py`](../../defsec/seal.py) | `SKIP` pattern `"._.*"` missed standard AppleDouble files (`._foo` without a second dot); `-1` error sizes subtracted from `total_bytes`; `verify()` trusted `prev["files"]` without checking `prev["manifest_sha256"]`. | Explicit `name.startswith("._")` + `*.seal` pruning, non-negative `total_bytes` accounting, cryptographic verification of `manifest_sha256` before diffing, and self-poisoning guard if passed a verify output JSON. |
| [`defsec/census.py`](../../defsec/census.py) | `date "+%Z" "+%z"` passed two format arguments (invalid on BSD/macOS `date`); hardcoded `~/shrike` and `~/exosoma`; `lsof` missed `/usr/sbin/lsof` when `sbin` was absent from `PATH`. | Single `date "+%Z %z"` call, explicit `/usr/sbin/lsof` + Linux `ss` fallback, CLI `--out` & `--seal-root` flags, and verifiable `self_seal` helper. |
| [`defsec/baseline.py`](../../defsec/baseline.py) | Hashed `f.name.encode()` instead of file contents for watched files `>= 1 MB`; split `/Volumes/...` mount lines on whitespace (breaking volume names with spaces); compared `time.time()` to `datetime.now(UTC)` (tautological same clock). | Full streaming SHA-256 for all watched files, regex mount parser (`on <path> (`), monotonic-vs-wall cadence delta tracking across journal entries, and clean `--watch` CLI flags. |
| [`forensics/dissectors/perfetto_rig.py`](../../forensics/dissectors/perfetto_rig.py) | Parsed `ClockSnapshot.Clock` varints as `1 in d` / `6 in d`, mistaking field `1` (`clock_id` enum `1..6`) for the nanosecond timestamp (field `2`) — causing *every* `ClockSnapshot` to read as `<= 1.6e18` zero-epoch! | Properly decodes `clock_id = d.get(1)` (`1` = `REALTIME`, `6` = `BOOTTIME`) and `timestamp = d.get(2) * d.get(4, 1)`, fixes wire-type cursor skipping, and fixes `"certainty"` key spelling. |
| [`forensics/dissectors/regwalk/logrecover.py`](../../forensics/dissectors/regwalk/logrecover.py) | Hardcoded user home output path on line 2 and lacked CLI flag parsing or output SHA-256 sealing. | Full `argparse` CLI (`--log`, `--hive`, `--tag`, `--out-dir`, `--target-key`) + `.sha256` sidecar generation. |
| [`forensics/pipeline/identify.py`](../../forensics/pipeline/identify.py) | Hardcoded host user corpus prefix on output rows and fixed `/m`, `/w`, `/e` paths. | Configurable `--evidence-root`, `--manifest`, `--out`, and `--logical-prefix` while preserving 50+ magic signatures, archive TOC inspection, polyglot checks, and metadata-only `CREDENTIAL-CLASS` withholding. |

---

## 4. Reference Notes from Unported v1 Experimental Watchers (`Q-1` Triage)

Several experimental v1 scripts (`lab/watchers/`) were reviewed via provenance documentation and intentionally *not* copied blindly because you have a cleaner v2 redesign in mind. Their useful concepts worth considering in your redesign:
- **Exponential Cadence Jitter (`posture_engine` concept)**: Polling watchers on exponential jittered intervals (recording the PRNG seed in an append-only ledger: *"stochastic on the wire, deterministic in the record"*) prevents an implant from timing sub-poll actions against a fixed cron metronome.
- **Time-Orientation Tripwire (`ingress_watch` concept)**: Alerting when non-OS processes spawn `sntp`, `ntpdate`, `ntpq`, or outbound UDP `123` catches implants attempting to orient themselves when confronted with skewed decoy mtimes.
- **Zero-Width / Homoglyph Scanner (`decode_zw` concept)**: Scanning incoming untrusted text/markdown for zero-width Unicode (`U+200B`–`U+200F`, `U+FEFF`, tag characters `U+E0000`–`U+E007F`) catches invisible prompt-injection channels before any text enters an analysis context.
- **Declarative Response Matrix (`responses.yaml` concept)**: Expressing `verdict_class -> pre_authorized_actions + operator_gated_actions` as declarative data rather than imperative branching inside watcher scripts.
