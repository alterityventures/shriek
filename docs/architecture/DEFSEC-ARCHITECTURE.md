# DefSec Architecture & Operator Guide

Architecture and day-to-day operational guide for Stream 1 (`defsec/`): observational host/account tripwires, cryptographic directory sealing, rhythm baselining, and read-only mail-flag witnessing.

---

## 1. Architectural Overview

A multi-layer defensive estate where every boot gate is locked, every sensitive directory is SHA-256 sealed, every cloud/account persistence channel is audited, and every tool seals its own output:

```text
  TRIPWIRES (T1-T8) ───────► EVENTS (self-sealed JSON / .sha256) ───┐
                                                                    │
  PASSIVE TRAPS (H1-H4) ───► CAPTURES (ps + lsof + marker IDs) ─────┤
                                                                    ▼
                                                     ┌─────────────────────────┐
                                                     │   THE SEALED LEDGER     │
                                                     │  (append-only JSONL,    │
                                                     │   counter-sealed)       │
                                                     └───────────┬─────────────┘
                                                                 │
                                                     ┌───────────▼─────────────┐
                                                     │   RESPONSE LADDER       │
                                                     │  R0 (auto-seal) ->      │
                                                     │  R1..R4 (human-gated)   │
                                                     └─────────────────────────┘
```

---

## 2. Shipped `defsec/` Instrument Roster

All Python modules require **only Python 3.10+ stdlib** (`0` third-party dependencies):

| Tool | Role | Key Capabilities |
|---|---|---|
| [`defsec/census.py`](../../defsec/census.py) | Host & exposure map | Fingerprints OS, architecture, disk capacity, timezone/timesync daemons, TCP/UDP listeners (`lsof` / `ss`), logged-in sessions, and existing seal manifests; embeds a verifiable `self_seal`. |
| [`defsec/seal.py`](../../defsec/seal.py) | Custody chain (`T5`) | Walks any directory (pruning `.DS_Store`, `._*`, and `*.seal`), computes streaming SHA-256 per file + `manifest_sha256` counter-seal; `--verify` validates the counter-seal before reporting `CLEAN` or `DRIFT`. |
| [`defsec/audit_tripwire.py`](../../defsec/audit_tripwire.py) | Account persistence monitor (`T3`/`T4`) | Zero-credential analysis of Cloud/Workspace audit exports (JSON, JSONL, CSV, TSV) detecting `.watch` registrations, identity-recovery edits, risky logins, multicast/bogon source IPs, scripted bursts (`>= 16` in `<= 2s`), and `revoke-deficit`. |
| [`defsec/baseline.py`](../../defsec/baseline.py) | Expected-presence journal (`T1`/`T6`/`T7`) | Appends hourly process sets, wildcard TCP listeners, mounted volumes, monotonic/wall cadence deltas, optional `sntp` offsets, and full streaming SHA-256 digests of watched config paths. |
| [`defsec/mailtruth.py`](../../defsec/mailtruth.py) | Covert mail-reader witness (`T8`) | Read-only IMAP (`EXAMINE` + `BODY.PEEK[HEADER.FIELDS ...]`) witness run during operator no-touch windows; logs `SEEN_SET`, `SEEN_UNSET`, and flag transitions without ever fetching message bodies or mutating server state. |
| [`defsec/scripts/skew_clock.sh`](../../defsec/scripts/skew_clock.sh) | Adversary clock (`H4`) | Applies or `--verify`-checks deterministic mtime offsets inside an explicit external `--honey-dir`, refusing symlinks and out-of-tree paths. |
| [`defsec/scripts/tripwire_watch.sh`](../../defsec/scripts/tripwire_watch.sh) | Filesystem & FD watcher (`H3`) | Polls `lsof` open-file holders and `find -newer` mtime changes across watched and decoy directories with configurable known-actor allowlisting and hourly alert deduplication. |

---

## 3. Operator Quickstart & Routine

### 3.1 Day-1 Baseline Setup

```bash
# 1. Fingerprint the host (writes self-sealed JSON + .sha256 sidecar)
python3 -m defsec.census --out ./out/census

# 2. Seal critical directories (writes <dir>.seal/seal-<UTC>.json)
python3 -m defsec.seal "$HOME/.ssh" --name ssh-baseline

# 3. Audit a downloaded Cloud / Workspace security export (zero credentials)
python3 -m defsec.audit_tripwire --export /path/to/audit-export.jsonl \
    --since 2026-01-01T00:00:00Z --out ./out/audit-result.json

# 4. Record an expected-presence baseline snapshot (schedule hourly via cron/launchd)
python3 -m defsec.baseline --out ./out/baseline --watch "$HOME/.ssh" --watch /etc/environment
```

### 3.2 Periodic & Post-Incident Verification

```bash
# Verify a sealed directory against its baseline manifest
# Exit codes: 0 = CLEAN, 1 = DRIFT, 2 = MANIFEST_TAMPERED, 3 = INVALID_INPUT
python3 -m defsec.seal "$HOME/.ssh" --verify "$HOME/.ssh.seal/seal-20261112T000000Z.json"

# Run read-only IMAP flag witness during a 1-hour no-touch window
MAILTRUTH_USER="operator@example.com" MAILTRUTH_PASS="<app-password>" \
    python3 -m defsec.mailtruth --watch 3600 --log ./out/mailtruth.jsonl
```

---

## 4. Confidence Labels & Anti-Goals

### Confidence Classes
- **`OBSERVED`**: Direct local measurement or cryptographic hash comparison (`seal.py` `CLEAN`/`DRIFT`, `census.py` listener table).
- **`INFERRED`**: Mechanism interpretation with named benign alternatives (e.g., `SEEN_SET` during a no-touch window indicates either an unauthorized IMAP session or a server-side filter rule).
- **`ABSENT` / `ERR`**: Unmounted volume or permission-denied surface — logged explicitly, never silently reported as `CLEAN`.

### Explicit Anti-Goals
- **Zero outward contact**: Nothing in `defsec/` scans external networks, calls webhooks on untrusted hosts, or touches adversary infrastructure.
- **Zero cloud lock-in**: Runs offline on macOS, Linux, Asahi, OmniOS, or Qubes VMs.
- **Zero silent auto-destruction**: Core Python tools observe, seal, and report; containment actions follow operator-authorized playbooks (`R1`–`R4`).
