# Stream 1 — Defensive Security Toolkit (`defsec/`)

Observational, zero-dependency host and account tripwires designed around the **passive-inward wall**: every instrument observes, seals, or diffs surfaces owned by the operator and emits append-only JSON/JSONL records with `.sha256` sidecars. Nothing in `defsec/` probes external hosts or mutates system state.

See [`docs/architecture/DEFSEC-ARCHITECTURE.md`](../docs/architecture/DEFSEC-ARCHITECTURE.md) and [`docs/design/DEFSEC-TOOLKIT-SPEC.md`](../docs/design/DEFSEC-TOOLKIT-SPEC.md) for the full threat-class mapping (`A1`–`A10`, `T1`–`T8`, `H1`–`H4`, `R0`–`R4`).

---

## Modules & Scripts

| Instrument | Threat Class | Purpose |
| :--- | :--- | :--- |
| [`seal.py`](seal.py) | `T1`, `T6`, `H3` | Per-file streaming SHA-256 manifest, `manifest_sha256` counter-seal, and `--verify` drift/tamper tripwire. |
| [`census.py`](census.py) | `H1`, `H2`, `H4` | Point-in-time host fingerprint, UTC/monotonic clock anchor, listener inventory, optional seal roots, and embedded `self_seal`. |
| [`audit_tripwire.py`](audit_tripwire.py) | `A1`–`A8`, `T4` | Offline analyzer for Google Workspace / OAuth / cloud audit exports (JSONL, JSON, CSV, TSV) detecting push-watch persistence, identity mutation, scripted batches, and revoke deficits. |
| [`baseline.py`](baseline.py) | `H1`–`H4`, `T7` | Append-only rhythm journal recording process count, listening sockets, mounted volumes, monotonic/wall cadence delta, and full streaming SHA-256 over watched config paths. |
| [`mailtruth.py`](mailtruth.py) | `A3`, `A6` | Read-only IMAP witness (`SELECT ... readonly=True` + `BODY.PEEK`) logging `NEW_MSG`, `SEEN_SET`, and `SEEN_UNSET` flag transitions without altering mailbox state. |
| [`scripts/skew_clock.sh`](scripts/skew_clock.sh) | `P1`–`P6` (passive) | Applies or verifies deterministic `mtime` schedules inside an explicitly specified external honey directory (refuses symlinks and path escapes). |
| [`scripts/tripwire_watch.sh`](scripts/tripwire_watch.sh) | `T1`, `T5` | Polls watched/honey trees for `mtime` shifts and unexpected `lsof` readers with hourly alert deduplication. |
| [`macos/pfwall.py`](macos/pfwall.py) | Host Network Wall | Standalone `if-bound` kernel `pf` default-deny firewall (`--out-tcp`, `--out-udp`, `--in-tcp`, `--in-udp`, zero `com.apple/*` bypass anchors, hard-drops `utun*`/`awdl0`/IPv6, 60s deadman rollback). |
| [`macos/xpc_triage.py`](macos/xpc_triage.py) | Host XPC Lockdown | Audited macOS 26 Tahoe XPC disabler (~220 services across 7 groups + 126 hard-protected core services), `.hermes` daemon quarantine, and orphaned `ProtonVPN`/`Tailscale` `SystemExtension` purger. |

---

## Quick Usage

```bash
# Seal a directory tree outside the repository
python3 -m defsec.seal /path/to/protected-dir --name config-anchor --out-dir /tmp/seals

# Verify against a prior seal manifest (exit 0=CLEAN, 1=DRIFT, 2=MANIFEST_TAMPERED)
python3 -m defsec.seal /path/to/protected-dir --verify /tmp/seals/seal-config-anchor.json

# Capture a self-sealed host & clock census
python3 -m defsec.census --out /tmp/estate

# Analyze an audit export since an incident window start
python3 -m defsec.audit_tripwire --export /path/to/audit.jsonl --since 2026-10-20T00:00:00Z
```
