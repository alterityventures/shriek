# DefSec Toolkit Specification (`A1`–`A10`, `T1`–`T8`, `H1`–`H4`, `R0`–`R4`)

Requirements, detection tripwires, passive capture traps, deterministic response tiers, and Umbra temporal-protocol mappings for the `defsec/` stream.

---

## 1. Grounded Threat Mechanics (`A1`–`A10`)

Every instrument in `defsec/` counters a concrete, observed attack or failure mechanism rather than speculative threat fiction:

| ID | Threat / Failure Mechanism | Defensive Counter-Objective |
|---|---|---|
| **A1** | Unauthorized debug/ADB/MDM package push or sideload transport | Detect non-store installer sources and foreign signing certificates immediately |
| **A2** | Cloud/Workspace webhook & event-stream persistence (`.watch`, `add_subscription` with zero revokes) | Poll/audit subscription grants, authorize bursts, and standing `revoke-deficit` (`T3`) |
| **A3** | Automated contact/metadata harvesting from forged, bogon, or proxy source IPs | Classify non-routable/multicast/bogon source IPs and scripted API cadences (`T3`, `H1`) |
| **A4** | Silent mutation of slow-changing identity recovery fields (recovery email/phone, forwarding rules, DOB) | Alert on identity-field edits and lookalike/adjacent recovery addresses (`T3`, `T4`) |
| **A5** | Carrier-side SIM swap followed by rapid account recovery pivot | Hardware security keys (FIDO2/WebAuthn), zero SMS 2FA, identity-field watch (`T4`, `R1`) |
| **A6** | Credential/passkey emulation or unauthorized keystore access | Hardware-bound non-exportable keys + sender-constrained tokens (`DPoP` / `mTLS`) |
| **A7** | Post-intrusion log zeroing, SSH/config tampering, and directory wipes | Per-file SHA-256 sealing (`T5`), append-only off-host journals, pre-state watchdogs (`H3`) |
| **A8** | Device or trace clock manipulation (zero-`REALTIME` snapshots, skewed mtimes) | Multi-source clock sanity (`T1`), `BOOTTIME`/`REALTIME` protobuf trace audit (`perfetto_rig.py`) |
| **A9** | Unintended metadata exposure via automatic OS indexing on mounted removable volumes | Mount-event logging, `ro,noexec` + indexing-disabled mounts, Spotlight/index diffing (`T7`) |
| **A10** | Storage/export-chain corruption (e.g., UTF-8 text transcoding mangling raw binary artifacts) | Pre-export SHA-256 sealing + full readback verification at every hop (`T5`, `P-04`) |

---

## 2. Tripwire Layer (`T1`–`T8`)

| ID | Tripwire | Counters | Mechanism & Implementation Status |
|---|---|---|---|
| **T1** | **Clock-Integrity Tripwire** | `A8` | Compares host `REALTIME`, monotonic delta, and optional `sntp` offset across baseline intervals; rejects unwitnessed jumps (`defsec/baseline.py`, `forensics/dissectors/perfetto_rig.py`). |
| **T2** | **Package / Installer Tripwire** | `A1` | Inventories host listeners/packages (`defsec/census.py`) and flags debug/ADB/sideload transports or non-reference signing certs. |
| **T3** | **OAuth & Watch-Persistence Tripwire** | `A2`, `A3` | Analyzes Workspace/Cloud audit exports (JSON/JSONL/CSV/TSV) for `.watch`/`add_subscription` persistence, scripted batches (`>= 16` in `<= 2s`), multicast/bogon source IPs, and `revoke-deficit` (`defsec/audit_tripwire.py`). |
| **T4** | **Identity-Field Mutation Tripwire** | `A4`, `A5` | Flags `password_edit`, `recovery_email_edit`, `recovery_phone_edit`, and `email_forwarding_out_of_domain` events (`defsec/audit_tripwire.py`) + periodic slow-field hash checks. |
| **T5** | **Storage-Integrity Seal Tripwire** | `A7`, `A10` | Produces per-file SHA-256 manifests + counter-seals (`manifest_sha256`), verifying integrity before diffing `added`/`removed`/`changed` files (`defsec/seal.py`). |
| **T6** | **Silence / Expected-Presence Tripwire** | `A7`, gaps | Hourly append-only journal of processes, listeners, mounts, and watched-file hashes (`defsec/baseline.py`); alarms when expected periodic rhythms vanish. |
| **T7** | **Mount & Index-Exposure Tripwire** | `A9` | Tracks mounted volumes (including names with spaces) by media UUID and inspects indexer metadata created on external media (`defsec/baseline.py`). |
| **T8** | **Covert Mail-Read & Sensor Witness** | `A2`, `A3` | Read-only IMAP `EXAMINE` + `BODY.PEEK` flag-transition witness during no-touch windows (`defsec/mailtruth.py`) + OS privacy-indicator log watch. |

---

## 3. Passive Capture & Honeypot Layer (`H1`–`H4`)

**Hard Fence (`E-1` / `E-2`)**: All honeypots are *passive capture wells* on owner-authorized storage. Zero outward traffic, zero active counter-exploitation, zero executable payloads, and **zero live decoy files stored inside the `shriek` code repository**.

- **H1 — Credential & Contact Honeywells**: Synthetic, non-functional credential files and uniquely tagged decoy address-book entries placed in external watched paths. Any external appearance or attempted use proves exfiltration and pinpoints the exact leak surface by unique marker ID.
- **H2 — Canary-Token Documents**: Pre-registered synthetic documents carrying unique non-executable marker IDs.
- **H3 — Pre-State Watchdog Files (`defsec/scripts/tripwire_watch.sh`)**: Stat/mtime and `lsof` open-file-descriptor watch over designated high-value and decoy directories, capturing `ps` + `lsof` + SHA-256 state snapshots on unallowlisted access.
- **H4 — Adversary-Clock Skew Surface (`defsec/scripts/skew_clock.sh`)**: Applies a deterministic, pre-registered mtime offset schedule (anchored to `skew-arm-epoch`) exclusively to files inside an external `--honey-dir` (refusing symlinks and path traversal). Exfiltrated copies preserve either in-file synthetic timestamps or skewed filesystem mtimes, providing self-proving provenance of unauthorized copying.

---

## 4. Deterministic Response Ladder (`R0`–`R4`)

Pre-decided escalation tiers eliminate improvisation under incident stress:

| Tier | Trigger | Deterministic Action Sequence |
|---|---|---|
| **R0 — Detect & Seal** | Any `T1`–`T8` or `H1`–`H4` event | Capture event JSON -> compute SHA-256 self-seal/sidecar -> append to sealed journal. Zero auto-deletion; evidence preservation comes first. |
| **R1 — Isolate** | Operator confirms active intrusion / takeover | Sever debug/ADB/MDM transports; bulk-revoke OAuth tokens & `.watch` subscriptions; enforce physical FIDO2 keys; rotate recovery fields; block anomalous source prefixes at firewall. |
| **R2 — Package & Escalate** | Third-party / statutory / provider action needed | Generate signed, hash-manifested evidence bundle (`collect -> sha256 -> custody chain -> export`) formatted for law enforcement, telecom fraud desks, privacy regulators, or OEM DPOs. |
| **R3 — Recover & Rebuild** | Wipe or config tamper (`A7`) confirmed | Diff against last verified `seal.py` manifest; carve/recover journaled or `.LOG1`/`.LOG2` state (`forensics/`); rebuild host/containers exclusively from verified upstream images (never from local caches). |
| **R4 — Deterrence Filing** | Honeywell/canary marker (`H1`/`H2`/`H4`) surfaces externally | Route self-proving marker custody chain + `R2` bundle to statutory/provider abuse desks. |

---

## 5. Umbra Temporal-Integrity Protocol Evaluation

Summary of how the five Umbra protocols apply to `shriek`'s defensive and forensic timelines:

1. **MSTF (Multi-Source Time Fusion)**: Applicable wherever events appear across `>= 2` genuinely independent clocks (e.g., server-stamped mail headers vs. cloud audit logs). Correctly **refuses** to admit zero-epoch (`REALTIME == 0`) traces into the trusted timeline without an independent witness anchor.
2. **WTP (Witnessed Timestamping)**: Grades timeline events by independent witness count. Single-host artifacts (`mtime`, local `git` commit date, local Finder metadata) share one system clock (`w = 1`) and must be labeled *single-source claims* rather than independent quorums until a separate witness node is deployed.
3. **DQP (Drift Quarantine Protocol)**: Directly governs clock-source trust and `R3` recovery — quarantine a drifted *clock source* (discounting its timestamps to `claim` confidence) without discarding its underlying *evidence bytes*, and never penalize offline silence as malice (`InvNoFalsePos`).
4. **CHT (Clock-Free Ordering)**: Security and custody decisions rely on append-chain ordinal position (hash-chained logs, git DAG ancestry), treating wall-clock timestamps strictly as audit metadata and drift evidence.
5. **CREB (Commit-Reveal Randomness Beacon)**: Not required for single-estate defense; reserved for future multi-observer randomized audit schedules.
