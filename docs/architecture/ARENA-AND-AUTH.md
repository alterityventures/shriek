# Containment Arena, Key-Bound Authentication & Sovereign Platform Matrix

Consolidated specifications for `(1)` running untrusted/high-agency workloads inside a VM-floor Arena, `(2)` key-bound, zero-IdP authentication across hosts and services, and `(3)` sovereign hardware/OS selection for the Lab tier.

---

## 1. The Containment Arena Specification (VM Floor, Container/Zone Ring)

> *Treat the toolchain and browser — not merely the model — as the hazard.* Modern browsers expose WebBluetooth, WebUSB, and WebSerial; containers share a host kernel. Therefore **a VM is the floor, and containers/zones are the inner ring**.

### Six Mandatory Arena Rules
1. **Floor (Disposable VM / Dedicated Host)**: Snapshot the VM disk *before* and *after* every run. The block/ZFS snapshot diff *is* the ground-truth record of everything the workload touched. Never run experimental agents directly on the sealed evidence host.
2. **Ring (Container / Zone Inside the VM)**: Enforce hard CPU, memory, and PID quotas (`--memory`, `--cpus`, `--pids-limit` or illumos `rcapd`/`projects`). Mount only the scratch workspace; corpus paths and `.seal` directories never cross the VM wall.
3. **Policy-Locked Browser (When UI Testing Is Required)**: Fresh profile with zero logged-in accounts, zero sync, zero cookies, and **WebBluetooth / WebUSB / WebSerial disabled via OS/Enterprise Policy** (never CLI flags an in-box process could restart without).
4. **Logged Allowlist Egress**: Default `--network none` for forensic parsing; where external egress is explicitly required, route exclusively through an allowlist proxy that logs full connection metadata as evidence.
5. **Wired-First Comms & Yankable Hardware**:
   - **Standing Comms Doctrine**: Wired Ethernet (`eth`) for every stationary or lab machine; Wi-Fi and Bluetooth interfaces disabled at the driver/firmware layer where possible, not merely disconnected.
   - If a test explicitly requires radio/BLE hardware, pass a dedicated USB dongle into the VM so physical air-gapping is a literal pull-cord.
6. **OmniOS / illumos Native Alternative**:
   OmniOS provides an ideal bare-metal or QEMU host where **Zones** form the isolation ring, **ZFS** provides instantaneous atomic pre/post snapshots and bitrot-scrubbed storage, **Crossbow** (`vnics` / `etherstubs`) enforces wired-only virtual switching, and **DTrace** provides kernel-grade observability without container-daemon complexity.

---

## 2. Key-Bound Authentication Policy (Zero Shared Secrets, Zero Central IdP)

**Rule Zero**: *Nothing authenticates by bare possession of a copyable string.* A stolen token without its non-exportable private key must be cryptographically useless.

### 2.1 Standing House Auth Rules (`B1`–`B7`)
- **B1 — Human Layer**: Hardware passkeys / FIDO2 WebAuthn security keys primary; offline-backed password manager for legacy sites; **zero SMS 2FA** anywhere (eliminates SIM-swap pivot `A5`).
- **B2 — Service & Agent Layer**: Sender-constrained tokens only — **DPoP (RFC 9449)** for HTTP APIs and **mTLS (RFC 8705)** between controlled endpoints. Bare bearer tokens never cross a network.
- **B3 — Delegation Layer (Inter-Process / Sub-Task)**: Time-boxed, route-scoped, attenuable capability tokens (macaroon / caveated JWT pattern) rather than ambient credentials.
- **B4 — Secrets Hygiene**: Zero secrets in transcripts, prompts, CLI argv, or git history. Credentials live in `0600` runtime files or hardware keychains with explicit `{owner, created_at, expires_at}` metadata.
- **B5 — Cloud Audit Access (RFC 7523 SA + Signed JWT)**: When pulling cloud audit logs programmatically, use single-purpose read-only Service Accounts (`sa-audit`) authenticating via private-key-signed JWT assertion (`RFC 7523`) or keyless Workload Identity Federation — never shared OAuth client secrets (`GOCSPX-*`).
- **B6 — Protocol Upgrade Path**: GNAP (`RFC 9635`) if a custom grant server is ever needed; otherwise direct key-binding suffices.
- **B7 — No Central IdP Hostage Point**: Internal infrastructure runs **pairwise cryptographic trust** — hardware passkeys per operator, mTLS between hosts, and SHA-256/Ed25519-signed manifests for custody — with no central SSO console whose compromise unlocks the whole estate.

### 2.2 Compromised Cloud Project Rebuild Playbook (1-Hour Sequence)
1. **Evidence Before Deletion (10 min)**: Export full Cloud/Workspace Audit Logs across the exposure window; hash-seal immediately with `defsec/seal.py`; capture credential/consent configuration state.
2. **Revoke & Purge (10 min)**: Delete exposed OAuth clients and unaccounted API keys; record every deleted identifier + timestamp in the incident ledger; verify OAuth consent screen redirect URIs and test-user lists.
3. **Least-Privilege Rebuild (25 min)**: Provision dedicated read-only service accounts (`sa-audit`), grant minimal IAM roles (zero `Owner`/`Editor`), and authenticate via RFC 7523 signed JWTs with quarterly key rotation + `age`-encrypted offline backup.
4. **Domain & Acceptance Lock (15 min)**: Pin domain-verification TXT records permanently in registrar DNS; verify zero legacy secret prefixes remain anywhere; run one smoke-test audit pull and seal the output.

---

## 3. Sovereign Platform & Lab Hardware Evaluation Matrix

Weighted evaluation criteria: **Security Architecture (`S1`, 40%)**, **Owner Sovereignty (`S2`)**, **3-Year Maintainability (`S3`)**, **Unix/ZFS/Observability Engineering Clarity (`F1`, 25%)**, **PCIe/ECC Expandability (`E1`, 20%)**, **Local-Model Compute (`M1`, 15%)**.

| Platform | S1 | S2 | S3 | F1 | E1 | M1 | Role Verdict |
|---|---|---|---|---|---|---|---|
| **Qubes OS (Xen)** | 5 | 4 | 4 | 3 | 4 | 2 | **Adversarial Analysis Workstation**: unmatched VM compartmentalization (`sys-*`). |
| **OmniOS / illumos** | 4 | 5 | 3 | 5 | 3 | 1 | **Corpus Storage & Arena Slice**: ZFS checksums/snapshots + Zones + Crossbow + SMF + DTrace. |
| **NixOS** | 3 | 4 | 5 | 4 | 5 | 4 | **Declarative Lab Compute Host**: reproducible system generations + full PCIe/ECC/GPU support. |
| **Fedora (Hardened + SELinux)** | 4 | 3 | 5 | 3 | 5 | 5 | **Pragmatic Lab Compute Host**: strong SELinux confinement + current kernel/KVM/GPU support. |
| **OpenBSD** | 5 | 5 | 4 | 4 | 2 | 1 | **Perimeter / Bastion Router**: `pledge`/`unveil`, `pf`, `W^X`; not for bulk ZFS or GPU ML. |
| **FreeBSD** | 4 | 5 | 4 | 4 | 4 | 2 | **Solid Middle Ground**: `jails` + `capsicum` + ZFS + `bhyve`. |
| **Raptor POWER9/10** | 3 | 5+ | 2 | 5 | 3 | 1 | **Maximum Firmware Sovereignty** (open BMC/firmware, zero ME), high cost, limited ML ecosystem. |
| **macOS / Asahi (Apple Silicon)** | 3 | 2–4 | 4 | 2 | 1 | 4 | **Local-Small Operator / Unified-Memory Appliance**: silent, efficient, zero internal PCIe slots. |

### Reference `LAB-BIG` Workstation Specification ("Slots + ECC + ZFS" Direction)
- **CPU / Board**: Workstation tower (Threadripper PRO or EPYC 7002/7003 class) with 8-channel ECC RDIMM and high PCIe lane count.
- **Memory**: `256–512 GB` ECC RDIMM (protects long-running hashing, ZFS ARC, and DuckDB/graph joins against bit flips).
- **Storage**: `2x NVMe` ZFS mirror (OS/containers) + `>= 4x HDD/SSD` ZFS `raidz2` (bitrot-scrubbed evidence mirror) + external cold shuttle drives.
- **Compute**: Dual `24 GB` or single `48 GB` workstation GPU passed through to an isolated `--network none` inference VM for local model runs under `P-01` manifest pinning.
