# Hypervisor Compartmentalization & Boot-Chain Hardening

Hardware compartmentalization (`Qubes/Xen` on `x86_64` + `Asahi/m1n1/KVM` on `arm64`), boot-chain lockdown (`Ventoy` / `GRUB` / `UEFI` / `m1n1`), and rescue-media separation (`MediCat` GPT vs. MBR).

---

## 1. Dual-Architecture Boot & Compartmentalization Topology

```text
┌─────────────────────────────────────────────────────────────────────────┐
│                        THE DEFSEC BOOT-ORDER                            │
│                                                                         │
│   POWER ON                                                              │
│     │                                                                   │
│     ▼                                                                   │
│  ┌─────────────────────────────┐      ┌──────────────────────────────┐  │
│  │  VENTOY / UEFI (x86_64)     │      │  m1n1 / Apple Boot Policy    │  │
│  │  menu: PBKDF2-locked        │      │  boot-object allowlist:      │  │
│  │  ISOs: SHA-256 sealed       │      │  macOS + Asahi Linux only    │  │
│  │  timeout: 3s, hidden        │      │  timeout: 0 (direct boot)    │  │
│  └──────────┬──────────────────┘      └──────────┬───────────────────┘  │
│             │                                    │                      │
│             ▼                                    ▼                      │
│  ┌─────────────────────────────┐      ┌──────────────────────────────┐  │
│  │  QUBES OS (Type-1 Xen)      │      │  ASAHI LINUX / macOS (arm64) │  │
│  │  VT-x / AMD-V + IOMMU       │      │  KVM/arm64 + native stdlib   │  │
│  │                             │      │                              │  │
│  │  ┌───────────────────────┐  │      │  ┌────────────────────────┐  │  │
│  │  │ sys-forensic          │  │      │  │ arm64-forensic VM/box  │  │  │
│  │  │ boxed dissectors,     │  │      │  │ --network none         │  │  │
│  │  │ regwalk, pytoolbox    │  │      │  │ identify, perfetto_rig │  │  │
│  │  ├───────────────────────┤  │      │  ├────────────────────────┤  │  │
│  │  │ sys-baseline          │  │      │  │ arm64-baseline         │  │  │
│  │  │ census, seal, audit,  │  │      │  │ defsec stdlib watchers │  │  │
│  │  │ silence watch         │  │      │  └────────────────────────┘  │  │
│  │  ├───────────────────────┤  │      │                              │  │
│  │  │ sys-honey             │  │      │                              │  │
│  │  │ isolated decoy surface│  │      │                              │  │
│  │  ├───────────────────────┤  │      │                              │  │
│  │  │ sys-secure            │  │      │                              │  │
│  │  │ operator admin + keys │  │      │                              │  │
│  │  ├───────────────────────┤  │      │                              │  │
│  │  │ sys-net               │  │      │                              │  │
│  │  │ firewall + wired NIC  │  │      │                              │  │
│  │  ├───────────────────────┤  │      │                              │  │
│  │  │ sys-vault             │  │      │                              │  │
│  │  │ air-gapped seals/keys │  │      │                              │  │
│  │  └───────────────────────┘  │      │                              │  │
│  └─────────────────────────────┘      └──────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────┘
```

### Compartment Blast-Radius Rule (`P-19`)
Every compartment (`sys-*` qube, KVM guest, or OmniOS zone) owns a separate filesystem, memory space, and network namespace:
- **`sys-forensic`**: Runs untrusted artifact parsers (`identify.py`, `regwalk`, `perfetto_rig.py`, `volatility3`, `plaso`) with **zero network access**. Compromising a parser compromises at most one disposable analysis VM.
- **`sys-vault`**: Holds signing keys, `age` private identities, and master seal manifests with **no network interface** (one-way file copy verification only).
- **`sys-net`**: Sole compartment holding physical network hardware (wired Ethernet by policy).

---

## 2. Boot-Chain Hardening Checklist

*The boot chain is the root of the custody chain.* Every stage from firmware to full-disk encryption is locked and sealed:

### 2.1 UEFI / BIOS Firmware (`x86_64`)
- Set a strong **BIOS/UEFI Supervisor Password**.
- Lock boot order to internal hypervisor disk; disable external USB/PXE boot unless unlocked at the firmware prompt.
- Enable **VT-x / AMD-V** and **VT-d / AMD-Vi (IOMMU)** (mandatory for Qubes `sys-net` / `sys-usb` DMA isolation).
- Keep **Secure Boot** enabled with verified distro/shim keys (or owner-enrolled Machine Owner Keys).

### 2.2 GRUB2 Hardening (`Qubes dom0` / Linux Hosts)
1. **Superuser PBKDF2 lock** (`/etc/grub.d/40_custom`):
   ```text
   set superusers="root"
   password_pbkdf2 root grub.pbkdf2.sha512.10000.<salt>.<hash>
   ```
   Generate via `grub-mkpasswd-pbkdf2`. Prevents interactive kernel-parameter edits (`init=/bin/sh`), GRUB console access, and unauthorized entry booting.
2. **Entry & menu lockdown** (`/etc/default/grub`):
   ```text
   GRUB_DISABLE_RECOVERY="true"
   GRUB_DISABLE_SUBMENU="y"
   GRUB_TIMEOUT=3
   GRUB_TIMEOUT_STYLE="hidden"
   ```
3. **Config Custody Seal**: Seal `/boot/grub/grub.cfg` and `/boot/efi` with `python3 -m defsec.seal` after every legitimate kernel update; alert on any unscheduled drift.

### 2.3 Apple Silicon `m1n1` / Boot Policy (`arm64`)
- Apple Silicon enforces cryptographic boot policy via `LocalPolicy` in Secure Enclave / recoveryOS.
- Pin allowed boot objects strictly to the primary macOS volume and (if installed) the signed Asahi `m1n1` stage, with direct-boot timeout `0`. Switching boot policy requires physical power-button recovery entry + owner credentials.
- **Honest platform fence**: Asahi Linux provides native `aarch64` KVM and Linux forensic toolchains on M-series hardware, while macOS natively runs all `defsec/` stdlib tools and FileVault XTS-AES-128/256 encryption.

### 2.4 Data-at-Rest Encryption & Lockout Prevention
- **macOS**: FileVault 2 enabled; no automatic login.
- **Linux / Qubes**: LUKS2 (`aes-xts-plain64`, Argon2id + optional TPM2 PCR binding for boot measurement).
- **Mobile**: Stock File-Based Encryption (FBE) + hardware-backed strong passcode + USB data-block when locked.
- **Recovery Key Rule**: Store offline recovery keys encrypted or on physical off-site hardware media so defender hardening never causes self-lockout.

---

## 3. Rescue & Diagnostic Media (`Ventoy` + `MediCat` GPT/MBR Discipline)

- **Boot-Media Installer Constraint**: `Ventoy2Disk.sh` requires raw block-device access on Linux (macOS IOKit restricts raw partition-scheme boot-sector writes). Flash rescue USB drives from a clean Linux host/VM.
- **Dual GPT + MBR Boot**: Ventoy natively supports both UEFI/GPT and Legacy BIOS/MBR boot targets from a single rescue drive, or keep two physically distinct read-only USB sticks (one UEFI-GPT, one Legacy-MBR) for older hardware acquisition.
- **ISO Custody**: Every rescue/installer ISO (`Qubes`, `Arch`, `Debian`, `MediCat`, `OmniOS`) in `/ventoy/` is verified against upstream PGP/SHA-256 signatures *and* sealed with `defsec/seal.py`, with Ventoy's `ventoy.json` menu password (`pbkdf2`) enabled.
