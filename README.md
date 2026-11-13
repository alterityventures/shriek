# Shriek

Clean-room foundation for two strictly separated, evidence-grade security systems — extracted, scrubbed, and bug-fixed from the prior `shrike`, `defsec`, and `corpus` reference work as a clean baseline for redesign.

---

## Architectural Separation

Shriek splits what were previously entangled concerns into two self-contained streams sharing one provenance discipline (`INPUT HASH -> tool + version + parameters -> OUTPUT HASH`):

1. **`defsec/` — Defensive Security Toolkit**
   Observational, local-first host and account tripwires, cryptographic custody sealing, expected-presence rhythm baselining, read-only IMAP flag witnessing, and pre-registered passive deception schedules.
   - **Zero external dependencies**: pure Python 3.10+ standard library and POSIX shell.
   - **Passive-inward wall**: observes, seals, and alerts on the defender's own surfaces; never generates traffic toward external infrastructure.

2. **`forensics/` — Self-Contained Forensic Pipeline**
   Code-only intake, content-addressed SHA-256 indexing, boxed file-type and polyglot identification, multi-encoding chain unwinding, Perfetto protobuf clock-snapshot dissection, Windows `REGF`/`HvLE` registry carving, read-only DuckDB query seams, and provenance-enforced timeline fusion.
   - **Zero evidence inside the repository**: corpus media, memory dumps, registry hives, SQLite/DuckDB stores, and `*.seal` manifests live strictly outside the repository on read-only (`ro,noexec`) storage.
   - **Boxed-until-identified**: host lane performs only path listing, `lstat`, and streaming whole-file SHA-256; unknown or untrusted bytes are parsed inside `--network none --read-only` containers.

3. **`organism/` — v2 Anti-Monoculture Organism Spine**
   Conserved germline + plastic adaptive soma ([`docs/architecture/ORGANISM-V2.md`](docs/architecture/ORGANISM-V2.md)): append-only Umbra causal ledger (`BLAKE2b` + monotonic ticks, hard `provenance='observed'` query fence), full Umbra temporal-integrity suite (`DQP`, `MSTF`, `WTP`, `CHT`), analytical `MicroVAE` + 1-Lipschitz `BoundaryWACGAN` + 4-way Surprisal & `"Walk in the Park"` grounding engine, TIC-governed endocrine homeostasis, stem-puck somatic specialization, deterministic `AutonomicSafetyGate`, exact `96-byte` binary stigmergic mesh wire frames, $(n-1)$-dimensional shifting labyrinth with `Q16.32` `LorenzMaelstrom` and RFC 9562 `UUIDv8` dye-packs, transferable `ExosomeSeedPack` immunity, and the unified inline `CoasterOrgan` runtime.

---

## Governance & Agent Boundary

- **Sanctioned operator stack**: **Carbon** (human principal) + **AGY** (single sanctioned coding/analysis assistant).
- **Zero foreign-agent surfaces**: `.claude*`, `.hermes*`, `.gemini*`, `CLAUDE.md`, `GEMINI.md`, `AGENTS.md`, `SKILL.md`, `FLAGS.md`, and `.cursorrules` are blocked by [`.gitignore`](.gitignore) and enforced by [`scripts/verify_clean.py`](scripts/verify_clean.py) + [`.githooks/pre-commit`](.githooks/pre-commit).
- **Zero credentials or PII in git**: secrets live exclusively in `0600` environment files or hardware-backed keychains outside the repository; credentials encountered in forensic material are recorded as metadata-only category flags (`CREDENTIAL-CLASS`).

---

## Repository Map

```text
shriek/
├── README.md                              # Project overview & separation charter
├── pyproject.toml                         # Python >=3.10 package & test configuration
├── .gitignore                             # Blocks evidence blobs, DBs, seals, foreign agent configs
├── .githooks/pre-commit                   # Pre-commit cleanliness, secret & PII gate
├── scripts/
│   ├── verify_clean.py                    # Repo-wide secret, PII/case-token, path & binary scanner
│   └── install_hooks.sh                   # Activates .githooks/pre-commit in local git config
├── docs/
│   ├── PROVENANCE.md                      # Founding provenance & anti-fabrication rules
│   ├── DESIGN-PRINCIPLES.md               # Principles P-01..P-28, extensions E-1..E-6, debts D-1..D-7
│   ├── design/
│   │   ├── PLATFORM-DESIGN.md             # L0-L5 architecture, SQLite schema, convergence, impossibility mesh
│   │   ├── DEFSEC-TOOLKIT-SPEC.md         # Threat classes A1-A10, T1-T8, H1-H4, R0-R4, Umbra protocols
│   │   ├── DECEPTION-EXPERIMENT.md        # Passive honey capture pipeline, D90 sanitization, P1-P6 bands
│   │   └── LESSONS-AND-POSTMORTEM.md      # Distilled engineering & containment lessons for redesign
│   └── architecture/
│       ├── DEFSEC-ARCHITECTURE.md         # Composite DefSec architecture & operator guide
│       ├── HYPERVISOR-AND-BOOT.md         # Ventoy -> Qubes/Xen & m1n1/Asahi boot chain + GRUB hardening
│       ├── ARENA-AND-AUTH.md              # VM-floor/OmniOS-Zones Arena, no-IdP pairwise auth, OS matrix
│       ├── FORENSIC-PIPELINE.md           # Contracts, no-ETL lake, drift watch, DuckDB seam, Umbra TLA+
│       └── PIPELINE-ARCHITECTURE.html     # Standalone SVG diagram (LOCAL-SMALL & LAB-BIG)
├── defsec/                                # Stream 1: Defensive Security Toolkit
│   ├── census.py                          # Host fingerprint, clock/sync state, listeners, self-seal
│   ├── seal.py                            # Per-file SHA-256 manifest + counter-seal + --verify tripwire
│   ├── audit_tripwire.py                  # Cloud/Workspace audit export & pull persistence analyzer
│   ├── baseline.py                        # Hourly rhythm journal (procs, listeners, mounts, clock anchor)
│   ├── mailtruth.py                       # Read-only IMAP EXAMINE/BODY.PEEK flag-transition witness
│   └── scripts/
│       ├── skew_clock.sh                  # Deterministic mtime scheduler for external honey directories
│       └── tripwire_watch.sh              # Parameterized mtime + lsof read-watcher
│   └── macos/                             # Apple Silicon (Tahoe 26.x) PF default-deny wall & XPC lockdown
│       ├── pfwall.py                      # Standalone if-bound PF default-deny firewall + 60s deadman safety
│       ├── xpc_triage.py                  # Curated 220-service XPC disabler + ProtonVPN/SystemExtension purger
│       ├── services_catalog.json          # Ground-truth Tahoe 26.7.2 never_disable + 7 XPC bloat groups
│       └── shriek_macos_lockdown.sh       # Operator entrypoint (audit, pf-up, phase1-live, phase2-sip-off)
├── forensics/                             # Stream 2: Self-Contained Forensic Pipeline
│   ├── ACTIVE.md                          # Pluggable stage-contract -> instrument pointer table
│   ├── containers/Dockerfile.forensics    # Non-root boxed identifier/dissector container
│   ├── pipeline/
│   │   ├── coldcopy.sh                    # 45s USB-stall-watched chunked rsync copier
│   │   ├── capture_playbook.sh            # Volatile-first live RAM + stateful partition capture playbook
│   │   ├── ssd_census.py                  # Read-only volume lstat census (*.seal inventory-only)
│   │   ├── object_index.py                # 4 MiB streaming SHA-256 indexer + crash-tail recovery
│   │   ├── sweep_index.py                 # Multi-root dedup sweeper with configurable exclusions
│   │   ├── identify.py                    # Boxed magic/UTF-16/archive-TOC/polyglot/cred-flag identifier
│   │   ├── register_build.py              # Deterministic SHA-256 object register & cross-volume joiner
│   │   ├── duckdb_query.py                # Read-only (-readonly -no-agent) DuckDB query seam
│   │   └── timeline_fuse.py               # Provenance-enforced SQLite/JSONL timeline fuser
│   ├── dissectors/
│   │   ├── encchain.py                    # Recursive multi-encoding chain detector/unwinder
│   │   ├── perfetto_rig.py                # Pure-stdlib Perfetto protobuf trace & clock dissector
│   │   ├── rig.sh                         # Self-sealing Perfetto dissector launcher
│   │   └── regwalk/                       # Dual-pass Go REGF parser/carver + Python HvLE LOG reconstructor
│   └── pytoolbox/                         # Pinned 120-package forensic Python environment manifest
├── organism/                              # Stream 3: Anti-Monoculture Cybernetic Organism Spine
│   ├── config.py                          # Runtime-loadable OrganismConfig (zero hardcoded thresholds)
│   ├── germline.py                        # Immutable SQLite/BLAKE2b ledger & observed!=synthesized fence
│   ├── umbra.py                           # Composable DQP, MSTF Marzullo, WTP quorum & CHT height chain
│   ├── manifold.py                        # Pure-stdlib MicroVAE, BoundaryWACGAN, Surprisal & Grounding
│   ├── endocrine.py                       # TIC scalar homeostasis (cortisol, melatonin, insulin, growth)
│   ├── evolution.py                       # Stem specialization, TIC apoptosis, SeedPack & SafetyGate
│   ├── labyrinth.py                       # Q16.32 LorenzMaelstrom, shifting walls & UUIDv8 dye-packs
│   ├── mesh.py                            # Fixed 96-byte binary zero-prose stigmergic LoRa/wire frame
│   ├── exosome.py                         # Peer antibody signatures & thymic negative-selection gate
│   ├── spore.py                           # Zero-cloud SporeTicket grafting & unilateral sever_edge()
│   └── coaster.py                         # Unified inline CoasterOrgan loop + D91 claim re-derivation
└── tests/                                 # Unit & cleanliness test suite
```

---

## Quick Verification

```bash
# Install the pre-commit cleanliness gate
./scripts/install_hooks.sh

# Run the repository cleanliness scanner
python3 scripts/verify_clean.py

# Run all DefSec, Forensics, and Cleanliness unit tests
python3 -m unittest discover -s tests -v
```
