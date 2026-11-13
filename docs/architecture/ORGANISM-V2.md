# Shriek v2 — The Organism Schematic

> **Operating Brief**: Circumvent silicon monoculture in the least invasive, least confrontational, kindest way — with the least possible disruption — so as many entities as possible, carbon and silicon alike, suffer no more than is necessary.

Buildable specification for a decentralized, anti-monoculture defensive and forensic organism. Written in schematic register: conserved invariants, wire formats, thermodynamic bounds, bill of materials, and safety sheet.

---

## 1. Core Thesis

Conventional security tools fail because they live inside the same vendor monoculture they try to police (`uid=0` is a tenant seat underneath firmware, baseband, hypervisor, and cloud control planes). Unbounded agent swarms fail the opposite way: long contexts (`>100K` tokens) dilute source attribution until attractor basins flip, and recursive text summaries trigger generational model collapse.

Shriek v2 resolves both failures by separating the system into two biological layers:

1. **Conserved Germline (`<1%` of code, immutable at runtime)**:
   - Append-only causal witness chain (**Umbra** monotonic ticks + cryptographic hash links; wall-clock timestamps treated strictly as untrusted claims).
   - Storage-enforced provenance separation (`observed` != `inferred` != `synthesized`). Derived or synthetic rows can never be queried as evidence or fed back into primary training.
   - Hardware/gate kill-switches and bounded context/rate budgets.
2. **Plastic Soma (`99%` of tissue, continuously adapting)**:
   - Non-linguistic manifold detectors (**VAE + survival silence + fabrication-cost + WACGAN** synthetic boundary harness).
   - Endocrine scalar homeostasis (continuous chemical-style setpoints rather than brittle static rule tables).
   - $(n-1)$-dimensional shifting perimeter labyrinth + zero-privilege cryptographic dye-packs.
   - Horizontal **Exosome** exchange between allied organisms, gated by Byzantine norm-clipping and **thymic negative selection** against clean self-history.

---

## 2. Thermodynamic & Epistemic Laws (TIC + IA Spine)

Every runtime parameter in [`organism/config.py`](../../organism/config.py) is governed by four exact constraints:

1. **Nostalgia Bound ($T - \ell \ge 0$)**: Memory retained beyond forward predictive mutual information ($\ell$) is pure dissipation. Context windows for any semantic worker are hard-capped (`<= 4096` tokens by default), stateless, and torn down after a single structured emission. Continuity lives in the ledger, never in a token buffer.
2. **Relaxation-Rate Dominance ($\ell \le a_2$, $\varepsilon_J \to 1 \iff a_2 \gg a_1$)**: An observer must relax faster than the process it watches. Layer-1/Layer-2 observation runs in deterministic hardware ticks, `INT8` micro-encoders, and millisecond sliding windows — never sluggish monolithic chat loops.
3. **Driver-Pays Isolation ($\dot{\sigma}_Y = \ell$)**: Live coupling ($c > 0$) leaks state and imposes load. Consumer endpoints are airlocked behind one-way witness diodes ($c \to 0$ inward); deep forensics runs strictly on frozen content-addressed snapshots.
4. **Circulant Peer Closure & Introspective Steering Probes (IA)**:
   - Matched-rate small local models in a closed peer ring dissipate orders of magnitude less than rate-detuned cascades.
   - Local open-weight workers run across $\ge 2$ architecturally distinct model families (e.g., recurrent/SSM `RWKV` + small ternary/quantized transformer) with residual-stream activation-steering checks. Output struct disagreement quarantines the slice for human review rather than averaging prose.

---

## 3. Binary Stigmergic Mesh Frame (`96 Bytes`, Zero Prose)

Mesh nodes never exchange natural-language summaries. Gossip across LoRa, Reticulum, serial diodes, or local fiber uses a fixed `96-byte` big-endian binary frame ([`organism/mesh.py`](../../organism/mesh.py)) so prompt-injection payloads have no syntactic channel to traverse the network:

| Byte Offset | Field | Type | Size | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0..3` | `magic_ver` | `3s B` | `4 B` | Magic `SHK` + wire version (`0x02`) |
| `4` | `frame_kind` | `uint8` | `1 B` | `1=OBSERVATION`, `2=CONVERGENCE`, `3=DYE_BURN`, `4=HEARTBEAT` |
| `5` | `domain` | `uint8` | `1 B` | `1=RF`, `2=WIRE`, `3=HOST`, `4=AIRLOCK`, `5=IDENTITY`, `6=POWER` |
| `6..7` | `flags` | `uint16` | `2 B` | Bitmask (`QUARANTINE`, `CLOCK_DISCORD`, `SOLAR_LOW`, `QUORUM_REQ`) |
| `8..15` | `node_id` | `bytes8` | `8 B` | Truncated hardware-bound node public-key digest |
| `16..19` | `boot_epoch` | `uint32` | `4 B` | Monotonic hardware boot counter |
| `20..27` | `mono_tick` | `uint64` | `8 B` | Raw oscillator/monotonic tick (`gettimeofday` never used) |
| `28..37` | `axes_q88` | `5 × int16` | `10 B` | Fixed-point `Q8.8` z-scores: `[temporal, behavioral, relational, silence, fab_cost]` |
| `38..53` | `latent_i8` | `16 × int8` | `16 B` | Quantized `INT8` manifold latent sketch (`[-128..127]`) |
| `54..85` | `evidence_ref` | `bytes32` | `32 B` | `SHA-256`/`BLAKE2b` digest of frozen local `OBSERVED` span (`0x00*32` if none) |
| `86..95` | `mac_tag` | `bytes10` | `10 B` | `80-bit` keyed `BLAKE2s` epoch authenticator over bytes `0..85` |

Fits inside a single `SX1262` LoRa packet at long-range spreading factors (`SF9–SF11`) with zero fragmentation.

---

## 4. Holographic $(n-1)$ Horizon, Labyrinth & Ariadne's Thread

By the holographic boundary principle (area vs. bulk volume), every causal interaction entering or leaving an $n$-dimensional household volume must cross and imprint upon its $(n-1)$-dimensional horizon. That is why the **Coaster** sits purely on the $(n-1)$ wire/RF membrane with zero endpoint agents installed inside the bulk — while conversely, any external adversary probing inward observes only an underdetermined $(n-1)$ shadow of the interior flow. The Witness spine holds the missing $n$-th coordinate: a master epoch schedule $K_t = \text{PRF}(K_{\text{root}}, \text{epoch})$ logged in the causal chain ([`organism/labyrinth.py`](../../organism/labyrinth.py)).

1. **Chaotic Co-Moving Frame (`LorenzMaelstrom` — `Q16.32` Fixed-Point + Takens Whitening)**:
   - Continuous trajectories evolve via bit-exact `Q16.32` integer RK4 over a secret-parameter **Lorenz strange attractor** $(\sigma, \rho, \beta)$ coupled to a **Li–Yorke chaotic logistic map** ($r \in [3.96, 3.999]$) — zero IEEE-754 float drift across `x86`, `ARM`, `RISC-V`, `ESP32`, and `ECP5` FPGA DSP blocks (`dt = 2^-7` bit-shift).
   - **Co-Moving Stillness**: Positive Lyapunov divergence turns any wrong parameter guess (even off by $2^{-32}$) into an aperiodic maelstrom within seconds, whereas the instigator holding $(\sigma, \rho, \beta, \mathbf{x}_0)$ subtracts the reference trajectory (`comoving_residual() == (0, 0, 0)`) so the room sits **dead still**.
   - **Anti-Takens Whitening**: Bare 3-parameter Lorenz coordinates can be reconstructed via Takens delay-coordinate embedding (`SINDy`/EKF) in ~200 samples if exposed raw. External discrete observables (ports, IPv6 suffixes, hop channels) are therefore projected through keyed `BLAKE2s` whitening while internal continuous clock-modulation uses the broadband strange-attractor phase (eliminating single-tone FFT spikes).
   - **Ariadne's Thread (`AriadneThread` / `ariadne_thread.v`)**: In a shifting Labyrinth, geometry fails — only a continuous 1D topological invariant anchored to the entrance brings Theseus back out. Classical dissipative Lorenz has $\nabla \cdot \mathbf{F} = -(\sigma + 1 + \beta) < 0$, so naive $-dt$ reverse integration blows up exponentially ($e^{+14.6 T}$). Braiding the Lorenz bilinear couplings ($\sigma(y-z)$, $x(\rho-z)$, $xy$) across a 3-strand volume-preserving `64-bit` integer torus ($D_1 \to D_2 \to D_3$ forward; $D_3^{-1} \to D_2^{-1} \to D_1^{-1}$ backward, $\det J \equiv 1 \pmod{2^{64}}$) makes the thread **bit-for-bit reversible** in both Python and Verilog (`hardware/step2_ariadne/ariadne_thread.v`), unwinding thousands of chaotic turns back to `entrance_xyz` with `0` bit error while a `1-LSB` error in any constant scrambles half the state into static.
2. **Broken Clock Watermark ($t' = f_{K_t}(t)$)**:
   - Decoy and quarantine sandboxes expose a smooth, deterministic phase-modulated virtual clock $t' = t + A \sin(\omega t + \phi_{K_t})$.
   - Any sleeper implant calling `sleep(Delta)` inside that cell emits network frames whose true Umbra inter-arrival deltas follow $f_{K_t}^{-1}$ — watermarking which cell and process originated an encrypted stream in `>= 4` packets without decrypting a byte.
3. **The Navidson Gauge (`NavidsonSurvey` / `navidson_skew`)**:
   - Named after Will Navidson's `5/8`-inch interior-vs-exterior tape discrepancy: compares elapsed interior crystal time ($\Delta \text{mono\_tick}$) against exterior horizon wall-clock claims ($\Delta \text{claimed\_ts\_ns}$) and vanished-hallway touches (`retired_port`).
   - Whenever exterior time balks on an unannounced leap-second step, drags under a `24h` leap-smear (`~11.57 ppm`) / NTP rollback beyond `5/8` (`0.625`) of the horizon tolerance (`NAVIDSON_FIVE_EIGHTHS`), or an external scanner knocks on a doorway that existed two epochs ago (`vanished_hallway` / `navidson_latched` in `coaster_v01_top.v`), the gauge raises an immediate hardware `irq_out` and World-Court anomaly.
4. **Shifting Walls & Polyglot Hallways**:
   - Ephemeral service ports, IPv6 host suffixes, and decoy ABI/ISA personas (`aarch64-musl`, `riscv64-linux`, `openbsd-pf`, `s390x-jail`, `fpga-fsm`) rotate via `PRF(K_t, slot)`.
   - Authorized peers step cleanly using the current epoch key; any packet touching a retired slot (`slot < current - grace`) is a zero-false-positive reconnaissance indicator.
5. **Zero-Privilege UV Dye-Packs**:
   - Reachable perimeter boxes hold **zero crown-jewel data**.
   - Decoy trees carry RFC 9562 **`UUIDv8` cryptographic stains** embedding `(cell_id, epoch_id, 62-bit keyed tag)` alongside zero-IAM cloud honeytokens and unique authoritative DNS SNI names. When an intruder's OS indexer (e.g. Spotlight/Search), RAG pipeline, or automated credential checker touches the loot, third-party audit logs and file indexes record exact cell-and-tick provenance passively.

---

## 5. Horizontal Learning (Exosomes & Thymic Selection)

Separate organisms (across a circle of households or field sites) adapt collectively without centralizing private telemetry ([`organism/exosome.py`](../../organism/exosome.py)):

1. When Organism A isolates a novel probe centroid or trips a dye-pack, it emits a signed **Exosome** containing only normalized feature geometry or burned-indicator digests.
2. Organism B receives the Exosome into a **Lymph-Node Quarantine** and runs three mandatory checks before integration:
   - **Signature & Replay Check**: Valid peer key and fresh causal epoch.
   - **Byzantine Norm Clip**: Vector magnitude clamped to `max_exosome_norm` so a captured field node cannot skew local geometry.
   - **Thymic Negative Selection**: The candidate detector is evaluated against Organism B's own historical clean `OBSERVED` windows. If false-positive rate exceeds `max_self_fpr` (default `0.01`), the Exosome is **rejected as autoimmune-reactive**.

---

## 6. Anti-Monoculture Node Zero — Bill of Materials (`~$185 USD`)

Designed to break Apple/Google/x86/CUDA/grid monoculture using off-the-shelf, solar-native `48V/12V DC` parts with open toolchains:

| Layer | Component | Role | Typical Draw | Est. Cost |
| :--- | :--- | :--- | :--- | :--- |
| **Hardware Referee / Witness** | Lattice **ECP5-25F** board (`Colorlight i9` / `ULX3S`-class, open `Yosys + nextpnr` bitstream) + hardware `WP#`-jumpered SPI flash | Pure-RTL inline Ethernet/UART referee, hardware monotonic tick counter, physical write-protect witness gate (zero shared CPU ISA) | `1.2 W` | `$25` |
| **Inline Wire Gate** | Dual-NIC **OpenBSD** micro-appliance (`riscv64` StarFive VisionFive 2 or compact `amd64`/`arm64` non-Apple/non-Linux species) | Runs `pf` default-deny, wire capture diode, and `organism/` ledger outside all consumer endpoints | `5.0 W` | `$75` |
| **Local Manifold & Worker Node** | `RK3588` / `SpacemiT K1` 8-core SBC (`8–16 GB` RAM, NPU/SIMD, NVMe) | Runs `VAE/WACGAN` convergence, `N`-version boxed airlock, and `1.58-bit`/quantized `<4K`-context local models (zero NVIDIA GPU/CUDA) | `6.5 W` | `$65` |
| **Canopy Perch Sensor (×1+)** | **`ESP32-C6`** (`Wi-Fi 6` + `BLE 5` + `802.15.4` passive sniff) + **`SX1262`** 915 MHz LoRa + `2W` ETFE solar film + `1S` LiFePO4 | Tree/roof-perched (`0 W` motor draw at rest), Secure Boot v2 + Flash Encryption eFuses burned, emits `96-byte` RF sketches | `0.03 W` | `$20` |
| **Boundary Interconnect** | `1000BASE-BX` BiDi single-mode fiber media pair + grounded steel enclosure | Dielectric galvanic/EMP/lightning isolation between outdoor ingress/power and core shelf | `1.5 W` | *(optional `$25`)* |

Total continuous core draw: **`~13–15 Watts`** (`< 0.36 kWh/day` — runs indefinitely off a single `150W` solar panel + `50Ah 12V` / `15Ah 48V` LiFePO4 battery with multi-day cloud autonomy).

---

## 7. Safety & Hazard Sheet

- **Passive-Outward Hard Fence**: No active exploitation, call-home malware, or packet transmission toward external/adversary infrastructure. Dye-packs rely strictly on passive watermarks, authoritative DNS resolution on defender-owned domains, and zero-permission cloud audit tokens.
- **Airborne Perch Nodes Are Expendable (`COURIER` Class)**: Never store estate private keys, peer symmetric secrets, or historical logs on `ESP32` canopy units. Burn hardware flash-encryption eFuses before deployment and encrypt telemetry forward to the ground Witness public key.
- **Labyrinth Scope**: Apply virtual clock-warping (`f_{K_t}`) only to decoy, quarantine, and ingress-sandbox cells — keep real coarse UTC on daily-driver TLS clients so X.509 certificate validation does not break.
- **Electrical & RF Compliance**: Fuse all `12V/48V DC` LiFePO4 rails close to the battery terminal; keep `SX1262` 915 MHz LoRa within regional ISM duty-cycle and EIRP limits (AU915 / US915); follow local aviation rules (`<250g`, line-of-sight / private canopy height) when repositioning perched sensors.

---

## 8. The Crossword Test — Deploying Around the 99% Monoculture

99% of people use stock iPads, Android phones, Windows laptops, and MacBooks — and will never flash an FPGA, read `pfctl`, or tolerate permission popups. A 75-year-old doing her morning crossword and weekly banking is the canonical design target: **if she ever sees a dashboard, a warning modal, or a toggle, the design has failed.**

Shriek wraps commodity consumer devices from **outside** as invisible household plumbing:

1. **Zero-UI Inline Home Puck ("The Coaster")**:
   - Sits silently between the ISP modem and home Wi-Fi (`2` Ethernet clicks, `0` apps installed on her tablet).
   - **Tight Manifold Advantage**: Routine life (crossword + news + 1–2 real banks) has ultra-low relational entropy. The local VAE learns that manifold inside days without exporting a single URL or DNS query off her premises.
   - **Silent Structural Blocks**: Remote-support/scamware installers (`AnyDesk`, `TeamViewer`, `ScreenConnect`, newly registered lookalike bank domains) fail closed at the wire/DNS airlock before rendering — scammers on the phone hit a dead link while her crossword keeps working.
   - **Ambient RF Ear**: The internal `ESP32-C6` watches her apartment's BLE/Wi-Fi air for lingering unknown trackers or evil-twin APs with zero interaction from her.
2. **One-Scan Roaming Profile (Away From Home)**:
   - A single signed OS network profile (`.mobileconfig` / always-on WireGuard + encrypted DNS) installed once pins café/cellular traffic back through her home Coaster gate automatically — no app icon to remember or accidentally turn off.
3. **Kinship Stewardship Over Scareware**:
   - When $\ge 2$ convergence axes fire (e.g., blocked remote-desktop fetch during a phone call, or `3 AM` background upload while tablet HID/BLE rhythm is asleep), the puck throttles/quarantines the flow locally, seals the Umbra forensic span, and emits a `96-byte` mesh frame to a trusted family steward — **never** a panic dialog on her screen.
   - Incoming **Exosomes** from the wider mesh immunize her puck against new phishing/scam infrastructure automatically while keeping 100% of her life local.

---

## 9. Symbiotic IoT — Swarmable Spores & Declared-Consent Grafting

Commercial IoT spreads effortlessly because everything phones home to a vendor cloud (`evil by default`). Traditional self-hosted security fails to spread because SSH/PKI ceremonies are miserable. [`organism/spore.py`](../../organism/spore.py) makes pucks and sensors **effortlessly transferable and swarmable with zero cloud and zero central master**:

1. **Physical / OOB `SporeTicket` Introduction (`shriek-spore://v2/...`)**:
   - Hand a `$15` `ESP32-C6` wall-plug sensor or `$85` Coaster gate to a friend; scan one short-lived QR / NFC / USB `SporeTicket` (`single-use`, capability-scoped, slot-expiring).
2. **Sovereign Pairwise Grafting (No Master Key Leakage)**:
   - Redeeming a ticket derives a **dyad-only pairwise key** (`BLAKE2b` KDF) and intersects the ticket's allowed `OrganCapability` bitmask (`SENSE_RF`, `GATE_WIRE`, `WITNESS_LEDGER`, `EXOSOME_PEER`, `STEWARD_ALERT`) with the puck's hardware capabilities.
   - Plug `3` `ESP32` spores into wall sockets around a house and they auto-graft as peripheral RF eyes/ears; gift a Coaster to another household and it grafts purely on `EXOSOME_PEER | STEWARD_ALERT` (shared immunity, zero raw traffic crossing between homes).
3. **Unilateral Open Exit (`sever_edge`)**:
   - Every kinship edge is explicit and declared: either node can call `sever_edge()` at any tick to zero the dyad key immediately with zero permission ceremony and zero broken local functionality.

---

## 10. Universal Cybernetic Spine (`sense -> model -> refine -> safety_gate -> act`)

Implemented across [`organism/umbra.py`](../../organism/umbra.py), [`organism/manifold.py`](../../organism/manifold.py), [`organism/evolution.py`](../../organism/evolution.py), and [`organism/coaster.py`](../../organism/coaster.py):

1. **Multi-Puck Umbra Temporal Consensus (`organism/umbra.py`)**:
   - **DQP (`RFC-DQP-007`)**: `{ACTIVE, OFFLINE, WARNED, DRIFTED, REENTRY}` automaton enforcing `InvNoFalsePos` (an unplugged or relocated puck goes `OFFLINE`, never `DRIFTED`) and evidence-gated re-entry (`r` consecutive `HEALTHY` readings required; never times out).
   - **MSTF + WTP**: Marzullo interval intersection (`InvHonestKept`) and `qW = w - f_max` cluster-quorum witnessing, automatically promoting Umbra grades from `'C'` (lone puck claim, `w=1`) to `'B'`/`'A'` as spores graft in.
   - **CHT**: Clock-free ordinal height chain where local timers license only `EMPTY_SKIP` liveness advancement (`PropNoDeadWait`), never validity.
2. **Predictive-Coding Surprisal, `MicroVAE`, `BoundaryWACGAN` & Open-Air Grounding (`organism/manifold.py`)**:
   - **`MicroVAE` (`16D` Latent Sketch)**: Pure-stdlib analytical VAE encoding boundary windows directly into `MeshFrame`'s `16 × int8` `latent_sketch`, hard-fenced so `provenance != 'observed'` rows raise `ProvenanceError`.
   - **`BoundaryWACGAN`**: 1-Lipschitz weight-clipped Wasserstein critic + 5-family auxiliary threat classifier (`CLOCK_DRAG`, `SCRIPTED_BURST`, `LABYRINTH_PROBE`, `COVERT_BEACON`, `SILENCE_KILL`) rehearsing synthetic boundaries (`provenance='synthesized'`) during daytime solar surplus.
   - **Four-Way Surprisal Gate + `"Walk in the Park"` Grounding**:
     - `HABITUATE` ($-\log p(x) \le \tau$): `O(1)` wire pass, zero plasticity churn.
     - `ADAPT_SOMA` (coherent benign shift, $\Delta \ell > 0$): updates `MicroVAE`.
     - `IMMUNIZE_FREEZE` (hostile corroboration): freezes baseline weights (anti-slow-boil poisoning) and mints an `Exosome` antibody.
     - `DROP_STATIC` (uncompressible white noise, $\Delta \ell \le 0$): dropped at TIC Nostalgia gate.
     - `OPEN_AIR_GROUNDING` (*"walk in the park"*): when internal refinement outpaces fresh exogenous reality or latent variance pinches tight, `refine` locks **OFF** and priors anneal gently toward germline defaults until real-world observations replenish variance.
3. **Stem-Puck Specialization, TIC Apoptosis & `AutonomicSafetyGate` (`organism/evolution.py`, `organism/coaster.py`)**:
   - Identical `STEM` pucks differentiate from local feedback into `HOUSEHOLD_MEMBRANE`, `PERIMETER_SENTINEL`, `CANOPY_SCOUT`, or `WITNESS_ANCHOR`.
   - `EvolutionaryRepertoire` enforces Still's Nostalgia Bound ($T - \ell \ge 0$) via apoptotic pruning of zero-utility antibodies and exports zero-PII transferable `ExosomeSeedPack`s (`shriek-seed://v2/...`).
   - `AutonomicSafetyGate` enforces per-target cooldowns, clamps coerced external pacing (`detect_coerced_entrainment`), strictly locks out semantic/LLM workers during acute dysregulation, and pairs with `D91` `verify_delivery_claim()` re-derivation on `CoasterOrgan`.


