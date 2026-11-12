# Self-Contained Forensic Pipeline Architecture (`LOCAL-SMALL` & `LAB-BIG`)

Architecture, stage contracts, data-layer invariants, query-seam benchmarks, and formal consistency verification for Stream 2 (`forensics/`).Visual companion: [`PIPELINE-ARCHITECTURE.html`](PIPELINE-ARCHITECTURE.html).

---

## 1. Core Pipeline Invariants

1. **The One Law (`P-01`)**:
   `INPUT HASH -> tool + version + parameters -> OUTPUT HASH`
   Every stage writes provenance rows or sidecars alongside outputs. No claim leaves the pipeline without its exact reproduction command.
2. **Code-Only Repo, External Read-Only Evidence**:
   `forensics/` holds *only* clean source code, container definitions, and lockfiles. Raw images, archives, hives, traces, and databases live outside the repository on read-only (`ro,noexec`) mounts.
3. **Boxed-Until-Identified (`C135` / `C288` Fence)**:
   - **Host Lane**: Path listing, `lstat`, and whole-file streaming SHA-256 *only* (`ssd_census.py`, `object_index.py`, `sweep_index.py`, `register_build.py`). Zero byte-interpretation of unknown files or archive interiors on the host.
   - **Box Lane (`containers/Dockerfile.forensics`, `--network none --read-only`)**: Magic/polyglot/archive-TOC identification (`identify.py`), trace dissection (`perfetto_rig.py`), Windows registry parsing (`regwalk`), and deep format extraction (`pytoolbox`).
4. **No-ETL Data Layer & SHA-256 Join Key**:
   - Every dissector emits **tool-native formats** (JSONL, TSV, SQLite, Plaso stores) — no bloated enterprise ETL wrapper or message broker.
   - Cross-tool correlation is a query joining on **content `sha256`**, never filename.
   - The **Register** (`register.jsonl` + `register.sha-sorted.jsonl`) is a thin, deterministic, rebuildable catalog over content hashes. Any database (`DuckDB`, `SQLite`, `PostgreSQL`, `Neo4j`) is a **disposable rebuildable view**, never the canonical source of truth.

---

## 2. Seven-Stage Contract Pipeline & Pluggable Instruments

Stages bind to **row contracts** rather than specific binaries. Swapping `foremost <-> scalpel` or `DuckDB <-> PostgreSQL` edits one pointer row in [`forensics/ACTIVE.md`](../../forensics/ACTIVE.md) without breaking provenance:

| Stage | Contract Input -> Output | Shipped Instrument in `shriek` | Runtime |
|---|---|---|---|
| **1. INTAKE** | Mounted media (`UUID`-verified) -> `{name, files, bytes, seals[], mtime_min, mtime_max}` | [`pipeline/ssd_census.py`](../../forensics/pipeline/ssd_census.py), [`pipeline/coldcopy.sh`](../../forensics/pipeline/coldcopy.sh), [`pipeline/capture_playbook.sh`](../../forensics/pipeline/capture_playbook.sh) | Host (read-only on source) |
| **2. VERIFY / INDEX** | Directory entries -> `{sha256, path, bytes, mtime}` + chunk provenance (`index_sha256`) | [`pipeline/object_index.py`](../../forensics/pipeline/object_index.py), [`pipeline/sweep_index.py`](../../forensics/pipeline/sweep_index.py) | Host (streaming 4 MiB SHA-256) |
| **3. IDENTIFY** | Manifest `{rel, sha256}` -> `{sha256, sha256_verify, identified_class, confidence, flags[], evidence}` | [`pipeline/identify.py`](../../forensics/pipeline/identify.py) | **Boxed** (`--network none`) |
| **4. NORMALIZE / REGISTER** | Object indexes + optional boxed IDs -> `{sha256, paths[], bytes, ext_class, identification_status, marks[]}` | [`pipeline/register_build.py`](../../forensics/pipeline/register_build.py) | Host (metadata-only join) |
| **5. DISSECT / CARVE** | Typed artifact (`REGF`, `.LOG1`, `.perfetto-trace`, obfuscated string) -> TSV/JSON + `anomalies.tsv` | [`dissectors/regwalk/`](../../forensics/dissectors/regwalk/), [`dissectors/perfetto_rig.py`](../../forensics/dissectors/perfetto_rig.py), [`dissectors/encchain.py`](../../forensics/dissectors/encchain.py), [`pytoolbox/`](../../forensics/pytoolbox/) | **Boxed** |
| **6. CROSS-REF / FUSE** | Register + TSVs + event sources -> in-place SQL joins & provenance-enforced timeline (`observed` vs. `synthesized`) | [`pipeline/duckdb_query.py`](../../forensics/pipeline/duckdb_query.py), [`pipeline/timeline_fuse.py`](../../forensics/pipeline/timeline_fuse.py) | Host (`-readonly`) or Boxed |
| **7. VERDICT / REPORT** | Timeline + seal chain -> consistency checks + signed R2 bundle | Umbra TLA+ lifecycle invariants (§5) + [`defsec/seal.py`](../../defsec/seal.py) | Host / Boxed |

### Instrument-Admission Requirements (`A-2` Rules)
Every dissector admitted to `forensics/` must satisfy three obligations:
1. **Canned Probe First**: Validate on synthetic/canned test vectors offline before touching real evidence.
2. **First-Class Anomaly Ledger**: Emit structural anomalies explicitly (e.g., `regwalk`'s `anomalies.tsv` for broken `hbin` chains, short `vk` cells, and orphaned `nk` nodes) — never silently skip malformed records.
3. **Failures Kept**: Preserve non-zero exit codes and `stderr` in provenance records (`P-24`).

---

## 3. Three-Class, Two-Anchor Drift Watch

Every integrity check compares current state against **both** the original **Sealed Baseline** *and* the **Immediately Preceding Check** (closing slow-boil multi-step tampering):

1. **Temporal Drift**: System clock vs. monotonic cadence vs. git commit chain; flags impossible mtime regressions or mass copy-burst timestamps.
2. **Ontological Drift**: Media/directory census diffs (`MOUNT-SET != MEDIA-SET`: media tracked by hardware volume UUID; explicit `VOLUME-ABSENT` vs. `EMPTY` state transitions).
3. **Epistemic Drift**: Sampled re-hashing of register rows against backing storage + verification that every report citation resolves to an unmodified `sha256`.

---

## 4. Two-Tier Scaling (`LOCAL-SMALL` vs. `LAB-BIG`) & Query-Seam Benchmarks

Measured throughput on JSONL/TSV registers establishes where plain files suffice and where an analytical query engine earns its keep:

| Scale Tier | Row Count | Approx. Size | `grep` Point Lookup | `awk` Multi-Predicate | `sort + comm` Join | Recommended Seam |
|---|---|---|---|---|---|---|
| **Small Corpus** | `2 x 10^4` | `~9 MB` | `0.04 s` | `0.17 s` | `< 0.3 s` | `sha-sorted` JSONL + DuckDB CLI |
| **Medium Corpus** | `2 x 10^5` | `~95 MB` | `~0.4 s` | `~1.7 s` | `~1–2 s` | **DuckDB CLI (`-readonly`) in-place** |
| **Large Row-Parse** | `2 x 10^6` | `~0.9 GB` | `~4 s` | `~17 s` | `~15 s` | **DuckDB CLI / Parquet in-place** |
| **Lab Multi-Hive/Plaso** | `>= 2 x 10^7` | `>= 9 GB` | `~40 s` | `~170 s` | minutes | **DuckDB** default; **PostgreSQL** rebuildable view only if `E-4` 5-query benchmark demands concurrent server access |

### Why DuckDB First (`pipeline/duckdb_query.py`)
- Queries native `.jsonl`, `.tsv`, `.csv`, and `.parquet` outputs **in place** with zero daemon, zero network listener, zero credentials, and `-readonly -no-agent` enforcement.
- **Canonical Store Fence**: Neither DuckDB nor PostgreSQL is ever canonical. Append-only text/JSONL/TSV outputs + `.sha256` sidecars remain canonical because any line-level tamper produces an immediate cryptographic diff; relational/graph stores (`PostgreSQL`, `Timesketch`, `Neo4j`) are disposable views rebuilt one-way from sealed files.

---

## 5. Umbra Formal Verdict Layer (Post-Hoc Timeline & Custody Consistency)

Tools like Plaso and Timesketch **fuse** what clocks *claim*; Umbra's formal constructs test what a set of timestamp and custody claims can be **forced to concede** under adversarial tampering:

1. **TLA+ Custody-Lifecycle Invariants (`S1`)**:
   Model sealed directories and append-only registers as finite state machines with ghost history variables (`everDeleted[path]`):
   - `InvSealFrozen`: `[] (sealed => file_count = snap_count /\ hashes = snap_hashes)` — catches post-seal insertions or byte edits with minimal counterexample traces.
   - `InvNoResurrect`: `[] (everDeleted[p] => state[p] /= PRESENT)` — flags wiped-then-replanted paths.
2. **Premise-Drop Negative Controls (`S2`)**:
   Every tripwire and parser ships with a synthetic **expected-violation control** in [`tests/`](../../tests/) proving the detector actually fires when its invariant is broken.
3. **Quarantine the Clock, Never the Evidence (`DQP` / `S3`)**:
   When a clock source exhibits systematic drag or epoch reset (`REALTIME == 0`), downgrade its `ts_confidence` (`fs_mtime_claim` / `quarantined_clock`) while retaining 100% of the artifact's content bytes in the register.
4. **Order by Position, Not Mutable Wall-Clock (`CHT` / `S4`)**:
   Custody order is defined by hash-chained manifest sequence and git commit ancestry; filesystem `mtime` is recorded strictly as an untrusted claim (`mtime_claim`), never as proof of creation age.
