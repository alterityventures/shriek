# Stream 2 — Self-Contained Forensic Pipeline (`forensics/`)

Code-only, contract-driven forensic intake, indexing, boxed identification, format dissection, and provenance-enforced timeline fusion.

> **Hard Custody Rule**: Zero evidence files, corpus snapshots, registry hives, memory dumps, SQLite/DuckDB stores, or `*.seal` custody trees may ever reside inside this repository. All evidence inputs are mounted read-only (`ro,noexec`) outside the working tree.

See [`docs/architecture/FORENSIC-PIPELINE.md`](../docs/architecture/FORENSIC-PIPELINE.md) and [`ACTIVE.md`](ACTIVE.md) for the 7-stage contract specification and active instrument pointers.

---

## Layout

| Path | Stage / Role |
| :--- | :--- |
| [`ACTIVE.md`](ACTIVE.md) | Pluggable registry mapping stages `S1`–`S7` to concrete instruments and contracts. |
| [`containers/Dockerfile.forensics`](containers/Dockerfile.forensics) | Non-root (`10001:10001`), `--network none --read-only` boxed identifier/dissector image. |
| [`pipeline/coldcopy.sh`](pipeline/coldcopy.sh) | `S1` — 45s USB-stall-watched chunked `rsync` copier with 16 KiB boundary probe. |
| [`pipeline/capture_playbook.sh`](pipeline/capture_playbook.sh) | `S1` — Volatile-first live RAM (`/dev/mem`, `/proc/kcore`, `zram`) + stateful partition capture script. |
| [`pipeline/ssd_census.py`](pipeline/ssd_census.py) | `S2` — Read-only `lstat` volume census (`*.seal` counted inventory-only, never opened). |
| [`pipeline/object_index.py`](pipeline/object_index.py) | `S3` — 4 MiB streaming SHA-256 indexer with crash-tail recovery and `index_sha256` provenance. |
| [`pipeline/sweep_index.py`](pipeline/sweep_index.py) | `S3` — Multi-root deduplicating sweeper with configurable `--exclude` prefixes. |
| [`pipeline/identify.py`](pipeline/identify.py) | `S4` — Boxed magic/UTF-16/archive-TOC/polyglot/entropy identifier + credential-content withholding + SHA-256 re-verification. |
| [`pipeline/register_build.py`](pipeline/register_build.py) | `S5` — Deterministic SHA-256 object register & cross-volume joiner (`BOX-CLEARED` overlay). |
| [`pipeline/duckdb_query.py`](pipeline/duckdb_query.py) | `S6` — Read-only (`-readonly -no-agent`) DuckDB query seam with SQL/result SHA-256 provenance. |
| [`pipeline/timeline_fuse.py`](pipeline/timeline_fuse.py) | `S7` — Provenance-enforced SQLite (`evidence_events` view) & JSONL timeline fuser with clock-confidence grading and copy-burst flagging. |
| [`dissectors/encchain.py`](dissectors/encchain.py) | `S6` — Recursive multi-encoding chain detector and unwinder (hex, base64/32, URL, UTF-16LE, Braille, Greek transliteration, ROT-N). |
| [`dissectors/perfetto_rig.py`](dissectors/perfetto_rig.py) | `S6` — Zero-dependency Perfetto protobuf `ClockSnapshot` (`REALTIME`/`BOOTTIME`) & `TrackDescriptor` dissector. |
| [`dissectors/regwalk/`](dissectors/regwalk/MANIFEST.md) | `S6` — Dual-pass Go `REGF` parser/carver + Python `HvLE` transaction-log reconstructor. |
| [`pytoolbox/`](pytoolbox/MANIFEST.md) | Optional pinned 120-package forensic Python environment specification for containerized dissectors. |
