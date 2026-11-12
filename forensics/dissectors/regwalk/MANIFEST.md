# `regwalk` — Windows Registry (`REGF` / `HBIN` / `HvLE`) Forensic Dissector

Zero-dependency Go + Python 3 registry parsing, slack/free-cell carving, and transaction-log dirty-page reconstruction suite.

---

## Components

1. **[`regwalk.go`](regwalk.go)** (Go standard library only)
   Performs three independent passes over one or more `REGF` hive files without modifying inputs:
   - **`TREE` pass**: Recursive live traversal from `rootCell` via `lf`/`lh`/`li`/`ri` subkey lists.
   - **`SCAN` pass**: Exhaustive cell-boundary walk across every `HBIN`, recovering orphaned allocated cells and deleted free-space `nk`/`vk` records unreachable from the root tree.
   - **`CARVE` pass**: Raw signature carving across slack/unindexed regions (`carved-cells.tsv`) plus structural header checksum & sequence mismatch reporting (`hive-headers.tsv`, `anomalies.tsv`).

2. **[`logrecover.py`](logrecover.py)** (Python 3.10+ standard library only)
   Parses Windows 10/11 `HvLE` transaction logs (`.LOG1` / `.LOG2`), replays dirty page vectors in sequence order onto an in-memory copy of the base `regf` hive without touching the source evidence file, and carves `nk`/`vk` records from dirty pages (e.g., transient `NetworkList` or `USBSTOR` entries not yet flushed to the primary hive).

---

## Build & Run (Outside Repository)

Compile binaries to an external build directory (`/tmp` or container image) — never commit compiled binaries into git:

```bash
go build -o /tmp/regwalk ./forensics/dissectors/regwalk
/tmp/regwalk /tmp/regwalk-out /mnt/evidence/Windows/System32/config/SOFTWARE

python3 forensics/dissectors/regwalk/logrecover.py \
  --hive /mnt/evidence/Windows/System32/config/SOFTWARE \
  --log /mnt/evidence/Windows/System32/config/SOFTWARE.LOG1 \
  --out-dir /tmp/regwalk-out
```
