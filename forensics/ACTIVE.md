# ACTIVE.md — Forensic Pipeline Stage Registry

Every stage in `forensics/` communicates strictly via append-only JSONL/JSON manifests and content-addressed `sha256` joins. Swapping an instrument requires only satisfying its stage input/output contract and updating its row below.

| Stage | Contract Name | Execution Lane | Active Instrument(s) | Input Contract | Output Contract |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **S1** | `ACQUIRE` | Host / Live Target (read-only source) | [`pipeline/coldcopy.sh`](pipeline/coldcopy.sh), [`pipeline/capture_playbook.sh`](pipeline/capture_playbook.sh) | Raw block/USB mount or volatile memory device | Cold copy + `manifest.sha256` + stall-watched transfer log |
| **S2** | `CENSUS` | Host (stat-only, `followlinks=False`) | [`pipeline/ssd_census.py`](pipeline/ssd_census.py) | Read-only mounted evidence root (`ro,noexec`) | `census.jsonl` (`rel_path`, `kind`, `size`, `mtime_ns`, `seal_inventory_only`) |
| **S3** | `INDEX` | Host (streaming 4 MiB SHA-256 only) | [`pipeline/object_index.py`](pipeline/object_index.py), [`pipeline/sweep_index.py`](pipeline/sweep_index.py) | Evidence root(s) + optional resume JSONL | `objects.jsonl` + `chunks.jsonl` (`index_sha256`, `tool_sha256`) |
| **S4** | `IDENTIFY` | Boxed Container (`--network none --read-only`) | [`pipeline/identify.py`](pipeline/identify.py) via [`containers/Dockerfile.forensics`](containers/Dockerfile.forensics) | `/e:ro` evidence mount + `/m:ro` `objects.jsonl` | `identified.jsonl` (`magic_kind`, `flags`, `entropy`, `cred_withheld`, `sha256_verify`) |
| **S5** | `REGISTER` | Host or Boxed Joiner | [`pipeline/register_build.py`](pipeline/register_build.py) | One or more `label=objects.jsonl` + `identified.jsonl` | `register.jsonl`, `register.sha-sorted.jsonl`, `register-stats.json` + `.sha256` |
| **S6** | `DISSECT / QUERY` | Boxed Container or `-readonly -no-agent` Seam | [`dissectors/encchain.py`](dissectors/encchain.py), [`dissectors/perfetto_rig.py`](dissectors/perfetto_rig.py), [`dissectors/regwalk/`](dissectors/regwalk/MANIFEST.md), [`pipeline/duckdb_query.py`](pipeline/duckdb_query.py) | `BOX-CLEARED` artifacts from `register.jsonl` | Structured JSON/JSONL dissections + provenance `.sha256` sidecars |
| **S7** | `TIMELINE` | Host / Analyst Store | [`pipeline/timeline_fuse.py`](pipeline/timeline_fuse.py) | Dissection outputs + `register.jsonl` | SQLite `events` table (`evidence_events` view enforcing `provenance='observed'`) + `timeline.jsonl` |

---

## Boxed Invocation Standard (`S4` & `S6`)

```bash
docker build -f forensics/containers/Dockerfile.forensics -t shriek-forensics:local .

docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --pids-limit 256 \
  --memory 2g \
  -v /mnt/evidence:/e:ro \
  -v /mnt/manifests:/m:ro \
  -v /mnt/work_out:/w:rw \
  shriek-forensics:local \
  python3 -m forensics.pipeline.identify \
    --evidence-root /e \
    --manifest /m/objects.jsonl \
    --out /w/identified.jsonl
```
