# `pytoolbox` — Pinned Containerized Forensic Python Environment

The core `shriek` pipeline (`defsec/` and `forensics/`) runs on **zero external dependencies** (pure Python 3.10+ standard library).

When deep Stage S6 format dissection inside an offline container requires third-party forensic libraries (e.g., `evtx`, `python-registry`, `pefile`, `lief`, `oletools`, `pyshark`, `duckdb`, `pyarrow`, `yara-python`), build a dedicated offline image against [`requirements-pinned.txt`](requirements-pinned.txt) so every package version is reproducible and auditable.

---

## Usage (Container Only — Never Install Into Host Global Python)

```bash
python3 -m venv /tmp/forensic-venv
/tmp/forensic-venv/bin/pip install --no-deps -r forensics/pytoolbox/requirements-pinned.txt
```
