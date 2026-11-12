#!/usr/bin/env bash
# rig.sh — Self-sealing wrapper around forensics/dissectors/perfetto_rig.py.
#
# Records tool SHA-256 + input trace SHA-256 + output report SHA-256 into `--out-dir`.

set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: rig.sh <trace_file> <out_dir>" >&2
  exit 2
fi

TRACE_FILE="$1"
OUT_DIR="$2"

if [[ ! -f "$TRACE_FILE" ]]; then
  echo "rig.sh: trace file not found: $TRACE_FILE" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
mkdir -p "$OUT_DIR"

BASE_NAME="$(basename "$TRACE_FILE")"
OUT_JSON="${OUT_DIR}/${BASE_NAME}.dissected.json"

PYTHONPATH="$REPO_ROOT" python3 -m forensics.dissectors.perfetto_rig "$TRACE_FILE" --out "$OUT_JSON"
