#!/usr/bin/env bash
# tripwire_watch.sh — Parameterized mtime + lsof read-watcher for protected & honey directories.
#
# Modes:
#   --baseline-honey  Record initial mtime snapshot of --honey-dir into --state-dir
#   --once            Run a single poll check for mtime drift and unexpected open file handles
#   --loop SECONDS    Poll continuously every SECONDS with hourly alert deduplication

set -euo pipefail

WATCH_DIR=""
HONEY_DIR=""
STATE_DIR="./out/tripwire-state"
DET_DIR="./out/detections"
ALLOW_REGEX="${SHRIEK_KNOWN_ACTOR_REGEX:-}"
MODE="once"
INTERVAL=15

while [[ $# -gt 0 ]]; do
  case "$1" in
    --watch-dir) WATCH_DIR="$2"; shift 2 ;;
    --honey-dir) HONEY_DIR="$2"; shift 2 ;;
    --state-dir) STATE_DIR="$2"; shift 2 ;;
    --det-dir) DET_DIR="$2"; shift 2 ;;
    --allow-regex) ALLOW_REGEX="$2"; shift 2 ;;
    --baseline-honey) MODE="baseline"; shift ;;
    --once) MODE="once"; shift ;;
    --loop) MODE="loop"; INTERVAL="$2"; shift 2 ;;
    *)
      echo "tripwire_watch.sh: unknown option: $1" >&2
      exit 2
      ;;
  esac
done

mkdir -p "$STATE_DIR" "$DET_DIR"

snapshot_tree() {
  local dir="$1"
  python3 - "$dir" <<'PY'
import os, sys
root = os.path.realpath(sys.argv[1])
rows = []
for dp, dns, fns in os.walk(root, followlinks=False):
    dns[:] = sorted(d for d in dns if not d.endswith(".seal") and d != ".git")
    for fn in sorted(fns):
        if fn == ".DS_Store" or fn.startswith("._"):
            continue
        full = os.path.join(dp, fn)
        st = os.lstat(full)
        rel = os.path.relpath(full, root)
        rows.append(f"{rel}\t{int(st.st_mtime)}\t{st.st_size}")
print("\n".join(rows))
PY
}

emit_alert() {
  local kind="$1"
  local detail="$2"
  local hour_bucket
  hour_bucket="$(date -u +%Y%m%d%H)"
  local dedup_key
  dedup_key="$(printf "%s:%s:%s" "$hour_bucket" "$kind" "$detail" | shasum -a 256 | awk '{print $1}')"
  local marker="${STATE_DIR}/dedup-${dedup_key:0:16}"
  [[ -f "$marker" ]] && return 0
  touch "$marker"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"utc_iso":"%s","kind":"%s","detail":"%s"}\n' "$ts" "$kind" "$detail" >>"${DET_DIR}/tripwire-alerts.jsonl"
}

if [[ "$MODE" == "baseline" ]]; then
  if [[ -z "$HONEY_DIR" || ! -d "$HONEY_DIR" ]]; then
    echo "tripwire_watch.sh: --baseline-honey requires an existing --honey-dir" >&2
    exit 2
  fi
  snapshot_tree "$HONEY_DIR" >"${STATE_DIR}/honey.baseline.tsv"
  echo "tripwire_watch.sh: baseline recorded (${STATE_DIR}/honey.baseline.tsv)"
  exit 0
fi

check_once() {
  local alerts=0
  if [[ -n "$HONEY_DIR" && -d "$HONEY_DIR" && -f "${STATE_DIR}/honey.baseline.tsv" ]]; then
    local cur_snap
    cur_snap="$(snapshot_tree "$HONEY_DIR")"
    if [[ "$cur_snap" != "$(cat "${STATE_DIR}/honey.baseline.tsv")" ]]; then
      emit_alert "HONEY-MTIME-DRIFT" "$HONEY_DIR"
      alerts=$((alerts + 1))
    fi
  fi

  local lsof_bin=""
  if command -v lsof >/dev/null 2>&1; then
    lsof_bin="$(command -v lsof)"
  elif [[ -x /usr/sbin/lsof ]]; then
    lsof_bin="/usr/sbin/lsof"
  fi

  for dir in "$WATCH_DIR" "$HONEY_DIR"; do
    [[ -z "$dir" || ! -d "$dir" || -z "$lsof_bin" ]] && continue
    local readers
    readers="$("$lsof_bin" +D "$dir" 2>/dev/null | tail -n +2 || true)"
    if [[ -n "$readers" ]]; then
      while IFS= read -r rline; do
        [[ -z "$rline" ]] && continue
        if [[ -n "$ALLOW_REGEX" ]] && grep -Eq "$ALLOW_REGEX" <<<"$rline"; then
          continue
        fi
        local proc_cmd
        proc_cmd="$(awk '{print $1 ":" $2}' <<<"$rline")"
        emit_alert "UNEXPECTED-READER" "${dir}:${proc_cmd}"
        alerts=$((alerts + 1))
      done <<<"$readers"
    fi
  done
  return "$alerts"
}

if [[ "$MODE" == "once" ]]; then
  if check_once; then
    echo "tripwire_watch.sh: CLEAN"
    exit 0
  else
    echo "tripwire_watch.sh: ALERT" >&2
    exit 1
  fi
fi

while true; do
  check_once || true
  sleep "$INTERVAL"
done
