#!/usr/bin/env bash
# coldcopy.sh — Stall-watched, resumable cold acquisition copier for flaky USB/SSD media.
#
# Why this exists:
#   Failing flash controllers and degraded USB bridges frequently wedge `rsync` or `cp`
#   in uninterruptible/idle I/O without returning EIO. `coldcopy.sh` runs `rsync --partial`
#   under a background progress watchdog (default: 5 polls * 9s = 45s of zero byte growth
#   AND <5% process CPU), terminates hung transfers cleanly, retries up to `--retries`,
#   and probes first/last 16 KiB boundaries before copying large items.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  coldcopy.sh --src DIR_OR_FILE --dst DIR [--log FILE] [--poll 9] [--stalls 5] [--retries 3]
EOF
}

SRC=""
DST=""
LOG_FILE=""
POLL_SEC=9
MAX_STALLS=5
MAX_RETRIES=3

while [[ $# -gt 0 ]]; do
  case "$1" in
    --src) SRC="$2"; shift 2 ;;
    --dst) DST="$2"; shift 2 ;;
    --log) LOG_FILE="$2"; shift 2 ;;
    --poll) POLL_SEC="$2"; shift 2 ;;
    --stalls) MAX_STALLS="$2"; shift 2 ;;
    --retries) MAX_RETRIES="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "coldcopy.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$SRC" || -z "$DST" ]]; then
  echo "coldcopy.sh: --src and --dst are required." >&2
  exit 2
fi

if [[ ! -e "$SRC" ]]; then
  echo "coldcopy.sh: source does not exist: $SRC" >&2
  exit 2
fi

mkdir -p "$DST"
if [[ -z "$LOG_FILE" ]]; then
  LOG_FILE="${DST}/coldcopy-$(date -u +%Y%m%dT%H%M%SZ).jsonl"
fi
mkdir -p "$(dirname "$LOG_FILE")"

log_event() {
  local event="$1"
  local detail="$2"
  printf '{"utc_iso":"%s","event":"%s","detail":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$event" "$detail" >>"$LOG_FILE"
}

dir_bytes() {
  local target="$1"
  python3 - "$target" <<'PY'
import os, sys
root = sys.argv[1]
total = 0
if os.path.isfile(root):
    total = os.lstat(root).st_size
else:
    for dp, _, fns in os.walk(root, followlinks=False):
        for fn in fns:
            try:
                total += os.lstat(os.path.join(dp, fn)).st_size
            except OSError:
                pass
print(total)
PY
}

boundary_probe_16k() {
  local fpath="$1"
  [[ ! -f "$fpath" ]] && return 0
  python3 - "$fpath" <<'PY'
import os, sys
p = sys.argv[1]
sz = os.lstat(p).st_size
with open(p, "rb") as fh:
    fh.read(min(16384, sz))
    if sz > 16384:
        fh.seek(max(0, sz - 16384))
        fh.read(16384)
PY
}

if [[ -f "$SRC" ]]; then
  if ! boundary_probe_16k "$SRC"; then
    log_event "BOUNDARY_PROBE_FAIL" "$SRC"
    echo "coldcopy.sh: 16 KiB boundary read failed on $SRC" >&2
    exit 4
  fi
fi

attempt=1
while [[ "$attempt" -le "$MAX_RETRIES" ]]; do
  log_event "ATTEMPT_START" "attempt=${attempt}"
  last_bytes="$(dir_bytes "$DST")"
  stall_count=0
  stalled_out=0

  rsync -a --partial --no-Whole-file "$SRC" "$DST/" 2>/dev/null &
  rsync_pid=$!

  while kill -0 "$rsync_pid" 2>/dev/null; do
    sleep "$POLL_SEC"
    kill -0 "$rsync_pid" 2>/dev/null || break

    cur_bytes="$(dir_bytes "$DST")"
    cpu_pct="$(ps -p "$rsync_pid" -o %cpu= 2>/dev/null | awk '{printf "%d", $1+0}' || echo 0)"

    if [[ "$cur_bytes" -le "$last_bytes" && "$cpu_pct" -lt 5 ]]; then
      stall_count=$((stall_count + 1))
      log_event "STALL_TICK" "attempt=${attempt},stall=${stall_count}/${MAX_STALLS},bytes=${cur_bytes}"
      if [[ "$stall_count" -ge "$MAX_STALLS" ]]; then
        log_event "WATCHDOG_KILL" "attempt=${attempt},pid=${rsync_pid}"
        kill -TERM "$rsync_pid" 2>/dev/null || true
        sleep 1
        kill -KILL "$rsync_pid" 2>/dev/null || true
        stalled_out=1
        break
      fi
    else
      stall_count=0
      last_bytes="$cur_bytes"
    fi
  done

  if [[ "$stalled_out" -eq 0 ]]; then
    if wait "$rsync_pid"; then
      final_bytes="$(dir_bytes "$DST")"
      log_event "COPY_COMPLETE" "attempt=${attempt},bytes=${final_bytes}"
      echo "coldcopy.sh: COMPLETE (bytes=${final_bytes})"
      exit 0
    fi
  fi

  attempt=$((attempt + 1))
done

log_event "COPY_EXHAUSTED" "retries=${MAX_RETRIES}"
echo "coldcopy.sh: FAILED after ${MAX_RETRIES} attempts" >&2
exit 1
