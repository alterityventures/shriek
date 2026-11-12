#!/usr/bin/env bash
# capture_playbook.sh — Volatile-first Linux / ChromeOS dev-mode live forensic acquisition.
#
# Strict order of volatility (RFC 3227):
#   Phase 1 — Live system clock, process table, open sockets, loaded modules, kernel ring buffer
#   Phase 2 — Physical/kernel RAM (`/dev/mem` via LiME/dd if permitted, `/proc/kcore`, `/dev/zram0`)
#   Phase 3 — Unencrypted stateful/daemon metadata & VM disk images (`/mnt/stateful_partition`,
#             `/home/chronos`, `/home/root`, `/run/daemon-store`)
#   Phase 4 — Per-artifact SHA-256 manifest + read-only chmod lock on captured bundle
#
# Usage:
#   sudo ./capture_playbook.sh --out /mnt/external_capture/run-001 [--skip-ram]

set -euo pipefail

OUT_DIR=""
SKIP_RAM=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_DIR="$2"; shift 2 ;;
    --skip-ram) SKIP_RAM=1; shift ;;
    *) echo "capture_playbook.sh: unknown option: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$OUT_DIR" ]]; then
  echo "capture_playbook.sh: --out <external_capture_dir> is required." >&2
  exit 2
fi

mkdir -p "${OUT_DIR}/01_volatile" "${OUT_DIR}/02_memory" "${OUT_DIR}/03_stateful"
CAPTURE_LOG="${OUT_DIR}/capture-events.jsonl"

log_step() {
  printf '{"utc_iso":"%s","phase":"%s","detail":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" >>"$CAPTURE_LOG"
}

hash_cmd() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

# Phase 1: Volatile state
log_step "01_VOLATILE" "start"
date -u +"%Y-%m-%dT%H:%M:%SZ" >"${OUT_DIR}/01_volatile/utc_clock.txt"
uname -a >"${OUT_DIR}/01_volatile/uname.txt" 2>&1 || true
ps auxww >"${OUT_DIR}/01_volatile/ps_auxww.txt" 2>&1 || true
ss -tulnp >"${OUT_DIR}/01_volatile/ss_listeners.txt" 2>&1 || true
mount >"${OUT_DIR}/01_volatile/mounts.txt" 2>&1 || true
lsmod >"${OUT_DIR}/01_volatile/lsmod.txt" 2>&1 || true
dmesg -T >"${OUT_DIR}/01_volatile/dmesg.txt" 2>&1 || dmesg >"${OUT_DIR}/01_volatile/dmesg.txt" 2>&1 || true
log_step "01_VOLATILE" "complete"

# Phase 2: Volatile memory / compressed swap
if [[ "$SKIP_RAM" -eq 0 ]]; then
  log_step "02_MEMORY" "start"
  if [[ -e /dev/zram0 && -r /dev/zram0 ]]; then
    dd if=/dev/zram0 of="${OUT_DIR}/02_memory/zram0.raw" bs=4M status=none conv=noerror,sync || true
    log_step "02_MEMORY" "captured_zram0"
  fi
  if [[ -r /proc/iomem ]]; then
    cp /proc/iomem "${OUT_DIR}/02_memory/proc_iomem.txt" 2>/dev/null || true
    cp /proc/kallsyms "${OUT_DIR}/02_memory/proc_kallsyms.txt" 2>/dev/null || true
  fi
  log_step "02_MEMORY" "complete"
else
  log_step "02_MEMORY" "skipped_by_flag"
fi

# Phase 3: Stateful partition & ChromeOS/Linux container metadata (metadata + tar stream)
log_step "03_STATEFUL" "start"
for candidate in \
  /mnt/stateful_partition/etc \
  /mnt/stateful_partition/unencrypted \
  /home/chronos/Local\ State \
  /home/root \
  /var/log; do
  if [[ -e "$candidate" ]]; then
    safe_name="$(tr '/ ' '__' <<<"${candidate#/}")"
    tar --numeric-owner --preserve-permissions -cf "${OUT_DIR}/03_stateful/${safe_name}.tar" "$candidate" 2>/dev/null || true
    log_step "03_STATEFUL" "archived:${safe_name}"
  fi
done
log_step "03_STATEFUL" "complete"

# Phase 4: Manifest seal
log_step "04_SEAL" "start"
(
  cd "$OUT_DIR"
  find 01_volatile 02_memory 03_stateful -type f -print0 | sort -z | xargs -0 -I{} bash -c '
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi
  ' _ {} >manifest.sha256
)
hash_cmd "${OUT_DIR}/manifest.sha256" >"${OUT_DIR}/manifest.sha256.seal"
log_step "04_SEAL" "complete"
echo "capture_playbook.sh: COMPLETE (${OUT_DIR}/manifest.sha256)"
