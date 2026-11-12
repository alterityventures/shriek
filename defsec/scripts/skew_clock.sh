#!/usr/bin/env bash
# skew_clock.sh — Deterministic mtime schedule applicator & verifier for passive honey trees.
#
# Applies or verifies pre-registered file mtime timestamps from a TSV/whitespace schedule
# (`<relative_path> <YYYYMMDDhhmm.ss>`) strictly inside `--honey-dir`.
#
# Safety fences:
#   - Zero hardcoded paths or filenames; `--honey-dir` and `--schedule-file` are required.
#   - Refuses symlinks and any relative path containing `..` or escaping `--honey-dir`.
#   - Portable across macOS (`stat -f`) and Linux (`stat -c`).

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  skew_clock.sh --honey-dir DIR --schedule-file FILE [--verify] [--manifest-out FILE]

Schedule file format (one entry per line, '#' comments ignored):
  relative/path/in/honey.txt   202610150930.00
EOF
}

HONEY_DIR=""
SCHEDULE_FILE=""
VERIFY_ONLY=0
MANIFEST_OUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --honey-dir)
      HONEY_DIR="$2"
      shift 2
      ;;
    --schedule-file)
      SCHEDULE_FILE="$2"
      shift 2
      ;;
    --verify)
      VERIFY_ONLY=1
      shift
      ;;
    --manifest-out)
      MANIFEST_OUT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "skew_clock.sh: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$HONEY_DIR" || -z "$SCHEDULE_FILE" ]]; then
  echo "skew_clock.sh: --honey-dir and --schedule-file are required." >&2
  exit 2
fi

if [[ ! -d "$HONEY_DIR" || -L "$HONEY_DIR" ]]; then
  echo "skew_clock.sh: --honey-dir must be an existing real directory (not a symlink): $HONEY_DIR" >&2
  exit 2
fi

if [[ ! -f "$SCHEDULE_FILE" ]]; then
  echo "skew_clock.sh: schedule file not found: $SCHEDULE_FILE" >&2
  exit 2
fi

HONEY_REAL="$(cd "$HONEY_DIR" && pwd -P)"

file_mtime_stamp() {
  local target="$1"
  if stat -f "%Sm" -t "%Y%m%d%H%M.%S" "$target" >/dev/null 2>&1; then
    TZ=UTC stat -f "%Sm" -t "%Y%m%d%H%M.%S" "$target"
  else
    python3 -c 'import datetime as d, os, sys; st=os.lstat(sys.argv[1]); print(d.datetime.fromtimestamp(st.st_mtime, d.timezone.utc).strftime("%Y%m%d%H%M.%S"))' "$target"
  fi
}

DRIFT=0
COUNT=0
TMP_MANIFEST="$(mktemp)"
trap 'rm -f "$TMP_MANIFEST"' EXIT

while IFS= read -r line || [[ -n "$line" ]]; do
  trimmed="${line#"${line%%[![:space:]]*}"}"
  [[ -z "$trimmed" || "${trimmed:0:1}" == "#" ]] && continue

  rel_path="$(awk '{print $1}' <<<"$trimmed")"
  stamp="$(awk '{print $2}' <<<"$trimmed")"

  if [[ "$rel_path" == /* || "$rel_path" == *".."* ]]; then
    echo "skew_clock.sh: refusing unsafe relative path '$rel_path'" >&2
    exit 3
  fi

  target="${HONEY_REAL}/${rel_path}"
  if [[ -L "$target" || ! -f "$target" ]]; then
    echo "skew_clock.sh: target missing or symlink: $rel_path" >&2
    exit 3
  fi

  target_parent="$(cd "$(dirname "$target")" && pwd -P)"
  case "$target_parent/" in
    "$HONEY_REAL/"*) ;;
    *)
      echo "skew_clock.sh: path escaped honey directory fence: $rel_path" >&2
      exit 3
      ;;
  esac

  if [[ "$VERIFY_ONLY" -eq 0 ]]; then
    TZ=UTC touch -t "$stamp" "$target"
  fi

  actual="$(file_mtime_stamp "$target")"
  printf "%s\t%s\t%s\n" "$rel_path" "$stamp" "$actual" >>"$TMP_MANIFEST"
  COUNT=$((COUNT + 1))

  if [[ "$actual" != "$stamp" ]]; then
    echo "DRIFT: $rel_path expected=$stamp actual=$actual" >&2
    DRIFT=$((DRIFT + 1))
  fi
done <"$SCHEDULE_FILE"

if [[ -n "$MANIFEST_OUT" ]]; then
  mkdir -p "$(dirname "$MANIFEST_OUT")"
  cp "$TMP_MANIFEST" "$MANIFEST_OUT"
fi

if [[ "$DRIFT" -gt 0 ]]; then
  echo "skew_clock.sh: FAIL ($DRIFT/$COUNT drifted)" >&2
  exit 1
fi

echo "skew_clock.sh: OK ($COUNT entries verified)"
exit 0
