#!/usr/bin/env bash
# shriek_macos_lockdown.sh — Operator CLI for M3 macOS Tahoe firewall & XPC hardening.
#
# Subcommands:
#   audit                           Read-only live host audit (no sudo needed)
#   pf-check  [pfwall flags...]     Render & syntax-check PF default-deny ruleset
#   pf-up     [pfwall flags...]     Load PF default-deny wall with 60s deadman safety (sudo)
#   pf-confirm                      Confirm connectivity & disarm deadman timer + install boot daemon (sudo)
#   pf-panic                        Total airgap cutoff — drop 100% of non-loopback traffic (sudo)
#   pf-down                         Emergency disable PF (`pfctl -d`) (sudo)
#   phase1-live <backup_dir> [...]  SIP-ON cleanup: purge .hermes daemons, 3rd-party bloat, pmset/AWDL (sudo)
#   phase2-sip-off [...]            SIP-OFF pass: purge orphaned ProtonVPN/Tailscale SystemExtensions + ~220 XPC disables (sudo)
#   rollback <backup_dir>           Restore launchd disabled.plist & /etc/pf.conf from sealed backup (sudo)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
export PYTHONPATH="$REPO_ROOT"
export PYTHONDONTWRITEBYTECODE=1

CMD="${1:-help}"
shift || true

case "$CMD" in
  audit)
    python3 -m defsec.macos.xpc_triage audit "$@"
    ;;
  status)
    python3 -m defsec.macos.xpc_triage audit
    python3 -m defsec.macos.pfwall status
    ;;
  purge-hermes)
    python3 -m defsec.macos.xpc_triage purge-hermes "$@"
    ;;
  proton-audit)
    python3 -m defsec.macos.xpc_triage proton-audit "$@"
    ;;
  proton-quarantine)
    DEFAULT_QUAR="/var/tmp/shriek-proton-quarantine"
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
      DEFAULT_QUAR="/var/root/shriek-macos-backup/quarantine"
    fi
    python3 -m defsec.macos.xpc_triage proton-quarantine --quarantine-dir "$DEFAULT_QUAR" "$@"
    ;;
  pf-render)
    python3 -m defsec.macos.pfwall render "$@"
    ;;
  pf-check)
    python3 -m defsec.macos.pfwall check "$@"
    ;;
  pf-up)
    python3 -m defsec.macos.pfwall apply "$@"
    ;;
  pf-confirm)
    python3 -m defsec.macos.pfwall confirm
    python3 -m defsec.macos.pfwall install-daemon
    ;;
  pf-status)
    python3 -m defsec.macos.pfwall status
    ;;
  pf-panic)
    python3 -m defsec.macos.pfwall panic-lock
    ;;
  pf-down)
    python3 -m defsec.macos.pfwall down
    ;;
  hotel-on|travel-on)
    python3 -m defsec.macos.pfwall hotel-on "$@"
    ;;
  hotel-captive|travel-captive)
    SECS="${1:-90}"
    python3 -m defsec.macos.pfwall hotel-captive --seconds "$SECS"
    ;;
  hotel-off|travel-off)
    python3 -m defsec.macos.pfwall hotel-off "$@"
    ;;
  phase1-live)
    BACKUP_DIR="/var/root/shriek-macos-backup"
    if [[ $# -ge 1 && "$1" != --* ]]; then
      BACKUP_DIR="$1"
      shift
    fi
    python3 -m defsec.macos.xpc_triage apply-live --backup-dir "$BACKUP_DIR" "$@"
    ;;
  phase2-sip-off)
    python3 -m defsec.macos.xpc_triage apply-sip-pass "$@"
    ;;
  pentest-remediate)
    python3 -m defsec.macos.xpc_triage pentest-remediate "$@"
    ;;
  rollback)
    BACKUP_DIR="${1:-/var/root/shriek-macos-backup}"
    python3 -m defsec.macos.xpc_triage rollback --backup-dir "$BACKUP_DIR"
    ;;
  *)
    cat <<'EOF'
Usage: shriek_macos_lockdown.sh <command> [options]

  audit                           Read-only live audit of PF, utun/SystemExtensions, and XPC services
  status                          Show combined XPC audit + active PF status
  proton-audit [--apps ...]       Read-only forensic check of Proton user-library paths (vpn,mail,pass,drive)
  proton-quarantine [--apps vpn]  SHA-256-seal & remove selected Proton user-library paths (default: vpn)
  pf-render  [flags]              Print generated default-deny pf.conf
  pf-check   [flags]              Validate generated pf.conf with `pfctl -nf`
  pf-up      [flags]              Bring up PF default-deny wall (60s auto-rollback deadman armed)
                                  Flags: --out-tcp 53,443,22  --out-udp 53  --in-tcp none
                                         --dns-servers 9.9.9.9,1.1.1.1  --iface auto
  pf-confirm                      Disarm 60s deadman timer and install root boot LaunchDaemon
  pf-status                       Show active PF state and rules
  pf-panic                        Total airgap drop (blocks 100% of non-loopback traffic)
  pf-down                         Disable PF (`pfctl -d`)
  hotel-on       [flags]          Engage Worst-Case Hotel switch (offline Mullvad radix IP pinning, TunnelVision/QUIC/BT/WPAD lockdown)
  hotel-captive  [seconds=90]     Open self-expiring 90s captive-portal login window, then auto-relock + flush PF states
  hotel-off      [flags]          Power off Wi-Fi radio, flush hotel states, and restore strict wired-only auto-wired mode
  phase1-live [backup_dir] [...]  Quarantine .hermes daemons/agents, disable 3rd-party bloat, lock pmset/AWDL
  phase2-sip-off [--keep-icloud]  Purge orphaned ProtonVPN/Tailscale SystemExtensions + disable ~250 Apple XPCs
  pentest-remediate               Root attack-surface purge (Tuxera SUID, MacPorts, Python.org, world-writable dirs, access_bpf, bridge0/IPv6)
  rollback [backup_dir]           Restore pre-hardening launchd & /etc/pf.conf state
EOF
    exit 0
    ;;
esac
