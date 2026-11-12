#!/usr/bin/env python3
"""pfwall.py — Custom macOS kernel `pf` default-deny firewall engine & CLI.

Replaces Apple's permissive Application Firewall (`socketfilterfw`) and dynamic
`com.apple/*` PF bypass anchors with a standalone, stateful, interface-bound (`if-bound`)
kernel packet filter:

  - Default policy: `block drop log all` (both inbound AND outbound denied by default).
  - Zero Apple `com.apple/*` anchors: system XPC daemons (`rapportd`, `replicatord`,
    `sharingd`, `AirPlayXPCHelper`, `cloudd`) cannot inject dynamic hole-punch rules.
  - Covert, mesh & VPN tunnel interfaces killed unconditionally (`quick`):
    `awdl0`, `llw0`, `ap1`, `gif0`, `stf0`, `bridge0`, and `utun0`..`utun15` dropped
    unless explicitly permitted via `--allow-utun` or `--allow-awdl`.
  - IPv6 killed unconditionally (`block drop quick inet6 all`) unless `--allow-ipv6`
    is passed, sealing link-local `fe80::%utun*` default-route leaks.
  - Only ports explicitly requested by flag (`--out-tcp`, `--out-udp`, `--in-tcp`,
    `--in-udp`, plus DHCP lease renewal unless `--no-dhcp`) are opened on the active
    default-route interface (`--iface auto` or explicit interface e.g. `en7`).
  - 60-second deadman auto-rollback on `apply` prevents accidental network lockout.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.defsec.macos.pfwall.v1"
IFACE_RE = re.compile(r"^[a-z]+[0-9]+$")
IPV4_CIDR_RE = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}(?:/(?:[0-9]|[12][0-9]|3[0-2]))?$"
)

DEFAULT_TUNNEL_AND_MESH_IFACES = (
    "awdl0",
    "llw0",
    "ap1",
    "gif0",
    "stf0",
    "bridge0",
    "utun0",
    "utun1",
    "utun2",
    "utun3",
    "utun4",
    "utun5",
    "utun6",
    "utun7",
    "utun8",
    "utun9",
    "utun10",
    "utun11",
    "utun12",
    "utun13",
    "utun14",
    "utun15",
)

MARTIANS = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
)

ETC_PF_CONF = Path("/etc/pf.conf")
ETC_SHRIEK_PF_CONF = Path("/etc/pf.shriek.conf")
ETC_SHRIEK_PF_STATE = Path("/etc/shriek-pf-policy.json")
DEADMAN_PID_FILE = Path("/var/run/shriek-pf-deadman.pid")
BACKUP_PF_CONF = Path("/etc/pf.conf.pre-shriek.backup")
LAUNCHD_PLIST_PATH = Path("/Library/LaunchDaemons/org.shriek.pfwall.plist")
INSTALLED_BIN_PATH = Path("/usr/local/sbin/shriek-pfwall")


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_port_list(raw: str | None) -> list[int]:
    """Parse comma-separated ports (`'53,443,22'` or `''`/`'none'`) into sorted unique ints."""
    if not raw:
        return []
    cleaned = raw.strip().lower()
    if cleaned in ("", "none", "-"):
        return []
    ports: set[int] = set()
    for tok in cleaned.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if not tok.isdigit():
            raise ValueError(f"Invalid port token {tok!r}; expected integer 1..65535")
        port = int(tok)
        if not (1 <= port <= 65535):
            raise ValueError(f"Port {port} out of valid range 1..65535")
        ports.add(port)
    return sorted(ports)


def parse_ip_list(raw: str | None) -> list[str]:
    if not raw:
        return []
    cleaned = raw.strip()
    if cleaned.lower() in ("", "any", "none", "-"):
        return []
    ips: list[str] = []
    for tok in cleaned.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if not IPV4_CIDR_RE.match(tok):
            raise ValueError(f"Invalid IPv4/CIDR address {tok!r}")
        for octet_str in tok.split("/")[0].split("."):
            if int(octet_str) > 255:
                raise ValueError(f"Invalid IPv4 octet in {tok!r}")
        if tok not in ips:
            ips.append(tok)
    return ips


def detect_default_route_iface() -> str | None:
    """Detect the active IPv4 default-route interface via `route` or `netstat -rn` fallback."""
    route_bin = shutil.which("route") or "/sbin/route"
    try:
        proc = subprocess.run(
            [route_bin, "-n", "get", "default"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line.startswith("interface:"):
                    iface = line.split(":", 1)[1].strip()
                    if IFACE_RE.match(iface):
                        return iface
    except (OSError, subprocess.TimeoutExpired):
        pass

    netstat_bin = shutil.which("netstat") or "/usr/sbin/netstat"
    try:
        proc = subprocess.run(
            [netstat_bin, "-rn", "-f", "inet"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[0] == "default":
                    cand = parts[3].strip()
                    if IFACE_RE.match(cand):
                        return cand
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def validate_iface(iface: str) -> str:
    iface = iface.strip()
    if not IFACE_RE.match(iface):
        raise ValueError(f"Invalid network interface name: {iface!r}")
    if iface == "lo0":
        raise ValueError("Refusing to bind WAN policy to loopback 'lo0'")
    return iface


def _fmt_pf_set(items: list[str] | list[int]) -> str:
    strs = [str(x) for x in items]
    if len(strs) == 1:
        return strs[0]
    return "{ " + ", ".join(strs) + " }"


def render_pf_ruleset(
    iface: str,
    out_tcp: list[int],
    out_udp: list[int],
    in_tcp: list[int] | None = None,
    in_udp: list[int] | None = None,
    dns_servers: list[str] | None = None,
    allow_dhcp: bool = True,
    allow_lan_rfc1918_in: bool = False,
    allow_icmp_out: bool = False,
    allow_ipv6: bool = False,
    allow_utun: bool = False,
    allow_awdl: bool = False,
) -> str:
    """Render a standalone default-deny Darwin/OpenBSD `pf.conf` with zero Apple bypass anchors."""
    iface = validate_iface(iface)
    in_tcp = sorted(set(in_tcp or []))
    in_udp = sorted(set(in_udp or []))
    out_tcp = sorted(set(out_tcp))
    out_udp = sorted(set(out_udp))
    dns_servers = list(dns_servers or [])

    blocked_ifaces: list[str] = []
    for cand in DEFAULT_TUNNEL_AND_MESH_IFACES:
        if cand == iface:
            continue
        if allow_utun and cand.startswith("utun"):
            continue
        if allow_awdl and cand in ("awdl0", "llw0", "ap1"):
            continue
        blocked_ifaces.append(cand)

    # Separate DNS (53) if explicit `--dns-servers` pinning was requested
    pinned_dns_tcp = False
    pinned_dns_udp = False
    gen_out_tcp = list(out_tcp)
    gen_out_udp = list(out_udp)
    if dns_servers:
        if 53 in gen_out_tcp:
            gen_out_tcp.remove(53)
            pinned_dns_tcp = True
        if 53 in gen_out_udp:
            gen_out_udp.remove(53)
            pinned_dns_udp = True

    lines: list[str] = [
        "# ============================================================================",
        "# Shriek Default-Deny Kernel PF Ruleset (Standalone — Zero Vendor Anchors)",
        f"# Active Egress Interface : {iface}",
        f"# Outbound TCP Allowed    : {out_tcp or 'NONE'}",
        f"# Outbound UDP Allowed    : {out_udp or 'NONE'}",
        f"# Inbound TCP Allowed     : {in_tcp or 'NONE'}",
        f"# Inbound UDP Allowed     : {in_udp or 'NONE'}",
        f"# Pinned DNS Resolvers    : {dns_servers or 'ANY (via port 53 flag)'}",
        f"# IPv6 Permitted          : {allow_ipv6}",
        f"# Tunnel/AWDL Blocked     : {not (allow_utun or allow_awdl)}",
        "# ============================================================================",
        "",
        f'wan_if = "{iface}"',
        "",
        "# --- Global Options & Normalization ---",
        "set block-policy drop",
        "set state-policy if-bound",
        "set optimization normal",
        'set fingerprints "/etc/pf.os"',
        "set skip on lo0",
        "",
        "scrub in all no-df random-id fragment reassemble",
        "",
        "# --- Bogon / Multicast / Broadcast Table ---",
        "table <shriek_bogon_mcast> const { " + ", ".join(MARTIANS) + " }",
        "",
        "# --- Default Policy: DENY & LOG EVERYTHING (Stealth Drop In, Fast-Reject Out) ---",
        "block drop log all",
        "block return out log on $wan_if all",
        "",
    ]

    if not allow_ipv6:
        lines.extend(
            [
                "# --- Hard-Kill All IPv6 (Seals fe80::%utun* Default Route Leaks) ---",
                "block drop log quick inet6 all",
                "",
            ]
        )

    if blocked_ifaces:
        lines.extend(
            [
                "# --- Hard-Kill Peer-to-Peer Mesh (AWDL/LLW) & VPN/IDS utun Interfaces ---",
                f"block drop log quick on {_fmt_pf_set(blocked_ifaces)} all",
                "",
            ]
        )

    if allow_dhcp:
        lines.extend(
            [
                "# --- DHCPv4 Lease Acquisition & Renewal on Active Interface (Before Broadcast Drop) ---",
                "pass out quick on $wan_if inet proto udp from any port 68 to any port 67 keep state",
                "pass in quick on $wan_if inet proto udp from any port 67 to any port 68 keep state",
                "",
            ]
        )

    lines.extend(
        [
            "# --- Anti-Spoofing & Multicast/Broadcast Noise Silence (mDNS/SSDP/NetBIOS/Rapport) ---",
            "antispoof log quick for $wan_if",
            "block drop quick on $wan_if inet from any to { 224.0.0.0/4, 255.255.255.255/32 }",
        ]
    )
    if not allow_lan_rfc1918_in and not in_tcp and not in_udp:
        lines.append("block drop in log quick on $wan_if from <shriek_bogon_mcast> to any")
    lines.append("")

    if dns_servers and (pinned_dns_udp or pinned_dns_tcp):
        lines.append(
            "table <shriek_dns> const { " + ", ".join(dns_servers) + " }"
        )
        if pinned_dns_udp:
            lines.append(
                "pass out quick on $wan_if inet proto udp from ($wan_if) to <shriek_dns> port 53 keep state"
            )
        if pinned_dns_tcp:
            lines.append(
                "pass out quick on $wan_if inet proto tcp from ($wan_if) to <shriek_dns> port 53 flags any keep state"
            )
        lines.append("")

    if gen_out_udp:
        lines.extend(
            [
                "# --- Explicitly Permitted Outbound UDP Ports ---",
                f"pass out quick on $wan_if inet proto udp from ($wan_if) to any port {_fmt_pf_set(gen_out_udp)} keep state",
                "",
            ]
        )

    if gen_out_tcp:
        lines.extend(
            [
                "# --- Explicitly Permitted Outbound TCP Ports (flags any picks up live :443 streams cleanly) ---",
                f"pass out quick on $wan_if inet proto tcp from ($wan_if) to any port {_fmt_pf_set(gen_out_tcp)} flags any keep state",
                "",
            ]
        )

    if allow_icmp_out:
        lines.extend(
            [
                "# --- Outbound ICMP Echo Request Only (Inbound Unsolicited Ping Dropped) ---",
                "pass out quick on $wan_if inet proto icmp all icmp-type echoreq keep state",
                "",
            ]
        )

    if in_tcp:
        lines.extend(
            [
                "# --- Explicitly Permitted Inbound TCP Ports ---",
                f"pass in quick on $wan_if inet proto tcp from any to ($wan_if) port {_fmt_pf_set(in_tcp)} flags S/SA synproxy state",
                "",
            ]
        )

    if in_udp:
        lines.extend(
            [
                "# --- Explicitly Permitted Inbound UDP Ports ---",
                f"pass in quick on $wan_if inet proto udp from any to ($wan_if) port {_fmt_pf_set(in_udp)} keep state",
                "",
            ]
        )

    return "\n".join(lines) + "\n"


def render_panic_ruleset() -> str:
    """Airgap panic ruleset: blocks 100% of non-loopback traffic in and out."""
    return (
        "# Shriek PANIC LOCKDOWN — Total Non-Loopback Network Cutoff\n"
        "set block-policy drop\n"
        "set skip on lo0\n"
        "block drop log quick all\n"
    )


def syntax_check_pf(ruleset_text: str) -> tuple[bool, str]:
    """Validate `ruleset_text` via `/sbin/pfctl -nf` using a temporary file."""
    pfctl = shutil.which("pfctl") or "/sbin/pfctl"
    if not Path(pfctl).exists():
        return False, "pfctl binary not found at /sbin/pfctl"

    with tempfile.NamedTemporaryFile("w", prefix="shriek-pf-", suffix=".conf", delete=False) as tf:
        tf.write(ruleset_text)
        tmp_path = Path(tf.name)

    try:
        proc = subprocess.run(
            [pfctl, "-n", "-f", str(tmp_path)],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        msg = (proc.stderr.strip() or proc.stdout.strip())
        return proc.returncode == 0, msg
    finally:
        tmp_path.unlink(missing_ok=True)


def _require_root() -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise PermissionError("Root privileges required (re-run with sudo).")


def _disarm_deadman() -> bool:
    if not DEADMAN_PID_FILE.is_file():
        return False
    try:
        pid = int(DEADMAN_PID_FILE.read_text(encoding="utf-8").strip())
        os.kill(pid, 15)
    except (OSError, ValueError):
        pass
    DEADMAN_PID_FILE.unlink(missing_ok=True)
    return True


def _arm_deadman(seconds: int, fallback_conf: Path) -> int:
    _disarm_deadman()
    cmd = (
        f"sleep {int(seconds)} && "
        f"if [ -f {DEADMAN_PID_FILE} ]; then "
        f"/sbin/pfctl -f {fallback_conf} >/dev/null 2>&1 || /sbin/pfctl -d >/dev/null 2>&1; "
        f"rm -f {DEADMAN_PID_FILE}; "
        f"fi"
    )
    proc = subprocess.Popen(
        ["/bin/sh", "-c", cmd],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    DEADMAN_PID_FILE.write_text(f"{proc.pid}\n", encoding="utf-8")
    return proc.pid


def apply_ruleset(
    ruleset_text: str,
    policy_meta: dict[str, Any],
    confirm_within: int = 60,
    flush_states: bool = False,
) -> dict[str, Any]:
    _require_root()
    ok, err = syntax_check_pf(ruleset_text)
    if not ok:
        raise ValueError(f"PF syntax check failed; refusing to load:\n{err}")

    # Preserve a clean backup of /etc/pf.conf if none exists yet (prefer valid stock backup if /etc/pf.conf was corrupted)
    if not BACKUP_PF_CONF.exists():
        stock_candidates = sorted(Path("/etc").glob("pf.conf.backup-*"))
        if ETC_PF_CONF.exists():
            ok_cur, _ = syntax_check_pf(ETC_PF_CONF.read_text(encoding="utf-8", errors="replace"))
            if ok_cur:
                shutil.copy2(ETC_PF_CONF, BACKUP_PF_CONF)
            elif stock_candidates:
                shutil.copy2(stock_candidates[0], BACKUP_PF_CONF)
        elif stock_candidates:
            shutil.copy2(stock_candidates[0], BACKUP_PF_CONF)

    raw_bytes = ruleset_text.encode("utf-8")
    ruleset_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    ETC_SHRIEK_PF_CONF.write_bytes(raw_bytes)
    os.chmod(ETC_SHRIEK_PF_CONF, 0o600)
    # Also write /etc/pf.conf so macOS early-boot pfctl loads our hardened ruleset directly
    ETC_PF_CONF.write_bytes(raw_bytes)
    os.chmod(ETC_PF_CONF, 0o644)

    policy_record = {
        "schema": SCHEMA_VERSION,
        "applied_utc": utc_now_iso(),
        "ruleset_sha256": ruleset_sha256,
        **policy_meta,
    }
    ETC_SHRIEK_PF_STATE.write_text(
        json.dumps(policy_record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.chmod(ETC_SHRIEK_PF_STATE, 0o600)

    # Ensure pflog0 interface exists so blocked packets can be inspected live via tcpdump -i pflog0
    subprocess.run(["/sbin/ifconfig", "pflog0", "create"], capture_output=True, check=False)

    load_proc = subprocess.run(
        ["/sbin/pfctl", "-f", str(ETC_SHRIEK_PF_CONF)],
        capture_output=True,
        text=True,
        check=False,
    )
    if load_proc.returncode != 0:
        raise RuntimeError(f"pfctl -f failed: {load_proc.stderr.strip()}")

    subprocess.run(["/sbin/pfctl", "-e"], capture_output=True, text=True, check=False)
    if flush_states:
        # Flush states on blocked tunnel interfaces or wholesale if requested
        subprocess.run(["/sbin/pfctl", "-F", "states"], capture_output=True, text=True, check=False)

    deadman_pid: int | None = None
    if confirm_within > 0 and BACKUP_PF_CONF.exists():
        deadman_pid = _arm_deadman(confirm_within, BACKUP_PF_CONF)

    return {
        "status": "APPLIED",
        "ruleset_sha256": ruleset_sha256,
        "deadman_seconds": confirm_within if deadman_pid else 0,
        "deadman_pid": deadman_pid,
    }


def ensure_boot_policy() -> dict[str, Any]:
    """Idempotent LaunchDaemon entrypoint: re-anchors PF if interface changed or PF is disabled."""
    _require_root()
    if not ETC_SHRIEK_PF_STATE.is_file():
        return {"status": "NO_POLICY_FILE"}

    meta = json.loads(ETC_SHRIEK_PF_STATE.read_text(encoding="utf-8"))
    iface_cfg = meta.get("iface_mode", "auto")
    iface = detect_default_route_iface() if iface_cfg == "auto" else iface_cfg
    if not iface:
        # No active route yet (e.g. cable unplugged at boot) -> enforce strict panic drop until route appears
        panic_txt = render_panic_ruleset()
        ETC_SHRIEK_PF_CONF.write_text(panic_txt, encoding="utf-8")
        subprocess.run(["/sbin/pfctl", "-f", str(ETC_SHRIEK_PF_CONF)], capture_output=True, check=False)
        subprocess.run(["/sbin/pfctl", "-e"], capture_output=True, check=False)
        return {"status": "NO_ROUTE_PANIC_HOLD"}

    info = subprocess.run(["/sbin/pfctl", "-s", "info"], capture_output=True, text=True, check=False).stdout
    rules = subprocess.run(["/sbin/pfctl", "-s", "rules"], capture_output=True, text=True, check=False).stdout
    if "Status: Enabled" in info and f"on {iface} " in rules:
        return {"status": "ALREADY_ENFORCED", "iface": iface}

    ruleset = render_pf_ruleset(
        iface=iface,
        out_tcp=meta.get("out_tcp", [53, 443]),
        out_udp=meta.get("out_udp", [53]),
        in_tcp=meta.get("in_tcp", []),
        in_udp=meta.get("in_udp", []),
        dns_servers=meta.get("dns_servers", []),
        allow_dhcp=bool(meta.get("allow_dhcp", True)),
        allow_lan_rfc1918_in=bool(meta.get("allow_lan_rfc1918_in", False)),
        allow_icmp_out=bool(meta.get("allow_icmp_out", False)),
        allow_ipv6=bool(meta.get("allow_ipv6", False)),
        allow_utun=bool(meta.get("allow_utun", False)),
        allow_awdl=bool(meta.get("allow_awdl", False)),
    )
    meta["resolved_iface"] = iface
    return apply_ruleset(ruleset, meta, confirm_within=0, flush_states=False)


def install_launchdaemon() -> dict[str, Any]:
    """Install a root:wheel-owned LaunchDaemon (`org.shriek.pfwall`) with zero user-path dependencies."""
    _require_root()
    INSTALLED_BIN_PATH.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(Path(__file__).resolve(), INSTALLED_BIN_PATH)
    os.chown(INSTALLED_BIN_PATH, 0, 0)
    os.chmod(INSTALLED_BIN_PATH, 0o755)

    plist_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>org.shriek.pfwall</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/bin/python3</string>
        <string>{INSTALLED_BIN_PATH}</string>
        <string>ensure</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>StartInterval</key>
    <integer>60</integer>
    <key>StandardErrorPath</key>
    <string>/var/log/shriek-pfwall.log</string>
    <key>StandardOutPath</key>
    <string>/var/log/shriek-pfwall.log</string>
</dict>
</plist>
"""
    LAUNCHD_PLIST_PATH.write_text(plist_xml, encoding="utf-8")
    os.chown(LAUNCHD_PLIST_PATH, 0, 0)
    os.chmod(LAUNCHD_PLIST_PATH, 0o644)

    subprocess.run(
        ["/bin/launchctl", "bootout", "system/org.shriek.pfwall"],
        capture_output=True,
        check=False,
    )
    subprocess.run(
        ["/bin/launchctl", "bootstrap", "system", str(LAUNCHD_PLIST_PATH)],
        capture_output=True,
        check=False,
    )
    return {
        "status": "INSTALLED",
        "binary": str(INSTALLED_BIN_PATH),
        "plist": str(LAUNCHD_PLIST_PATH),
    }


def get_status() -> dict[str, Any]:
    iface = detect_default_route_iface()
    pfctl = shutil.which("pfctl") or "/sbin/pfctl"
    info_proc = subprocess.run([pfctl, "-s", "info"], capture_output=True, text=True, check=False)
    rules_proc = subprocess.run([pfctl, "-s", "rules"], capture_output=True, text=True, check=False)
    return {
        "utc_iso": utc_now_iso(),
        "default_route_iface": iface,
        "deadman_armed": DEADMAN_PID_FILE.is_file(),
        "saved_policy": json.loads(ETC_SHRIEK_PF_STATE.read_text(encoding="utf-8"))
        if ETC_SHRIEK_PF_STATE.is_file()
        else None,
        "pf_info_head": "\n".join(info_proc.stdout.splitlines()[:8]),
        "active_rules": rules_proc.stdout.strip(),
        "pf_permission_note": info_proc.stderr.strip() if info_proc.returncode != 0 else None,
    }


def _add_policy_flags(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--iface",
        default="auto",
        help="Active egress interface (default: 'auto' via `route -n get default`, e.g. en7 or en0)",
    )
    sub.add_argument(
        "--out-tcp",
        default="53,443",
        help="Comma-separated outbound TCP ports to allow (e.g. '53,443,22' or 'none'; default: '53,443')",
    )
    sub.add_argument(
        "--out-udp",
        default="53",
        help="Comma-separated outbound UDP ports to allow (e.g. '53,123' or 'none'; default: '53')",
    )
    sub.add_argument(
        "--in-tcp",
        default="none",
        help="Comma-separated inbound TCP ports to allow (e.g. '22' or 'none'; default: 'none')",
    )
    sub.add_argument(
        "--in-udp",
        default="none",
        help="Comma-separated inbound UDP ports to allow (default: 'none')",
    )
    sub.add_argument(
        "--dns-servers",
        default="",
        help="Optional comma-separated DNS resolver IPv4s to pin port 53 to (e.g. '9.9.9.9,1.1.1.1')",
    )
    sub.add_argument(
        "--no-dhcp",
        action="store_true",
        help="Disable DHCPv4 (UDP 67/68) renewal rules (use only with static IP)",
    )
    sub.add_argument(
        "--allow-icmp-out",
        action="store_true",
        help="Allow outbound ICMP echo-request (ping); inbound unsolicited ping stays dropped",
    )
    sub.add_argument(
        "--allow-ipv6",
        action="store_true",
        help="Do not hard-block IPv6 (default blocks all inet6 to seal fe80::%%utun* leaks)",
    )
    sub.add_argument(
        "--allow-utun",
        action="store_true",
        help="Do not hard-block utun0..utun15 interfaces (blocked by default)",
    )
    sub.add_argument(
        "--allow-awdl",
        action="store_true",
        help="Do not hard-block Apple Wireless Direct Link awdl0/llw0/ap1 (blocked by default)",
    )


def _resolve_policy_from_args(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    iface = detect_default_route_iface() if args.iface == "auto" else args.iface
    if not iface:
        raise RuntimeError(
            "Could not auto-detect active default route interface; connect Ethernet/Wi-Fi or pass --iface <enX>"
        )
    out_tcp = parse_port_list(args.out_tcp)
    out_udp = parse_port_list(args.out_udp)
    in_tcp = parse_port_list(args.in_tcp)
    in_udp = parse_port_list(args.in_udp)
    dns_servers = parse_ip_list(args.dns_servers)

    ruleset = render_pf_ruleset(
        iface=iface,
        out_tcp=out_tcp,
        out_udp=out_udp,
        in_tcp=in_tcp,
        in_udp=in_udp,
        dns_servers=dns_servers,
        allow_dhcp=not args.no_dhcp,
        allow_icmp_out=args.allow_icmp_out,
        allow_ipv6=args.allow_ipv6,
        allow_utun=args.allow_utun,
        allow_awdl=args.allow_awdl,
    )
    meta = {
        "iface_mode": args.iface,
        "resolved_iface": iface,
        "out_tcp": out_tcp,
        "out_udp": out_udp,
        "in_tcp": in_tcp,
        "in_udp": in_udp,
        "dns_servers": dns_servers,
        "allow_dhcp": not args.no_dhcp,
        "allow_icmp_out": args.allow_icmp_out,
        "allow_ipv6": args.allow_ipv6,
        "allow_utun": args.allow_utun,
        "allow_awdl": args.allow_awdl,
    }
    return ruleset, meta


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Shriek standalone macOS PF default-deny firewall generator & controller."
    )
    subs = ap.add_subparsers(dest="cmd", required=True)

    p_render = subs.add_parser("render", help="Render generated pf.conf to stdout without loading")
    _add_policy_flags(p_render)

    p_check = subs.add_parser("check", help="Render and syntax-check via `pfctl -nf` without loading")
    _add_policy_flags(p_check)

    p_apply = subs.add_parser("apply", help="Load & enable default-deny PF wall (requires sudo)")
    _add_policy_flags(p_apply)
    p_apply.add_argument(
        "--confirm-within",
        type=int,
        default=60,
        help="Deadman auto-rollback seconds unless `confirm` is run (0 disables deadman; default: 60)",
    )
    p_apply.add_argument(
        "--flush-states",
        action="store_true",
        help="Flush all existing PF state entries immediately upon load",
    )

    subs.add_parser("confirm", help="Disarm the 60s deadman rollback timer after verifying connectivity")
    subs.add_parser("ensure", help="Boot/LaunchDaemon idempotent enforcement check")
    subs.add_parser("install-daemon", help="Install root:wheel LaunchDaemon (/Library/LaunchDaemons/org.shriek.pfwall.plist)")
    subs.add_parser("panic-lock", help="Total non-loopback network cutoff (blocks 100%% of in/out traffic)")
    subs.add_parser("down", help="Emergency disable PF (`pfctl -d`) and restore backup /etc/pf.conf")
    subs.add_parser("status", help="Show current interface, active PF rules, and deadman timer status")

    args = ap.parse_args(argv)

    try:
        if args.cmd == "render":
            ruleset, _ = _resolve_policy_from_args(args)
            sys.stdout.write(ruleset)
            return 0

        if args.cmd == "check":
            ruleset, meta = _resolve_policy_from_args(args)
            ok, msg = syntax_check_pf(ruleset)
            print(
                json.dumps(
                    {
                        "syntax_ok": ok,
                        "iface": meta["resolved_iface"],
                        "out_tcp": meta["out_tcp"],
                        "out_udp": meta["out_udp"],
                        "in_tcp": meta["in_tcp"],
                        "in_udp": meta["in_udp"],
                        "detail": msg,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0 if ok else 1

        if args.cmd == "apply":
            ruleset, meta = _resolve_policy_from_args(args)
            res = apply_ruleset(
                ruleset,
                meta,
                confirm_within=args.confirm_within,
                flush_states=args.flush_states,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            if res["deadman_seconds"] > 0:
                print(
                    f"\n[!] Deadman rollback armed for {res['deadman_seconds']}s — "
                    "verify connectivity then run: sudo python3 -m defsec.macos.pfwall confirm",
                    file=sys.stderr,
                )
            return 0

        if args.cmd == "confirm":
            _require_root()
            disarmed = _disarm_deadman()
            print(json.dumps({"status": "CONFIRMED", "deadman_was_armed": disarmed}))
            return 0

        if args.cmd == "ensure":
            res = ensure_boot_policy()
            print(json.dumps(res, sort_keys=True))
            return 0

        if args.cmd == "install-daemon":
            res = install_launchdaemon()
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "panic-lock":
            _require_root()
            res = apply_ruleset(
                render_panic_ruleset(),
                {"mode": "PANIC_LOCK"},
                confirm_within=0,
                flush_states=True,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "down":
            _require_root()
            _disarm_deadman()
            if BACKUP_PF_CONF.exists():
                shutil.copy2(BACKUP_PF_CONF, ETC_PF_CONF)
            subprocess.run(["/sbin/pfctl", "-d"], capture_output=True, check=False)
            print(json.dumps({"status": "PF_DISABLED"}))
            return 0

        if args.cmd == "status":
            print(json.dumps(get_status(), indent=2, sort_keys=True))
            return 0

    except (PermissionError, RuntimeError, ValueError, OSError) as exc:
        print(f"PFWALL ERROR: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
