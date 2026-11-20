#!/usr/bin/env python3
"""pfwall.py — Custom macOS kernel `pf` default-deny firewall engine & CLI.

Replaces Apple's permissive Application Firewall (`socketfilterfw`) and dynamic
`com.apple/*` PF bypass anchors with a standalone, stateful, interface-bound (`if-bound`)
kernel packet filter:

  - Default policy: `block drop log all` (both inbound AND outbound denied by default).
  - Zero Apple `com.apple/*` anchors: system XPC daemons (`rapportd`, `replicatord`,
    `sharingd`, `AirPlayXPCHelper`, `cloudd`) cannot inject dynamic hole-punch rules.
  - Covert, mesh & VPN tunnel interfaces killed unconditionally (`quick`):
    `awdl0`, `llw0`, `ap1`, `gif0`, `stf0`, `bridge0`, `anpi0`, `anpi1`, and
    `utun0`..`utun15` dropped unless explicitly permitted via `--allow-utun` or `--allow-awdl`.
  - IPv6 killed unconditionally (`block drop quick inet6 all`) unless `--allow-ipv6`
    is passed, sealing link-local `fe80::%utun*` default-route leaks.
  - Only ports explicitly requested by flag (`--out-tcp`, `--out-udp`, `--in-tcp`,
    `--in-udp`, plus DHCP lease renewal unless `--no-dhcp`) are opened on the dynamically
    resolved physical uplink (`--iface auto` or `--iface auto-wired`), which tracks
    USB-C/Thunderbolt port changes (`en3`..`en9`) and link carrier (`status: active`)
    without DHCP chicken-and-egg deadlocks or mistaking a VPN `utun*` for WAN.
  - Supports `--profile wireguard` for a clean, zero-daemon OpenBSD-style kill-switch
    pinned to your own exit IP(s) (e.g. GCP/AWS WireGuard or QUIC/UDP-443 tunnel), plus
    legacy `--profile mullvad` / `hotel`.
  - 60-second deadman auto-rollback on `apply` prevents accidental network lockout, and
    `down` pauses `org.shriek.pfwall` so it never re-locks behind your back.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "shriek.defsec.macos.pfwall.v1"
IFACE_RE = re.compile(r"^[a-z]+[0-9]+$")
IF_FLAGS_RE = re.compile(r"^([a-zA-Z0-9_]+):\s+flags=[0-9a-fA-Fx]+<([^>]*)>")
SC_PREFS_PLIST = Path("/Library/Preferences/SystemConfiguration/preferences.plist")
IPV4_CIDR_RE = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}(?:/(?:[0-9]|[12][0-9]|3[0-2]))?$"
)

UTUN_IFACES = tuple(f"utun{i}" for i in range(16))

MESH_AND_LEGACY_TUNNEL_IFACES = (
    "awdl0",
    "llw0",
    "ap1",
    "gif0",
    "stf0",
    "bridge0",
    "anpi0",
    "anpi1",
)

DEFAULT_TUNNEL_AND_MESH_IFACES = MESH_AND_LEGACY_TUNNEL_IFACES + UTUN_IFACES

VIRTUAL_IFACE_PREFIXES = (
    "lo",
    "utun",
    "ipsec",
    "ppp",
    "tun",
    "tap",
    "gif",
    "stf",
    "awdl",
    "llw",
    "ap",
    "bridge",
    "vlan",
    "feth",
    "vmnet",
    "vmenet",
    "anpi",
    "pktap",
    "pflog",
    "xhc",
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

HOSTILE_LAN_AND_BOGONS = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
)

HOSTILE_NET_SYSCTLS: tuple[tuple[str, str], ...] = (
    ("net.inet.icmp.drop_redirect", "1"),
    ("net.inet.ip.redirect", "0"),
    ("net.inet.ip.sourceroute", "0"),
    ("net.inet.ip.accept_sourceroute", "0"),
    ("net.inet.icmp.bmcastecho", "0"),
    ("net.inet.icmp.maskrepl", "0"),
    ("net.inet.tcp.blackhole", "2"),
    ("net.inet.udp.blackhole", "1"),
    ("net.inet.tcp.icmp_may_rst", "0"),
    ("net.inet.tcp.drop_synfin", "1"),
    ("net.inet.ip.forwarding", "0"),
)

MULLVAD_RELAYS_CACHE_PATHS: tuple[Path, ...] = (
    Path("/Library/Caches/mullvad-vpn/relays.json"),
    Path("/Applications/Mullvad VPN.app/Contents/Resources/relays.json"),
)
MULLVAD_API_CACHE_PATH = Path("/Library/Caches/mullvad-vpn/api-ip-address.txt")
MULLVAD_BOOTSTRAP_API_IPS: tuple[str, ...] = ("45.83.223.196",)
DEFAULT_MULLVAD_WG_PORT_SPECS: tuple[str, ...] = (
    "53",
    "123",
    "4000:33433",
    "33565:51820",
    "51900:51949",
    "52001:60000",
)
DEFAULT_MULLVAD_TCP_PORTS: tuple[int, ...] = (80, 443, 5001)

ETC_PF_CONF = Path("/etc/pf.conf")
ETC_SHRIEK_PF_CONF = Path("/etc/pf.shriek.conf")
ETC_SHRIEK_PF_STATE = Path("/etc/shriek-pf-policy.json")
DEADMAN_PID_FILE = Path("/var/run/shriek-pf-deadman.pid")
DISABLED_SENTINEL_FILE = Path("/var/run/shriek-pf-disabled")
CAPTIVE_UNTIL_FILE = Path("/var/run/shriek-pf-captive.until")
CAPTIVE_CONF_FILE = Path("/var/run/shriek-pf-captive.conf")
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


def is_virtual_or_tunnel_iface(iface: str) -> bool:
    low = iface.strip().lower()
    return any(low.startswith(prefix) for prefix in VIRTUAL_IFACE_PREFIXES)


def discover_wifi_ifaces(hwports_output: str | None = None) -> set[str]:
    """Identify Wi-Fi `en*` device names via `networksetup -listallhardwareports`."""
    raw = hwports_output
    if raw is None:
        ns_bin = shutil.which("networksetup") or "/usr/sbin/networksetup"
        try:
            proc = subprocess.run(
                [ns_bin, "-listallhardwareports"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            if proc.returncode == 0:
                raw = proc.stdout
        except (OSError, subprocess.TimeoutExpired):
            raw = None

    if not raw:
        return set()

    wifi_devs: set[str] = set()
    is_wifi_block = False
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("Hardware Port:"):
            port_name = s.split(":", 1)[1].strip().lower()
            is_wifi_block = ("wi-fi" in port_name) or ("airport" in port_name)
        elif s.startswith("Device:") and is_wifi_block:
            dev = s.split(":", 1)[1].strip()
            if IFACE_RE.match(dev):
                wifi_devs.add(dev)
            is_wifi_block = False
    return wifi_devs


def _discover_active_link_ifaces(ifconfig_output: str) -> list[str]:
    """Parse `ifconfig -a` for physical `en*` interfaces with `status: active` (carrier up, pre-DHCP)."""
    active: list[str] = []
    cur_if: str | None = None
    for line in ifconfig_output.splitlines():
        if line and not line[0].isspace() and ":" in line:
            cand = line.split(":", 1)[0].strip()
            cur_if = cand if (IFACE_RE.match(cand) and not is_virtual_or_tunnel_iface(cand)) else None
            continue
        if cur_if and line.strip() == "status: active":
            if cur_if not in active:
                active.append(cur_if)
    return active


def detect_default_route_iface(
    prefer_wired: bool = True,
    allow_wifi: bool = True,
    *,
    route_output: str | None = None,
    netstat_output: str | None = None,
    scutil_output: str | None = None,
    hwports_output: str | None = None,
    ifconfig_output: str | None = None,
) -> str | None:
    """Resolve the active physical uplink `enX` regardless of USB-C/Thunderbolt port index.

    Critically ignores `utun*`, `awdl*`, `llw*`, `bridge*`, `anpi*`, etc., so that when a VPN
    owns the unscoped default route via `utunX`, we still resolve the underlying physical
    adapter (`en3`..`en9` or `en0`). Also falls back to `ifconfig -a` `status: active` carrier
    detection so freshly plugged Ethernet adapters are anchored BEFORE DHCP completes.
    """
    synthetic_test_mode = (
        route_output is not None or netstat_output is not None or scutil_output is not None
    )
    candidates: list[str] = []

    def _add_cand(cand: str) -> None:
        c = cand.strip()
        if IFACE_RE.match(c) and not is_virtual_or_tunnel_iface(c) and c not in candidates:
            candidates.append(c)

    if route_output is None:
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
                route_output = proc.stdout
        except (OSError, subprocess.TimeoutExpired):
            route_output = ""
    for line in (route_output or "").splitlines():
        line = line.strip()
        if line.startswith("interface:"):
            _add_cand(line.split(":", 1)[1])

    if netstat_output is None:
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
                netstat_output = proc.stdout
        except (OSError, subprocess.TimeoutExpired):
            netstat_output = ""
    for line in (netstat_output or "").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "default":
            _add_cand(parts[3])

    if scutil_output is None:
        scutil_bin = shutil.which("scutil") or "/usr/sbin/scutil"
        try:
            proc = subprocess.run(
                [scutil_bin, "--nwi"],
                capture_output=True,
                text=True,
                timeout=5.0,
                check=False,
            )
            if proc.returncode == 0:
                scutil_output = proc.stdout
        except (OSError, subprocess.TimeoutExpired):
            scutil_output = ""
    in_ipv4_section = False
    for line in (scutil_output or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("IPv4 network interface information"):
            in_ipv4_section = True
            continue
        if stripped.startswith("IPv6 network interface information"):
            in_ipv4_section = False
            continue
        if in_ipv4_section and ": flags" in stripped:
            _add_cand(stripped.split(":", 1)[0])

    wifi_ifaces = discover_wifi_ifaces(hwports_output=hwports_output)
    filtered = [c for c in candidates if allow_wifi or (c not in wifi_ifaces)]

    # Pre-DHCP carrier fallback: if no IPv4 route exists yet, check physical link carrier (`status: active`)
    if not filtered and (ifconfig_output is not None or not synthetic_test_mode):
        raw_if = ifconfig_output
        if raw_if is None:
            try:
                if_proc = subprocess.run(
                    ["/sbin/ifconfig", "-a"],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    check=False,
                )
                raw_if = if_proc.stdout if if_proc.returncode == 0 else ""
            except (OSError, subprocess.TimeoutExpired):
                raw_if = ""
        for active_if in _discover_active_link_ifaces(raw_if or ""):
            _add_cand(active_if)
        filtered = [c for c in candidates if allow_wifi or (c not in wifi_ifaces)]

    if not filtered:
        return None

    if prefer_wired:
        for cand in filtered:
            if cand not in wifi_ifaces:
                return cand
    return filtered[0]


def resolve_iface_mode(iface_mode: str) -> str | None:
    mode = iface_mode.strip()
    if mode == "auto-wired":
        return detect_default_route_iface(prefer_wired=True, allow_wifi=False)
    if mode == "auto":
        return detect_default_route_iface(prefer_wired=True, allow_wifi=True)
    return validate_iface(mode)


def validate_iface(iface: str) -> str:
    iface = iface.strip()
    if not IFACE_RE.match(iface):
        raise ValueError(f"Invalid network interface name: {iface!r}")
    if iface == "lo0":
        raise ValueError("Refusing to bind WAN policy to loopback 'lo0'")
    return iface


def _fmt_pf_set(items: list[str] | list[int] | tuple[str, ...] | tuple[int, ...]) -> str:
    strs = [str(x) for x in items]
    if len(strs) == 1:
        return strs[0]
    return "{ " + ", ".join(strs) + " }"


def _is_valid_ipv4(addr: str) -> bool:
    if not addr or "/" in addr or not IPV4_CIDR_RE.match(addr):
        return False
    return all(int(o) <= 255 for o in addr.split("."))


def load_mullvad_relay_tables(
    relays_json_path: Path | None = None,
    relay_country: str = "",
    include_daita_entries: bool = False,
) -> dict[str, Any]:
    """Load offline Mullvad `relays.json` into exact IPv4 radix sets for zero-leak WAN pinning."""
    chosen: Path | None = None
    if relays_json_path is not None:
        if relays_json_path.is_file():
            chosen = relays_json_path
    else:
        for cand in MULLVAD_RELAYS_CACHE_PATHS:
            if cand.is_file():
                chosen = cand
                break

    loc_prefixes = [
        tok.strip().lower()
        for tok in (relay_country or "").split(",")
        if tok.strip()
    ]

    api_ips: set[str] = set(MULLVAD_BOOTSTRAP_API_IPS)
    if relays_json_path is None and MULLVAD_API_CACHE_PATH.is_file():
        try:
            cached_api = MULLVAD_API_CACHE_PATH.read_text(encoding="utf-8").strip().split(":")[0]
            if _is_valid_ipv4(cached_api):
                api_ips.add(cached_api)
        except OSError:
            pass

    if chosen is None:
        return {
            "source": "bootstrap-only",
            "wg_peers": [],
            "quic_peers": [],
            "tcp_peers": sorted(api_ips),
            "wg_port_specs": list(DEFAULT_MULLVAD_WG_PORT_SPECS),
        }

    data = json.loads(chosen.read_text(encoding="utf-8"))
    wg_section = data.get("wireguard") or {}

    port_specs: list[str] = []
    for rng_key in ("port_ranges", "shadowsocks_port_ranges"):
        for pair in wg_section.get(rng_key) or []:
            if isinstance(pair, list) and len(pair) == 2:
                lo, hi = int(pair[0]), int(pair[1])
                if 1 <= lo <= hi <= 65535:
                    spec = str(lo) if lo == hi else f"{lo}:{hi}"
                    if spec not in port_specs:
                        port_specs.append(spec)
    if not port_specs:
        port_specs = list(DEFAULT_MULLVAD_WG_PORT_SPECS)

    def _loc_matches(loc: str) -> bool:
        if not loc_prefixes:
            return True
        low = (loc or "").strip().lower()
        return any(low == p or low.startswith(f"{p}-") for p in loc_prefixes)

    wg_v4: set[str] = set()
    quic_v4: set[str] = set()
    ss_v4: set[str] = set()
    matched_has_daita = False

    def _collect_relay(relay: dict[str, Any]) -> None:
        ip_in = str(relay.get("ipv4_addr_in") or "").strip()
        if _is_valid_ipv4(ip_in):
            wg_v4.add(ip_in)
        for s_ip in relay.get("shadowsocks_extra_addr_in") or []:
            if _is_valid_ipv4(str(s_ip)):
                ss_v4.add(str(s_ip))
        feats = relay.get("features") or {}
        quic = feats.get("quic") or {}
        for q_ip in quic.get("addr_in") or []:
            if _is_valid_ipv4(str(q_ip)):
                quic_v4.add(str(q_ip))

    active_relays = [r for r in (wg_section.get("relays") or []) if r.get("active", True)]
    for relay in active_relays:
        if not _loc_matches(str(relay.get("location", ""))):
            continue
        if relay.get("daita"):
            matched_has_daita = True
        _collect_relay(relay)

    if loc_prefixes and not wg_v4:
        raise ValueError(
            f"No active Mullvad WireGuard relays matched --relay-country={relay_country!r}"
        )

    # If the chosen exit country has zero native DAITA servers (e.g. 'au'), include DAITA entry hops when requested
    if loc_prefixes and include_daita_entries and not matched_has_daita:
        for relay in active_relays:
            if relay.get("daita"):
                _collect_relay(relay)

    br_v4: set[str] = set()
    for br in (data.get("bridge") or {}).get("relays") or []:
        if br.get("active", True) and _is_valid_ipv4(str(br.get("ipv4_addr_in") or "")):
            br_v4.add(str(br["ipv4_addr_in"]))

    return {
        "source": str(chosen),
        "wg_peers": sorted(wg_v4),
        "quic_peers": sorted(quic_v4),
        "tcp_peers": sorted(wg_v4 | ss_v4 | br_v4 | api_ips),
        "wg_port_specs": port_specs,
    }


def inspect_dhcp_anomalies(iface: str, raw_packet: str | None = None) -> dict[str, Any]:
    """Detect hostile DHCP Option 121 (TunnelVision CVE-2024-3661) & Option 252 (WPAD) injection."""
    raw = raw_packet
    if raw is None:
        ipcfg = shutil.which("ipconfig") or "/usr/sbin/ipconfig"
        try:
            proc = subprocess.run(
                [ipcfg, "getpacket", iface],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
            )
            raw = proc.stdout if proc.returncode == 0 else ""
        except (OSError, subprocess.TimeoutExpired):
            raw = ""

    anomalies: list[str] = []
    server_id: str | None = None
    router: str | None = None
    yiaddr: str | None = None
    for line in (raw or "").splitlines():
        s = line.strip()
        low = s.lower()
        if low.startswith("yiaddr"):
            yiaddr = s.split("=", 1)[-1].strip()
        elif low.startswith("server_identifier"):
            server_id = s.split(":", 1)[-1].strip()
        elif low.startswith("router "):
            router = s.split(":", 1)[-1].strip()
        if "classless_static_route" in low or "option_121" in low or "option 121" in low:
            anomalies.append("TUNNELVISION_DHCP_OPTION_121_CLASSLESS_STATIC_ROUTE")
        if "auto_proxy_config" in low or "option_252" in low or "option 252" in low:
            anomalies.append("WPAD_DHCP_OPTION_252_AUTO_PROXY")

    return {
        "iface": iface,
        "yiaddr": yiaddr,
        "dhcp_server": server_id,
        "router": router,
        "anomalies": sorted(set(anomalies)),
    }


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
    profile: str = "direct",
    vpn_peers: list[str] | None = None,
    vpn_udp_ports: list[int] | None = None,
    vpn_tcp_ports: list[int] | None = None,
    relay_country: str = "",
    relays_json_path: Path | None = None,
) -> str:
    """Render a standalone default-deny Darwin/OpenBSD `pf.conf` with zero Apple bypass anchors."""
    iface = validate_iface(iface)
    if profile not in ("direct", "wireguard", "mullvad", "hostile-wifi", "hotel"):
        raise ValueError(
            f"Unsupported PF profile {profile!r}; expected 'direct', 'wireguard', 'mullvad', 'hostile-wifi', or 'hotel'"
        )
    is_hotel = profile == "hotel"
    is_hostile_wifi = profile in ("hostile-wifi", "hotel")
    is_wireguard = profile == "wireguard"
    is_mullvad = profile in ("mullvad", "hostile-wifi", "hotel")
    is_tunnel = is_wireguard or is_mullvad

    vpn_peers = list(vpn_peers or [])
    if is_wireguard and not vpn_peers:
        raise ValueError(
            "Profile 'wireguard' requires explicit --vpn-peers <EXIT_IPV4[,...]> so WAN has zero 'to any' leaks"
        )

    in_tcp = [] if is_hostile_wifi else sorted(set(in_tcp or []))
    in_udp = [] if is_hostile_wifi else sorted(set(in_udp or []))
    out_tcp = sorted(set(out_tcp))
    out_udp = sorted(set(out_udp))
    dns_servers = list(dns_servers or [])
    default_vpn_udp = (
        [443, 51820]
        if (is_hostile_wifi or is_wireguard)
        else ([51820] if is_mullvad else [])
    )
    vpn_udp = sorted(set(vpn_udp_ports if vpn_udp_ports is not None else default_vpn_udp))
    vpn_tcp = sorted(
        set(
            vpn_tcp_ports
            if vpn_tcp_ports is not None
            else ([443] if (is_mullvad and not vpn_peers) else [])
        )
    )
    hotel_tables: dict[str, Any] | None = None
    if profile in ("hotel", "mullvad") and not vpn_peers:
        candidate_tables = load_mullvad_relay_tables(
            relays_json_path=relays_json_path,
            relay_country=relay_country,
        )
        # In 'hotel' profile always enforce radix tables (even bootstrap-only fail-closed);
        # in 'mullvad' profile use radix tables whenever local relays.json is present (unlocking full WG UDP port_ranges).
        if is_hotel or candidate_tables["source"] != "bootstrap-only":
            hotel_tables = candidate_tables

    blocked_ifaces: list[str] = []
    for cand in DEFAULT_TUNNEL_AND_MESH_IFACES:
        if cand == iface:
            continue
        if (allow_utun or is_tunnel) and cand.startswith("utun"):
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
        f"# Profile                 : {profile}",
        f"# Active Physical WAN     : {iface} (re-anchored dynamically on port/adapter change)",
        f"# Outbound TCP Allowed    : {out_tcp or 'NONE'} ({'inside utun' if is_tunnel else 'on WAN'})",
        f"# Outbound UDP Allowed    : {out_udp or 'NONE'} ({'inside utun' if is_tunnel else 'on WAN'})",
        f"# Inbound TCP Allowed     : {in_tcp or 'NONE'}",
        f"# Inbound UDP Allowed     : {in_udp or 'NONE'}",
        f"# Pinned DNS Resolvers    : {dns_servers or 'ANY (via port 53 flag)'}",
        f"# IPv6 Permitted          : {allow_ipv6}",
        f"# AWDL/Mesh Blocked       : {not allow_awdl}",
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
    ]
    if is_tunnel:
        lines.append(f"block return out log on {_fmt_pf_set(UTUN_IFACES)} all")
        lines.append(f"block drop in log on {_fmt_pf_set(UTUN_IFACES)} all")
    lines.append("")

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
                "# --- Hard-Kill Peer-to-Peer Mesh (AWDL/LLW/ANPI) & Unapproved Tunnel Interfaces ---",
                f"block drop log quick on {_fmt_pf_set(blocked_ifaces)} all",
                "",
            ]
        )

    if is_hostile_wifi:
        lines.extend(
            [
                "# --- Hostile WLAN: Drop Rogue ICMP Redirects, Router Advertisements & Echo Probes ---",
                "block drop in log quick on $wan_if inet proto icmp all",
                "",
            ]
        )

    if allow_dhcp:
        if is_hostile_wifi:
            lines.extend(
                [
                    "# --- Strict Hostile-Network DHCPv4 DORA Only (Before Broadcast/LAN Drop) ---",
                    "pass out quick on $wan_if inet proto udp from { 0.0.0.0, ($wan_if) } port 68 to any port 67 keep state",
                    "pass in quick on $wan_if inet proto udp from any port 67 to { 255.255.255.255, ($wan_if) } port 68 keep state",
                    "",
                ]
            )
        else:
            lines.extend(
                [
                    "# --- DHCPv4 Lease Acquisition & Renewal on Active Physical Interface (Before Broadcast Drop) ---",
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
    if is_hostile_wifi:
        lines.extend(
            [
                "# --- Hostile WLAN Total L3 Subnet Isolation (Zero Inbound OR Outbound Hotel LAN Access) ---",
                "table <shriek_hostile_lan> const { " + ", ".join(HOSTILE_LAN_AND_BOGONS) + " }",
                "block drop in log quick on $wan_if inet from <shriek_hostile_lan> to any",
                "block return out log quick on $wan_if inet from any to <shriek_hostile_lan>",
            ]
        )
    elif not allow_lan_rfc1918_in and not in_tcp and not in_udp:
        lines.append("block drop in log quick on $wan_if from <shriek_bogon_mcast> to any")
    lines.append("")

    if is_tunnel:
        # OpenBSD-style WireGuard / QUIC tunnel kill-switch: physical $wan_if ONLY passes outer tunnel transport
        if is_wireguard:
            lines.append("# --- OpenBSD Kill-Switch: Physical WAN Locked Exclusively to Self-Hosted Exit Peer(s) ---")
            lines.append("table <shriek_vpn_peers> const { " + ", ".join(vpn_peers) + " }")
            if vpn_udp:
                lines.append(
                    f"pass out quick on $wan_if inet proto udp from ($wan_if) to <shriek_vpn_peers> port {_fmt_pf_set(vpn_udp)} keep state"
                )
            if vpn_tcp:
                lines.append(
                    f"pass out quick on $wan_if inet proto tcp from ($wan_if) to <shriek_vpn_peers> port {_fmt_pf_set(vpn_tcp)} flags any keep state"
                )
        else:
            lines.append("# --- OpenBSD Kill-Switch: Physical WAN Locked Exclusively to Mullvad Transport ---")
            if hotel_tables is not None:
                lines.append(
                    f"# Worst-Case Hotel Radix Pinning (source: {Path(str(hotel_tables['source'])).name}, "
                    f"wg={len(hotel_tables['wg_peers'])}, quic={len(hotel_tables['quic_peers'])}, tcp={len(hotel_tables['tcp_peers'])})"
                )
                lines.append(
                    "# Zero 'to any' WAN rules: defeats TunnelVision (CVE-2024-3661 Option 121) & QUIC UDP/443 migration leaks"
                )
                if hotel_tables["wg_peers"]:
                    lines.append(
                        "table <shriek_wg_peers> const { " + ", ".join(hotel_tables["wg_peers"]) + " }"
                    )
                    wg_ports_expr = (
                        _fmt_pf_set(vpn_udp)
                        if vpn_udp_ports is not None
                        else _fmt_pf_set(hotel_tables["wg_port_specs"])
                    )
                    lines.append(
                        f"pass out quick on $wan_if inet proto udp from ($wan_if) to <shriek_wg_peers> port {wg_ports_expr} keep state"
                    )
                if hotel_tables["quic_peers"] and (vpn_udp_ports is None or 443 in vpn_udp):
                    lines.append(
                        "table <shriek_quic_peers> const { " + ", ".join(hotel_tables["quic_peers"]) + " }"
                    )
                    lines.append(
                        "pass out quick on $wan_if inet proto udp from ($wan_if) to <shriek_quic_peers> port 443 keep state"
                    )
                if hotel_tables["tcp_peers"]:
                    tcp_ports_expr = (
                        _fmt_pf_set(vpn_tcp)
                        if vpn_tcp_ports is not None
                        else _fmt_pf_set(DEFAULT_MULLVAD_TCP_PORTS)
                    )
                    lines.append(
                        "table <shriek_tcp_peers> const { " + ", ".join(hotel_tables["tcp_peers"]) + " }"
                    )
                    lines.append(
                        f"pass out quick on $wan_if inet proto tcp from ($wan_if) to <shriek_tcp_peers> port {tcp_ports_expr} user root flags any keep state"
                    )
            else:
                peer_target = "any"
                if vpn_peers:
                    lines.append("table <shriek_vpn_peers> const { " + ", ".join(vpn_peers) + " }")
                    peer_target = "<shriek_vpn_peers>"
                if vpn_udp:
                    lines.append(
                        f"pass out quick on $wan_if inet proto udp from ($wan_if) to {peer_target} port {_fmt_pf_set(vpn_udp)} keep state"
                    )
                if vpn_tcp:
                    lines.append(
                        f"pass out quick on $wan_if inet proto tcp from ($wan_if) to {peer_target} port {_fmt_pf_set(vpn_tcp)} user root flags any keep state"
                    )
        lines.append("")

        utun_set = _fmt_pf_set(UTUN_IFACES)
        lines.append("# --- Inner Tunnel Egress Policy (utun0..utun15) ---")
        if is_hotel:
            inner_bogon = [
                "0.0.0.0/8",
                "10.0.0.0/8",
                "!10.64.0.1",
                "100.64.0.0/10",
                "!100.64.0.0/26",
                "127.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "224.0.0.0/4",
                "240.0.0.0/4",
                "255.255.255.255/32",
            ]
            for ds in dns_servers:
                neg = f"!{ds}"
                if neg not in inner_bogon:
                    inner_bogon.append(neg)
            lines.extend(
                [
                    "# Block RFC1918/CGNAT peer-to-peer lateral probing & SSRF inside utun (except Mullvad 10.64.0.1 & DNS)",
                    "table <shriek_inner_bogon> const { " + ", ".join(inner_bogon) + " }",
                    f"block return out log quick on {utun_set} inet from any to <shriek_inner_bogon>",
                ]
            )
        if is_mullvad:
            lines.extend(
                [
                    "# Allow Mullvad Post-Quantum (ML-KEM + McEliece) PSK handshake to internal tunnel gateway",
                    f"pass out quick on {utun_set} inet proto tcp from any to 10.64.0.1 port 1337 flags any keep state",
                    "",
                ]
            )
        if dns_servers and (pinned_dns_udp or pinned_dns_tcp):
            lines.append("table <shriek_dns> const { " + ", ".join(dns_servers) + " }")
            if pinned_dns_udp:
                lines.append(
                    f"pass out quick on {utun_set} inet proto udp from any to <shriek_dns> port 53 keep state"
                )
            if pinned_dns_tcp:
                lines.append(
                    f"pass out quick on {utun_set} inet proto tcp from any to <shriek_dns> port 53 flags any keep state"
                )
            lines.append("")

        if gen_out_udp:
            lines.extend(
                [
                    f"pass out quick on {utun_set} inet proto udp from any to any port {_fmt_pf_set(gen_out_udp)} keep state",
                    "",
                ]
            )
        if gen_out_tcp:
            lines.extend(
                [
                    f"pass out quick on {utun_set} inet proto tcp from any to any port {_fmt_pf_set(gen_out_tcp)} flags any keep state",
                    "",
                ]
            )
        if allow_icmp_out:
            lines.extend(
                [
                    f"pass out quick on {utun_set} inet proto icmp all icmp-type echoreq keep state",
                    "",
                ]
            )
    else:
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

    if is_mullvad:
        lines.extend(
            [
                "# --- Mullvad talpid-core / pfctl-rs Anchor Slot (Evaluated After Shriek quick Rules) ---",
                'anchor "mullvad"',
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


def render_dhcp_hold_ruleset(
    allow_wifi: bool = False,
    wifi_ifaces: set[str] | None = None,
) -> str:
    """Link-wait hold ruleset: blocks 100% of data traffic while allowing DHCPv4 lease acquisition on physical NICs."""
    blocked = list(DEFAULT_TUNNEL_AND_MESH_IFACES)
    if not allow_wifi:
        for wdev in sorted(wifi_ifaces if wifi_ifaces is not None else discover_wifi_ifaces()):
            if wdev not in blocked:
                blocked.append(wdev)
    return "\n".join(
        [
            "# Shriek LINK-WAIT HOLD — Zero Data Traffic; DHCPv4 Bootstrap Permitted on Physical NICs",
            "set block-policy drop",
            "set skip on lo0",
            "block drop log all",
            "block drop log quick inet6 all",
            f"block drop log quick on {_fmt_pf_set(blocked)} all",
            "pass out quick inet proto udp from any port 68 to any port 67 keep state",
            "pass in quick inet proto udp from any port 67 to any port 68 keep state",
            "",
        ]
    )


def render_captive_portal_ruleset(iface: str) -> str:
    """Short-lived captive-portal login ruleset: DHCP + DNS + HTTP/HTTPS outbound only, zero inbound."""
    iface = validate_iface(iface)
    blocked = _fmt_pf_set([c for c in DEFAULT_TUNNEL_AND_MESH_IFACES if c != iface])
    return "\n".join(
        [
            "# ============================================================================",
            f"# Shriek TIME-BOXED CAPTIVE PORTAL AUTH WINDOW on {iface}",
            "# Automatically expires and snaps back to enforced PF policy.",
            "# ============================================================================",
            f'wan_if = "{iface}"',
            "set block-policy drop",
            "set state-policy if-bound",
            "set skip on lo0",
            "scrub in all no-df random-id fragment reassemble",
            "block drop log all",
            "block return out log on $wan_if all",
            "block drop log quick inet6 all",
            f"block drop log quick on {blocked} all",
            "block drop in log quick on $wan_if inet proto icmp all",
            "pass out quick on $wan_if inet proto udp from any port 68 to any port 67 keep state",
            "pass in quick on $wan_if inet proto udp from any port 67 to any port 68 keep state",
            "antispoof log quick for $wan_if",
            "block drop quick on $wan_if inet from any to { 224.0.0.0/4, 255.255.255.255/32 }",
            "pass out quick on $wan_if inet proto udp from ($wan_if) to any port 53 keep state",
            "pass out quick on $wan_if inet proto tcp from ($wan_if) to any port { 53, 80, 443, 8080, 8443, 8880, 8843 } flags S/SA keep state",
            "",
        ]
    )


def _strip_nonloopback_ipv6_addrs(
    ifconfig_output: str | None = None,
    *,
    dry_run: bool = False,
) -> list[str]:
    """Remove link-local/global inet6 addresses from physical/mesh NICs when IPv6 is disallowed."""
    raw = ifconfig_output
    if raw is None:
        proc = subprocess.run(["/sbin/ifconfig", "-a"], capture_output=True, text=True, check=False)
        raw = proc.stdout if proc.returncode == 0 else ""

    removed: list[str] = []
    cur_if: str | None = None
    for line in raw.splitlines():
        if line and not line[0].isspace() and ":" in line:
            cur_if = line.split(":", 1)[0].strip()
            continue
        if not cur_if or cur_if == "lo0" or cur_if.startswith("utun"):
            continue
        s = line.strip()
        if s.startswith("inet6 "):
            toks = s.split()
            if len(toks) >= 2:
                addr = toks[1].split("%", 1)[0]
                if dry_run:
                    removed.append(f"{cur_if}:{addr}")
                    continue
                rc = subprocess.run(
                    ["/sbin/ifconfig", cur_if, "inet6", addr, "delete"],
                    capture_output=True,
                    check=False,
                ).returncode
                if rc == 0:
                    removed.append(f"{cur_if}:{addr}")
    return removed


def _parse_ifconfig_flags(ifconfig_output: str) -> dict[str, set[str]]:
    """Parse `ifconfig -a` interface header lines into `{ifname: {FLAG, ...}}`."""
    flags_by_if: dict[str, set[str]] = {}
    for line in ifconfig_output.splitlines():
        if not line or line[0].isspace():
            continue
        m = IF_FLAGS_RE.match(line)
        if m:
            ifname = m.group(1)
            raw_flags = m.group(2).strip()
            flags_by_if[ifname] = {f.strip() for f in raw_flags.split(",") if f.strip()} if raw_flags else set()
    return flags_by_if


def _inspect_sc_preferences(prefs_path: Path = SC_PREFS_PLIST) -> dict[str, Any] | None:
    """Read-only inspection of `preferences.plist` so steady-state `ensure` makes zero `SCPreferences` writes."""
    try:
        pl = plistlib.loads(prefs_path.read_bytes())
    except (OSError, plistlib.InvalidFileException, ValueError, TypeError):
        return None
    if not isinstance(pl, dict):
        return None
    current_set = str(pl.get("CurrentSet") or "")
    set_id = current_set.rsplit("/", 1)[-1] if current_set else ""
    sets_map = pl.get("Sets") or {}
    active_set = sets_map.get(set_id) if isinstance(sets_map, dict) and set_id else None
    if not isinstance(active_set, dict):
        return None
    svc_links = ((active_set.get("Network") or {}).get("Service") or {})
    net_services = pl.get("NetworkServices") or {}
    if not isinstance(svc_links, dict) or not isinstance(net_services, dict):
        return None

    has_thunderbolt_bridge = False
    services_needing_v6off: list[str] = []
    for svc_id in svc_links:
        svc_obj = net_services.get(svc_id)
        if not isinstance(svc_obj, dict):
            continue
        iface_obj = svc_obj.get("Interface") or {}
        if isinstance(iface_obj, dict) and iface_obj.get("HiddenConfiguration") is True:
            continue
        name = str(
            svc_obj.get("UserDefinedName")
            or (iface_obj.get("UserDefinedName") if isinstance(iface_obj, dict) else "")
            or ""
        ).strip()
        if not name:
            continue
        if name == "Thunderbolt Bridge" or (
            isinstance(iface_obj, dict) and iface_obj.get("DeviceName") == "bridge0"
        ):
            has_thunderbolt_bridge = True
            continue
        ip6_obj = svc_obj.get("IPv6") or {}
        v6_off = isinstance(ip6_obj, dict) and (
            ip6_obj.get("__INACTIVE__") is True or ip6_obj.get("ConfigMethod") == "Off"
        )
        if not v6_off:
            services_needing_v6off.append(name)

    return {
        "has_thunderbolt_bridge": has_thunderbolt_bridge,
        "services_needing_v6off": sorted(set(services_needing_v6off)),
    }


def apply_kernel_hardening(
    *,
    allow_ipv6: bool = False,
    allow_awdl: bool = False,
    active_wan_iface: str | None = None,
    iface_mode: str = "auto-wired",
) -> list[str]:
    """Read-before-write idempotent kernel/interface hardening (zero `SCPreferences` churn when steady)."""
    actions: list[str] = []
    sysctl_bin = shutil.which("sysctl") or "/usr/sbin/sysctl"
    ns_bin = shutil.which("networksetup") or "/usr/sbin/networksetup"

    target_sysctls: list[tuple[str, str]] = list(HOSTILE_NET_SYSCTLS)
    if not allow_ipv6:
        target_sysctls.extend(
            [
                ("net.inet6.ip6.redirect", "0"),
                ("net.inet6.ip6.forwarding", "0"),
            ]
        )

    cur_sysctls: dict[str, str] = {}
    read_proc = subprocess.run(
        [sysctl_bin] + [oid for oid, _ in target_sysctls],
        capture_output=True,
        text=True,
        check=False,
    )
    for ln in read_proc.stdout.splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            cur_sysctls[k.strip()] = v.strip()

    for oid, val in target_sysctls:
        if cur_sysctls.get(oid) != val:
            w_proc = subprocess.run(
                [sysctl_bin, "-w", f"{oid}={val}"], capture_output=True, check=False
            )
            if w_proc.returncode == 0:
                actions.append(f"sysctl:{oid}={val}")

    if_proc = subprocess.run(["/sbin/ifconfig", "-a"], capture_output=True, text=True, check=False)
    ifconfig_raw = if_proc.stdout if if_proc.returncode == 0 else ""
    if_flags = _parse_ifconfig_flags(ifconfig_raw)

    def _down_if_up(ifname: str) -> None:
        if "UP" in if_flags.get(ifname, set()):
            rc = subprocess.run(
                ["/sbin/ifconfig", ifname, "down"], capture_output=True, check=False
            ).returncode
            if rc == 0:
                actions.append(f"ifconfig_down:{ifname}")

    # Down then destroy dynamic bridge0 cloner if present; down legacy gif0/stf0 & internal anpi0/anpi1 if UP
    if "bridge0" != active_wan_iface and "bridge0" in if_flags:
        _down_if_up("bridge0")
        rc_b = subprocess.run(
            ["/sbin/ifconfig", "bridge0", "destroy"], capture_output=True, check=False
        ).returncode
        if rc_b == 0:
            actions.append("ifconfig_destroy:bridge0")

    for tunnel_if in ("gif0", "stf0", "anpi0", "anpi1"):
        if tunnel_if != active_wan_iface:
            _down_if_up(tunnel_if)

    sc_state = _inspect_sc_preferences()
    if sc_state is not None:
        need_bridge_remove = bool(sc_state["has_thunderbolt_bridge"])
        candidate_v6_svcs = list(sc_state["services_needing_v6off"])
    else:
        need_bridge_remove = False
        candidate_v6_svcs = []
        svcs_proc = subprocess.run(
            [ns_bin, "-listallnetworkservices"], capture_output=True, text=True, check=False
        )
        if svcs_proc.returncode == 0:
            for ln in svcs_proc.stdout.splitlines()[1:]:
                svc = ln.strip().lstrip("*").strip()
                if svc == "Thunderbolt Bridge":
                    need_bridge_remove = True
                elif svc:
                    candidate_v6_svcs.append(svc)

    if need_bridge_remove:
        subprocess.run(
            [ns_bin, "-setnetworkserviceenabled", "Thunderbolt Bridge", "off"],
            capture_output=True,
            check=False,
        )
        rc_rm = subprocess.run(
            [ns_bin, "-removenetworkservice", "Thunderbolt Bridge"],
            capture_output=True,
            check=False,
        ).returncode
        if rc_rm == 0:
            actions.append("remove_service:Thunderbolt Bridge")

    # Keep only Thunderbolt Bridge member ports (en1, en2) administratively down; never down en3..en9
    # so USB-C / USB4 Ethernet adapters enumerating on any port can detect carrier and DHCP cleanly.
    for tb_if in ("en1", "en2"):
        if tb_if != active_wan_iface:
            _down_if_up(tb_if)

    # Only force Wi-Fi enX down in strict wired-only mode ('auto-wired'); in 'auto' mode leave Wi-Fi ready for fallback
    if active_wan_iface and iface_mode == "auto-wired":
        other_up_en = [
            ifn
            for ifn, fl in if_flags.items()
            if ifn.startswith("en") and ifn != active_wan_iface and "UP" in fl
        ]
        if other_up_en:
            wifi_devs = discover_wifi_ifaces()
            if active_wan_iface not in wifi_devs:
                for wdev in wifi_devs:
                    _down_if_up(wdev)

    if not allow_ipv6:
        for svc in candidate_v6_svcs:
            info_proc = subprocess.run(
                [ns_bin, "-getinfo", svc], capture_output=True, text=True, check=False
            )
            if info_proc.returncode == 0 and "IPv6: Off" in info_proc.stdout:
                continue
            rc_v6 = subprocess.run(
                [ns_bin, "-setv6off", svc], capture_output=True, check=False
            ).returncode
            if rc_v6 == 0:
                actions.append(f"setv6off:{svc}")
        for stripped_addr in _strip_nonloopback_ipv6_addrs(ifconfig_raw):
            actions.append(f"strip_inet6:{stripped_addr}")

    if not allow_awdl:
        for mesh_if in ("awdl0", "llw0", "ap1"):
            _down_if_up(mesh_if)

    return actions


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


def open_captive_portal_window(seconds: int = 90) -> dict[str, Any]:
    """Open a self-expiring captive-portal login window (max 300s), then auto-relock + flush states."""
    _require_root()
    if not (15 <= seconds <= 300):
        raise ValueError("Captive portal window must be between 15 and 300 seconds")

    iface = detect_default_route_iface(prefer_wired=True, allow_wifi=True)
    if not iface:
        wifi_set = sorted(discover_wifi_ifaces())
        iface = wifi_set[0] if wifi_set else "en0"

    ruleset = render_captive_portal_ruleset(iface)
    ok, err = syntax_check_pf(ruleset)
    if not ok:
        raise ValueError(f"Captive PF syntax check failed:\n{err}")

    apply_kernel_hardening(allow_ipv6=False, allow_awdl=False, iface_mode="auto")
    CAPTIVE_CONF_FILE.write_text(ruleset, encoding="utf-8")
    os.chmod(CAPTIVE_CONF_FILE, 0o600)
    until_epoch = time.time() + seconds
    token = f"{until_epoch:.0f}"
    CAPTIVE_UNTIL_FILE.write_text(f"{token}\n", encoding="utf-8")

    load_proc = subprocess.run(
        ["/sbin/pfctl", "-f", str(CAPTIVE_CONF_FILE)],
        capture_output=True,
        text=True,
        check=False,
    )
    if load_proc.returncode != 0:
        CAPTIVE_UNTIL_FILE.unlink(missing_ok=True)
        raise RuntimeError(f"pfctl -f captive failed: {load_proc.stderr.strip()}")
    subprocess.run(["/sbin/pfctl", "-e"], capture_output=True, check=False)

    relock_bin = str(INSTALLED_BIN_PATH if INSTALLED_BIN_PATH.is_file() else Path(__file__).resolve())
    relock_cmd = (
        f"sleep {int(seconds)} && "
        f'if [ -f {CAPTIVE_UNTIL_FILE} ] && [ "$(cat {CAPTIVE_UNTIL_FILE} 2>/dev/null)" = "{token}" ]; then '
        f"rm -f {CAPTIVE_UNTIL_FILE} {CAPTIVE_CONF_FILE}; "
        f"/usr/bin/python3 {relock_bin} ensure >/dev/null 2>&1; "
        f"/sbin/pfctl -F states >/dev/null 2>&1; "
        f"fi"
    )
    proc = subprocess.Popen(
        ["/bin/sh", "-c", relock_cmd],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    return {
        "status": "CAPTIVE_WINDOW_OPEN",
        "iface": iface,
        "expires_in_seconds": seconds,
        "relock_pid": proc.pid,
    }


def apply_ruleset(
    ruleset_text: str,
    policy_meta: dict[str, Any],
    confirm_within: int = 60,
    flush_states: bool = False,
) -> dict[str, Any]:
    _require_root()
    was_disabled = DISABLED_SENTINEL_FILE.is_file()
    DISABLED_SENTINEL_FILE.unlink(missing_ok=True)
    CAPTIVE_UNTIL_FILE.unlink(missing_ok=True)
    CAPTIVE_CONF_FILE.unlink(missing_ok=True)
    ok, err = syntax_check_pf(ruleset_text)
    if not ok:
        raise ValueError(f"PF syntax check failed; refusing to load:\n{err}")

    apply_kernel_hardening(
        allow_ipv6=bool(policy_meta.get("allow_ipv6", False)),
        allow_awdl=bool(policy_meta.get("allow_awdl", False)),
        active_wan_iface=policy_meta.get("resolved_iface"),
        iface_mode=str(policy_meta.get("iface_mode", "auto-wired")),
    )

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

    if was_disabled and confirm_within <= 0 and LAUNCHD_PLIST_PATH.is_file():
        subprocess.run(
            ["/bin/launchctl", "bootstrap", "system", str(LAUNCHD_PLIST_PATH)],
            capture_output=True,
            check=False,
        )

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
    """Idempotent LaunchDaemon entrypoint: re-anchors PF immediately if physical `enX` changed or PF drifted."""
    _require_root()
    if DISABLED_SENTINEL_FILE.is_file():
        return {"status": "DISABLED_BY_OPERATOR"}
    if not ETC_SHRIEK_PF_STATE.is_file():
        return {"status": "NO_POLICY_FILE"}

    if CAPTIVE_UNTIL_FILE.is_file():
        try:
            until_ts = float(CAPTIVE_UNTIL_FILE.read_text(encoding="utf-8").strip())
            if time.time() < until_ts:
                return {
                    "status": "CAPTIVE_WINDOW_ACTIVE",
                    "remaining_seconds": int(until_ts - time.time()),
                }
        except (OSError, ValueError):
            pass
        CAPTIVE_UNTIL_FILE.unlink(missing_ok=True)
        CAPTIVE_CONF_FILE.unlink(missing_ok=True)

    meta = json.loads(ETC_SHRIEK_PF_STATE.read_text(encoding="utf-8"))
    iface_cfg = meta.get("iface_mode", "auto")
    iface = resolve_iface_mode(iface_cfg)
    hardening_actions = apply_kernel_hardening(
        allow_ipv6=bool(meta.get("allow_ipv6", False)),
        allow_awdl=bool(meta.get("allow_awdl", False)),
        active_wan_iface=iface,
        iface_mode=iface_cfg,
    )
    if not iface and iface_cfg == "auto":
        # Pre-arm Wi-Fi en0 across ALL profiles when unplugged so joining an AP gets DHCP cleanly
        wifi_devs = sorted(discover_wifi_ifaces())
        iface = wifi_devs[0] if wifi_devs else "en0"
    if not iface:
        # Wired-only mode with cable unplugged: block all data traffic while permitting DHCPv4 bootstrap on hotplug
        hold_txt = render_dhcp_hold_ruleset(allow_wifi=False)
        ETC_SHRIEK_PF_CONF.write_text(hold_txt, encoding="utf-8")
        subprocess.run(["/sbin/pfctl", "-f", str(ETC_SHRIEK_PF_CONF)], capture_output=True, check=False)
        subprocess.run(["/sbin/pfctl", "-e"], capture_output=True, check=False)
        return {"status": "NO_ROUTE_DHCP_HOLD", "iface_mode": iface_cfg}

    dhcp_check = inspect_dhcp_anomalies(iface)
    if dhcp_check["anomalies"]:
        print(
            f"[!] DHCP ANOMALY ON {iface} ({dhcp_check['dhcp_server']}): {dhcp_check['anomalies']} — "
            "neutralized by Shriek if-bound PF radix rules",
            file=sys.stderr,
        )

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
        profile=meta.get("profile", "direct"),
        vpn_peers=meta.get("vpn_peers", []),
        vpn_udp_ports=meta.get("vpn_udp_ports"),
        vpn_tcp_ports=meta.get("vpn_tcp_ports"),
        relay_country=meta.get("relay_country", ""),
    )
    expected_sha256 = hashlib.sha256(ruleset.encode("utf-8")).hexdigest()
    disk_sha256 = (
        hashlib.sha256(ETC_SHRIEK_PF_CONF.read_bytes()).hexdigest()
        if ETC_SHRIEK_PF_CONF.is_file()
        else ""
    )

    info = subprocess.run(["/sbin/pfctl", "-s", "info"], capture_output=True, text=True, check=False).stdout
    rules = subprocess.run(["/sbin/pfctl", "-s", "rules"], capture_output=True, text=True, check=False).stdout
    if "Status: Enabled" in info and f"on {iface} " in rules and disk_sha256 == expected_sha256:
        out: dict[str, Any] = {
            "status": "ALREADY_ENFORCED",
            "iface": iface,
            "profile": meta.get("profile", "direct"),
        }
        if hardening_actions:
            out["hardening_actions"] = hardening_actions
        return out

    meta["resolved_iface"] = iface
    return apply_ruleset(ruleset, meta, confirm_within=0, flush_states=False)


def install_launchdaemon() -> dict[str, Any]:
    """Install a root:wheel-owned LaunchDaemon (`org.shriek.pfwall`) with hotplug `WatchPaths`."""
    _require_root()
    DISABLED_SENTINEL_FILE.unlink(missing_ok=True)
    INSTALLED_BIN_PATH.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(Path(__file__).resolve(), INSTALLED_BIN_PATH)
    os.chown(INSTALLED_BIN_PATH, 0, 0)
    os.chmod(INSTALLED_BIN_PATH, 0o755)

    daemon_log = Path("/var/log/shriek-pfwall.log")
    try:
        if daemon_log.is_file() and daemon_log.stat().st_size > 131_072:
            tail_lines = daemon_log.read_text(encoding="utf-8", errors="replace").splitlines()[-40:]
            daemon_log.write_text("\n".join(tail_lines) + "\n", encoding="utf-8")
    except OSError:
        pass

    watch_paths = [
        "/Library/Preferences/SystemConfiguration",
        "/private/var/run/resolv.conf",
    ]
    if Path("/Library/Caches/mullvad-vpn").exists():
        watch_paths.append("/Library/Caches/mullvad-vpn")
    watch_xml = "\n".join(f"        <string>{p}</string>" for p in watch_paths)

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
        <string>--quiet-steady</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>WatchPaths</key>
    <array>
{watch_xml}
    </array>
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
        "watch_paths": watch_paths,
    }


def _sync_mullvad_worst_case_settings(*, enable_daita: bool = False, enable_multihop: bool = False) -> list[str]:
    """Harden `mullvad-daemon` via `/usr/local/bin/mullvad` CLI if installed."""
    mullvad_bin = shutil.which("mullvad") or "/usr/local/bin/mullvad"
    if not Path(mullvad_bin).is_file():
        return ["mullvad CLI not found; skipped daemon sync"]

    applied: list[str] = []
    cmds: list[list[str]] = [
        [mullvad_bin, "lan", "set", "block"],
        [mullvad_bin, "lockdown-mode", "set", "on"],
        [mullvad_bin, "auto-connect", "set", "on"],
        [mullvad_bin, "tunnel", "set", "ipv6", "off"],
        [mullvad_bin, "tunnel", "set", "quantum-resistant", "on"],
        [mullvad_bin, "anti-censorship", "set", "mode", "auto"],
        [mullvad_bin, "relay", "set", "ip-version", "ipv4"],
        [
            mullvad_bin,
            "dns",
            "set",
            "default",
            "--block-ads",
            "--block-trackers",
            "--block-malware",
        ],
    ]
    if enable_daita:
        cmds.append([mullvad_bin, "tunnel", "set", "daita", "on"])
    if enable_multihop:
        cmds.append([mullvad_bin, "relay", "set", "multihop", "on"])
    cmds.append([mullvad_bin, "connect"])

    for cmd in cmds:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0, check=False)
        if proc.returncode == 0:
            applied.append(" ".join(cmd[1:]))
    return applied


def activate_hotel_lockdown(
    *,
    relay_country: str = "",
    out_tcp: list[int] | None = None,
    out_udp: list[int] | None = None,
    dns_servers: list[str] | None = None,
    enable_daita: bool = False,
    enable_multihop: bool = False,
    keep_bluetooth: bool = False,
    enable_wifi_radio: bool = True,
) -> dict[str, Any]:
    """Atomically engage the Worst-Case Hotel switch BEFORE powering on the Wi-Fi radio."""
    _require_root()
    ns_bin = shutil.which("networksetup") or "/usr/sbin/networksetup"

    # 1. Harden Wi-Fi IPv6, WPAD/PAC proxy auto-discovery, sleep dark-wake, and Bluetooth proximity
    for ns_cmd in (
        [ns_bin, "-setv6off", "Wi-Fi"],
        [ns_bin, "-setproxyautodiscovery", "Wi-Fi", "off"],
        [ns_bin, "-setautoproxystate", "Wi-Fi", "off"],
    ):
        subprocess.run(ns_cmd, capture_output=True, check=False)

    subprocess.run(
        [
            "/usr/bin/pmset",
            "-a",
            "tcpkeepalive",
            "0",
            "womp",
            "0",
            "powernap",
            "0",
            "proximitywake",
            "0",
        ],
        capture_output=True,
        check=False,
    )
    if not keep_bluetooth:
        subprocess.run(
            [
                "/usr/bin/defaults",
                "write",
                "/Library/Preferences/com.apple.Bluetooth",
                "ControllerPowerState",
                "-int",
                "0",
            ],
            capture_output=True,
            check=False,
        )
        subprocess.run(["/usr/bin/killall", "-HUP", "bluetoothd"], capture_output=True, check=False)

    apply_kernel_hardening(allow_ipv6=False, allow_awdl=False, iface_mode="auto")

    # 2. Sync Mullvad daemon to lockdown + IPv4 + PQ + anti-censorship=auto + DNS content blockers
    mullvad_synced = _sync_mullvad_worst_case_settings(
        enable_daita=enable_daita,
        enable_multihop=enable_multihop,
    )

    # 3. Resolve physical uplink (wired enX ALWAYS wins if plugged in; otherwise pre-arm en0 before radio up)
    wifi_devs = sorted(discover_wifi_ifaces())
    wifi_dev = wifi_devs[0] if wifi_devs else "en0"
    iface = detect_default_route_iface(prefer_wired=True, allow_wifi=True) or wifi_dev

    eff_out_tcp = sorted(set(out_tcp if out_tcp is not None else [53, 443]))
    eff_out_udp = sorted(set(out_udp if out_udp is not None else [53, 123]))
    eff_dns = list(dns_servers if dns_servers is not None else ["10.64.0.1", "100.64.0.0/26"])

    ruleset = render_pf_ruleset(
        iface=iface,
        out_tcp=eff_out_tcp,
        out_udp=eff_out_udp,
        in_tcp=[],
        in_udp=[],
        dns_servers=eff_dns,
        allow_dhcp=True,
        allow_icmp_out=False,
        allow_ipv6=False,
        allow_utun=False,
        allow_awdl=False,
        profile="hotel",
        relay_country=relay_country,
    )
    if enable_daita and relay_country:
        # Ensure DAITA entry hops are included when exit country lacks native DAITA servers
        daita_tables = load_mullvad_relay_tables(
            relay_country=relay_country,
            include_daita_entries=True,
        )
        if daita_tables["wg_peers"]:
            ruleset = render_pf_ruleset(
                iface=iface,
                out_tcp=eff_out_tcp,
                out_udp=eff_out_udp,
                in_tcp=[],
                in_udp=[],
                dns_servers=eff_dns,
                allow_dhcp=True,
                allow_icmp_out=False,
                allow_ipv6=False,
                allow_utun=False,
                allow_awdl=False,
                profile="hotel",
                vpn_peers=None,
                relay_country="",
            )
    meta = {
        "iface_mode": "auto",
        "resolved_iface": iface,
        "profile": "hotel",
        "relay_country": relay_country,
        "vpn_peers": [],
        "vpn_udp_ports": None,
        "vpn_tcp_ports": None,
        "out_tcp": eff_out_tcp,
        "out_udp": eff_out_udp,
        "in_tcp": [],
        "in_udp": [],
        "dns_servers": eff_dns,
        "allow_dhcp": True,
        "allow_icmp_out": False,
        "allow_ipv6": False,
        "allow_utun": False,
        "allow_awdl": False,
    }
    apply_res = apply_ruleset(ruleset, meta, confirm_within=0, flush_states=True)
    daemon_res = install_launchdaemon()

    # 4. Power on Wi-Fi radio ONLY after the kernel PF wall is live and locked
    if enable_wifi_radio:
        subprocess.run([ns_bin, "-setairportpower", wifi_dev, "on"], capture_output=True, check=False)

    return {
        "status": "HOTEL_WORST_CASE_ARMED",
        "iface": iface,
        "prefer_wired": True,
        "wifi_radio_enabled": enable_wifi_radio,
        "bluetooth_disabled": not keep_bluetooth,
        "relay_country": relay_country or "ALL_MULLVAD_RELAYS",
        "inner_out_tcp": eff_out_tcp,
        "inner_out_udp": eff_out_udp,
        "mullvad_cli_synced": mullvad_synced,
        "ruleset_sha256": apply_res["ruleset_sha256"],
        "daemon": daemon_res["status"],
    }


def deactivate_hotel_lockdown(
    *,
    forget_ssid: str = "",
    restore_bluetooth: bool = False,
    out_tcp: list[int] | None = None,
    out_udp: list[int] | None = None,
    dns_servers: list[str] | None = None,
) -> dict[str, Any]:
    """Power off Wi-Fi radio, purge optional hotel SSID, flush states, and return strictly to `auto-wired`."""
    _require_root()
    ns_bin = shutil.which("networksetup") or "/usr/sbin/networksetup"
    wifi_devs = sorted(discover_wifi_ifaces())
    wifi_dev = wifi_devs[0] if wifi_devs else "en0"

    if forget_ssid.strip():
        subprocess.run(
            [ns_bin, "-removepreferredwirelessnetwork", wifi_dev, forget_ssid.strip()],
            capture_output=True,
            check=False,
        )
    subprocess.run([ns_bin, "-setairportpower", wifi_dev, "off"], capture_output=True, check=False)
    apply_kernel_hardening(allow_ipv6=False, allow_awdl=False, iface_mode="auto-wired")

    if restore_bluetooth:
        subprocess.run(
            [
                "/usr/bin/defaults",
                "write",
                "/Library/Preferences/com.apple.Bluetooth",
                "ControllerPowerState",
                "-int",
                "1",
            ],
            capture_output=True,
            check=False,
        )
        subprocess.run(["/usr/bin/killall", "-HUP", "bluetoothd"], capture_output=True, check=False)

    eff_out_tcp = sorted(set(out_tcp if out_tcp is not None else [22, 53, 443]))
    eff_out_udp = sorted(set(out_udp if out_udp is not None else [53, 123]))
    eff_dns = list(dns_servers if dns_servers is not None else ["10.64.0.1", "100.64.0.0/26"])

    wired_iface = resolve_iface_mode("auto-wired")
    meta = {
        "iface_mode": "auto-wired",
        "resolved_iface": wired_iface or "NONE_DHCP_HOLD",
        "profile": "mullvad",
        "relay_country": "",
        "vpn_peers": [],
        "vpn_udp_ports": None,
        "vpn_tcp_ports": None,
        "out_tcp": eff_out_tcp,
        "out_udp": eff_out_udp,
        "in_tcp": [],
        "in_udp": [],
        "dns_servers": eff_dns,
        "allow_dhcp": True,
        "allow_icmp_out": False,
        "allow_ipv6": False,
        "allow_utun": False,
        "allow_awdl": False,
    }
    if wired_iface:
        ruleset = render_pf_ruleset(
            iface=wired_iface,
            out_tcp=eff_out_tcp,
            out_udp=eff_out_udp,
            in_tcp=[],
            in_udp=[],
            dns_servers=eff_dns,
            allow_dhcp=True,
            profile="mullvad",
        )
        apply_res = apply_ruleset(ruleset, meta, confirm_within=0, flush_states=True)
        mode_state = "WIRED_MULLVAD_RESTORED"
        sha = apply_res["ruleset_sha256"]
    else:
        # Unplugged: write wired-only policy & hold in DHCP-only link wait until Ethernet is plugged in
        CAPTIVE_UNTIL_FILE.unlink(missing_ok=True)
        CAPTIVE_CONF_FILE.unlink(missing_ok=True)
        hold_txt = render_dhcp_hold_ruleset(allow_wifi=False)
        sha = hashlib.sha256(hold_txt.encode("utf-8")).hexdigest()
        ETC_SHRIEK_PF_CONF.write_text(hold_txt, encoding="utf-8")
        os.chmod(ETC_SHRIEK_PF_CONF, 0o600)
        ETC_PF_CONF.write_text(hold_txt, encoding="utf-8")
        os.chmod(ETC_PF_CONF, 0o644)
        policy_record = {
            "schema": SCHEMA_VERSION,
            "applied_utc": utc_now_iso(),
            "ruleset_sha256": sha,
            **meta,
        }
        ETC_SHRIEK_PF_STATE.write_text(
            json.dumps(policy_record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        os.chmod(ETC_SHRIEK_PF_STATE, 0o600)
        subprocess.run(["/sbin/pfctl", "-f", str(ETC_SHRIEK_PF_CONF)], capture_output=True, check=False)
        subprocess.run(["/sbin/pfctl", "-e"], capture_output=True, check=False)
        subprocess.run(["/sbin/pfctl", "-F", "states"], capture_output=True, check=False)
        mode_state = "DHCP_HOLD_AWAITING_WIRED_ETHERNET"

    daemon_res = install_launchdaemon()
    return {
        "status": mode_state,
        "wired_iface": wired_iface,
        "wifi_radio": "OFF",
        "forgot_ssid": forget_ssid.strip() or None,
        "ruleset_sha256": sha,
        "daemon": daemon_res["status"],
    }


def get_status() -> dict[str, Any]:
    iface = detect_default_route_iface()
    wifi_ifaces = sorted(discover_wifi_ifaces())
    pfctl = shutil.which("pfctl") or "/sbin/pfctl"
    info_proc = subprocess.run([pfctl, "-s", "info"], capture_output=True, text=True, check=False)
    rules_proc = subprocess.run([pfctl, "-s", "rules"], capture_output=True, text=True, check=False)
    dhcp_report = inspect_dhcp_anomalies(iface) if iface else None
    saved_policy: Any = None
    if ETC_SHRIEK_PF_STATE.exists():
        try:
            saved_policy = json.loads(ETC_SHRIEK_PF_STATE.read_text(encoding="utf-8"))
        except PermissionError:
            saved_policy = "PERMISSION_DENIED_RUN_WITH_SUDO"
    return {
        "utc_iso": utc_now_iso(),
        "detected_physical_uplink": iface,
        "wifi_ifaces": wifi_ifaces,
        "dhcp_inspection": dhcp_report,
        "deadman_armed": DEADMAN_PID_FILE.is_file(),
        "disabled_by_operator": DISABLED_SENTINEL_FILE.is_file(),
        "captive_window_active": CAPTIVE_UNTIL_FILE.is_file(),
        "saved_policy": saved_policy,
        "pf_info_head": "\n".join(info_proc.stdout.splitlines()[:8]),
        "active_rules": rules_proc.stdout.strip(),
        "pf_permission_note": info_proc.stderr.strip() if info_proc.returncode != 0 else None,
    }


def _add_policy_flags(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--iface",
        default="auto",
        help=(
            "Physical uplink mode: 'auto' (default: prefer any wired Ethernet enX, fall back to Wi-Fi en0), "
            "'auto-wired' (strict wired Ethernet enX only, never Wi-Fi), or explicit enX"
        ),
    )
    sub.add_argument(
        "--profile",
        choices=["direct", "wireguard", "mullvad", "hostile-wifi", "hotel"],
        default="direct",
        help=(
            "Firewall profile: 'direct' (WAN egress whitelist), "
            "'wireguard' (clean zero-daemon kill-switch pinned to your own GCP/AWS exit --vpn-peers), "
            "'mullvad' (legacy Mullvad kill-switch), "
            "'hostile-wifi' (zero-LAN public WLAN isolation), or "
            "'hotel' (Worst-Case Hotel switch)"
        ),
    )
    sub.add_argument(
        "--relay-country",
        default="",
        help="Hotel profile: optional comma-separated Mullvad country/city codes (e.g. 'au' or 'au,sg') to restrict WAN radix tables",
    )
    sub.add_argument(
        "--vpn-peers",
        default="",
        help="WireGuard/Mullvad profile: comma-separated exit endpoint IPv4s/CIDRs to pin physical WAN to (required for 'wireguard')",
    )
    sub.add_argument(
        "--vpn-udp-ports",
        default="",
        help="WireGuard/Mullvad profile: comma-separated outer UDP ports on physical WAN (default: 443,51820 for wireguard)",
    )
    sub.add_argument(
        "--vpn-tcp-ports",
        default="",
        help="WireGuard/Mullvad profile: comma-separated outer TCP ports on physical WAN (default: none when --vpn-peers is set)",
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
        help="Optional comma-separated DNS resolver IPv4s to pin port 53 to (e.g. '9.9.9.9,1.1.1.1' or tunnel resolver)",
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
        help="Do not hard-block utun0..utun15 interfaces in 'direct' profile (blocked by default)",
    )
    sub.add_argument(
        "--allow-awdl",
        action="store_true",
        help="Do not hard-block Apple Wireless Direct Link awdl0/llw0/ap1 (blocked by default)",
    )


def _resolve_policy_from_args(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    iface = resolve_iface_mode(args.iface)
    if not iface and args.iface == "auto":
        # Allow pre-arming Wi-Fi en0 across ALL profiles BEFORE associating to an AP
        wifi_devs = sorted(discover_wifi_ifaces())
        iface = wifi_devs[0] if wifi_devs else "en0"
    if not iface:
        raise RuntimeError(
            f"Could not detect an active physical uplink for --iface={args.iface!r}; "
            "plug in wired Ethernet (any USB-C/Thunderbolt port) or use --iface auto"
        )
    out_tcp = parse_port_list(args.out_tcp)
    out_udp = parse_port_list(args.out_udp)
    in_tcp = parse_port_list(args.in_tcp)
    in_udp = parse_port_list(args.in_udp)
    dns_servers = parse_ip_list(args.dns_servers)
    vpn_peers = parse_ip_list(args.vpn_peers)
    vpn_udp_ports = parse_port_list(args.vpn_udp_ports) if args.vpn_udp_ports.strip() else None
    vpn_tcp_ports = parse_port_list(args.vpn_tcp_ports) if args.vpn_tcp_ports.strip() else None
    relay_country = (getattr(args, "relay_country", "") or "").strip()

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
        profile=args.profile,
        vpn_peers=vpn_peers,
        vpn_udp_ports=vpn_udp_ports,
        vpn_tcp_ports=vpn_tcp_ports,
        relay_country=relay_country,
    )
    meta = {
        "iface_mode": args.iface,
        "resolved_iface": iface,
        "profile": args.profile,
        "relay_country": relay_country,
        "vpn_peers": vpn_peers,
        "vpn_udp_ports": vpn_udp_ports,
        "vpn_tcp_ports": vpn_tcp_ports,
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

    p_cap = subs.add_parser(
        "captive-window",
        aliases=["hotel-captive"],
        help="Open a temporary self-expiring captive-portal login window (default 90s), then auto-relock",
    )
    p_cap.add_argument("--seconds", type=int, default=90, help="Auto-relock timeout in seconds (15..300)")

    p_hon = subs.add_parser(
        "hotel-on",
        help="Engage Worst-Case Hotel switch (radix-pinned Mullvad WAN, zero-LAN, anti-MITM sysctls, BT/WPAD/IPv6 off) BEFORE Wi-Fi up",
    )
    p_hon.add_argument(
        "--relay-country",
        default="",
        help="Optional comma-separated Mullvad country/city codes (e.g. 'au' or 'au,sg') to restrict outer WAN radix tables",
    )
    p_hon.add_argument(
        "--out-tcp",
        default="53,443",
        help="Inner tunnel TCP ports allowed in hotel mode (default: '53,443'; pass '22,53,443' if SSH needed)",
    )
    p_hon.add_argument(
        "--out-udp",
        default="53,123",
        help="Inner tunnel UDP ports allowed in hotel mode (default: '53,123')",
    )
    p_hon.add_argument(
        "--dns-servers",
        default="10.64.0.1,100.64.0.0/26",
        help="Inner tunnel pinned DNS servers (default: '10.64.0.1,100.64.0.0/26')",
    )
    p_hon.add_argument("--daita", action="store_true", help="Also enable Mullvad DAITA anti-traffic-analysis padding")
    p_hon.add_argument("--multihop", action="store_true", help="Also enable Mullvad multihop WireGuard routing")
    p_hon.add_argument("--keep-bluetooth", action="store_true", help="Do not power off Bluetooth controller")
    p_hon.add_argument("--no-wifi-power", action="store_true", help="Keep en0 Wi-Fi radio powered off (for untrusted hotel wired jacks)")

    p_hoff = subs.add_parser(
        "hotel-off",
        help="Disengage hotel switch: power off en0 Wi-Fi, flush PF states, and return strictly to wired-only auto-wired mode",
    )
    p_hoff.add_argument("--forget-ssid", default="", help="Optional hotel Wi-Fi SSID to delete from preferred networks")
    p_hoff.add_argument("--restore-bluetooth", action="store_true", help="Re-enable Bluetooth controller")
    p_hoff.add_argument("--out-tcp", default="22,53,443", help="Inner tunnel TCP ports for normal wired mode (default: '22,53,443')")
    p_hoff.add_argument("--out-udp", default="53,123", help="Inner tunnel UDP ports for normal wired mode (default: '53,123')")
    p_hoff.add_argument("--dns-servers", default="10.64.0.1,100.64.0.0/26", help="Inner tunnel DNS servers (default: '10.64.0.1,100.64.0.0/26')")

    subs.add_parser("confirm", help="Disarm the 60s deadman rollback timer after verifying connectivity")
    p_ens = subs.add_parser("ensure", help="Boot/LaunchDaemon idempotent enforcement check")
    p_ens.add_argument(
        "--quiet-steady",
        action="store_true",
        help="Suppress stdout when status is ALREADY_ENFORCED with zero hardening drift",
    )
    subs.add_parser("install-daemon", help="Install root:wheel LaunchDaemon (/Library/LaunchDaemons/org.shriek.pfwall.plist)")
    subs.add_parser("panic-lock", help="Total non-loopback network cutoff (blocks 100%% of in/out traffic)")
    subs.add_parser("down", help="Emergency disable PF (`pfctl -d`), pause org.shriek.pfwall, and restore backup /etc/pf.conf")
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

        if args.cmd in ("captive-window", "hotel-captive"):
            res = open_captive_portal_window(seconds=args.seconds)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "hotel-on":
            res = activate_hotel_lockdown(
                relay_country=args.relay_country,
                out_tcp=parse_port_list(args.out_tcp),
                out_udp=parse_port_list(args.out_udp),
                dns_servers=parse_ip_list(args.dns_servers),
                enable_daita=args.daita,
                enable_multihop=args.multihop,
                keep_bluetooth=args.keep_bluetooth,
                enable_wifi_radio=not args.no_wifi_power,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "hotel-off":
            res = deactivate_hotel_lockdown(
                forget_ssid=args.forget_ssid,
                restore_bluetooth=args.restore_bluetooth,
                out_tcp=parse_port_list(args.out_tcp),
                out_udp=parse_port_list(args.out_udp),
                dns_servers=parse_ip_list(args.dns_servers),
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "confirm":
            _require_root()
            disarmed = _disarm_deadman()
            print(json.dumps({"status": "CONFIRMED", "deadman_was_armed": disarmed}))
            return 0

        if args.cmd == "ensure":
            res = ensure_boot_policy()
            if not (
                args.quiet_steady
                and res.get("status") == "ALREADY_ENFORCED"
                and not res.get("hardening_actions")
            ):
                res_log = {"ts": utc_now_iso(), **res} if args.quiet_steady else res
                print(json.dumps(res_log, sort_keys=True))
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
            DISABLED_SENTINEL_FILE.write_text(f"{utc_now_iso()}\n", encoding="utf-8")
            subprocess.run(
                ["/bin/launchctl", "bootout", "system/org.shriek.pfwall"],
                capture_output=True,
                check=False,
            )
            if BACKUP_PF_CONF.exists():
                shutil.copy2(BACKUP_PF_CONF, ETC_PF_CONF)
            subprocess.run(["/sbin/pfctl", "-d"], capture_output=True, check=False)
            print(json.dumps({"status": "PF_DISABLED", "daemon_paused": True}))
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
