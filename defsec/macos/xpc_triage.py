#!/usr/bin/env python3
"""xpc_triage.py — Audited macOS 26 Tahoe XPC service disabler, VPN-orphan purger & host cleaner.

Separates XPC signal from noise using `services_catalog.json` (verified against all 887
LaunchDaemons and LaunchAgents of macOS 26.7.2 Build 25G332 on Apple Silicon M3):
  - Hard-blocks disabling any `never_disable` boot, crypto, Touch ID (`biometrickitd`),
    WindowServer, APFS/DiskArbitration, or `mDNSResponder` DNS-stub service.
  - Quarantines & removes legacy `.hermes`-linked root LaunchDaemons (`com.estate.pfwall`,
    `com.estate.zai-refresh`) and corrupted `/etc/pf.*` files.
  - Identifies & purges orphaned NetworkExtension `SystemExtensions` left behind after app
    deletion (`ProtonVPN WireGuard`, `ProtonVPN Transparent-Proxy`, `Tailscale`), which
    spawn persistent `utun*` interfaces and IPv6 link-local default routes.
  - Disables 3rd-party background bloat + 7 categorized groups of nonessential Apple XPC
    services (~220 labels across `system` and `gui/<uid>`), with sealed backup & rollback.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import plistlib
import pwd
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from defsec.macos.pfwall import (
    apply_kernel_hardening,
    detect_default_route_iface,
    ensure_boot_policy,
    install_launchdaemon,
    syntax_check_pf,
)
from defsec.seal import seal_tree, write_json_with_sidecar

CATALOG_PATH = Path(__file__).resolve().parent / "services_catalog.json"
DISABLED_LINE_RE = re.compile(r'"([^"]+)"\s*=>\s*(disabled|enabled|true|false)')


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_catalog(path: Path = CATALOG_PATH) -> dict[str, Any]:
    catalog = json.loads(path.read_text(encoding="utf-8"))
    validate_catalog(catalog)
    return catalog


def validate_catalog(catalog: dict[str, Any]) -> None:
    """Enforce hard safety invariant: zero overlap between `never_disable` and any disable list."""
    protected = set(catalog["never_disable"]["labels"])
    if not protected:
        raise RuntimeError("Catalog safety rail 'never_disable' cannot be empty")

    overlaps: list[str] = []
    tp = catalog.get("third_party_gui_labels", {})
    for bucket, labels in tp.items():
        for lbl in labels:
            if lbl in protected:
                overlaps.append(f"third_party.{bucket}:{lbl}")

    for gname, gspec in catalog.get("apple_groups", {}).items():
        for dom in ("system", "gui"):
            for lbl in gspec.get(dom, []):
                if lbl in protected:
                    overlaps.append(f"apple_groups.{gname}.{dom}:{lbl}")

    if overlaps:
        raise RuntimeError(
            f"Catalog safety violation — protected core labels appear in disable lists: {overlaps}"
        )


def resolve_target_uid(explicit_uid: int | None = None) -> int:
    if explicit_uid is not None:
        return explicit_uid
    sudo_uid = os.environ.get("SUDO_UID")
    if sudo_uid and sudo_uid.isdigit() and int(sudo_uid) > 0:
        return int(sudo_uid)
    try:
        console_uid = Path("/dev/console").stat().st_uid
        if console_uid > 0:
            return console_uid
    except OSError:
        pass
    uid = os.getuid() if hasattr(os, "getuid") else 501
    return uid if uid > 0 else 501


def resolve_target_home(target_uid: int) -> Path:
    try:
        return Path(pwd.getpwuid(target_uid).pw_dir)
    except KeyError:
        return Path.home()


def _run(cmd: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


def parse_launchctl_disabled(output: str) -> dict[str, bool]:
    """Return `{label: is_disabled_bool}` from `launchctl print-disabled` output."""
    state: dict[str, bool] = {}
    for m in DISABLED_LINE_RE.finditer(output):
        label, raw_val = m.group(1), m.group(2)
        state[label] = raw_val in ("disabled", "true")
    return state


def get_sip_enabled() -> bool | None:
    rc, out, _ = _run(["/usr/bin/csrutil", "status"])
    if rc != 0 and not out:
        return None
    if "enabled" in out.lower():
        return True
    if "disabled" in out.lower():
        return False
    return None


def list_active_sysexts() -> list[dict[str, str]]:
    rc, out, _ = _run(["/usr/bin/systemextensionsctl", "list"])
    if rc != 0 and not out:
        return []
    exts: list[dict[str, str]] = []
    for line in out.splitlines():
        if "[" in line and "]" in line and not line.startswith("enabled") and not line.startswith("---"):
            parts = line.split("\t")
            if len(parts) >= 4:
                exts.append(
                    {
                        "team_id": parts[2].strip(),
                        "bundle_and_version": parts[3].strip(),
                        "raw": line.strip(),
                    }
                )
    return exts


def audit_host(uid: int | None = None) -> dict[str, Any]:
    catalog = load_catalog()
    target_uid = resolve_target_uid(uid)

    _, sys_dis_out, _ = _run(["/bin/launchctl", "print-disabled", "system"])
    _, gui_dis_out, _ = _run(["/bin/launchctl", "print-disabled", f"gui/{target_uid}"])
    sys_disabled = parse_launchctl_disabled(sys_dis_out)
    gui_disabled = parse_launchctl_disabled(gui_dis_out)

    _, iflist_out, _ = _run(["/sbin/ifconfig", "-l"])
    ifaces = iflist_out.split() if iflist_out else []
    utun_ifaces = [i for i in ifaces if i.startswith("utun")]
    mesh_ifaces = [i for i in ifaces if i in ("awdl0", "llw0", "ap1", "gif0", "stf0")]

    pf_conf_path = Path("/etc/pf.conf")
    pf_conf_valid = False
    pf_conf_note = "missing"
    if pf_conf_path.is_file():
        try:
            pf_conf_valid, pf_conf_note = syntax_check_pf(
                pf_conf_path.read_text(encoding="utf-8", errors="replace")
            )
        except OSError as exc:
            pf_conf_note = str(exc)

    contam = catalog["contamination_and_orphans"]
    target_home = resolve_target_home(target_uid)
    present_contam_files = [
        p for p in contam["files_to_quarantine_and_remove"] if Path(p).exists()
    ]
    present_user_agents: list[dict[str, str]] = []
    for uaspec in contam.get("user_launch_agents", []):
        ua_path = target_home / uaspec["rel_plist"]
        try:
            if ua_path.exists():
                present_user_agents.append(
                    {
                        "label": uaspec["label"],
                        "rel_plist": uaspec["rel_plist"],
                        "reason": uaspec["reason"],
                    }
                )
        except OSError:
            continue

    dangling_symlinks = [
        p
        for p in contam["orphaned_paths_and_symlinks"]
        if os.path.islink(p) and not os.path.exists(p)
    ]
    present_orphan_dirs = [
        p
        for p in contam["orphaned_paths_and_symlinks"]
        if not os.path.islink(p) and Path(p).exists()
    ]

    active_sysexts = list_active_sysexts()
    orphan_ext_hits: list[dict[str, str]] = []
    for spec in contam["orphaned_system_extensions"]:
        for live_ext in active_sysexts:
            if spec["bundle_id"] in live_ext["bundle_and_version"]:
                orphan_ext_hits.append({**spec, "live_state": live_ext["raw"]})

    tp_spec = catalog["third_party_gui_labels"]
    tp_all = tp_spec["always_disable"] + tp_spec["optional_proton_drive"]
    tp_enabled = [lbl for lbl in tp_all if gui_disabled.get(lbl) is False]

    group_summary: dict[str, dict[str, int]] = {}
    total_apple_targets = 0
    total_apple_already_disabled = 0
    for gname, gspec in catalog["apple_groups"].items():
        sys_lbls = gspec.get("system", [])
        gui_lbls = gspec.get("gui", [])
        n_total = len(sys_lbls) + len(gui_lbls)
        n_dis = sum(1 for l in sys_lbls if sys_disabled.get(l) is True) + sum(
            1 for l in gui_lbls if gui_disabled.get(l) is True
        )
        total_apple_targets += n_total
        total_apple_already_disabled += n_dis
        group_summary[gname] = {
            "total": n_total,
            "disabled": n_dis,
            "active_or_default": n_total - n_dis,
        }

    return {
        "schema": "shriek.defsec.macos.xpc-audit.v1",
        "audited_utc": utc_now_iso(),
        "target_uid": target_uid,
        "sip_enabled": get_sip_enabled(),
        "network": {
            "default_route_iface": detect_default_route_iface(),
            "active_utun_ifaces": utun_ifaces,
            "active_mesh_ifaces": mesh_ifaces,
            "etc_pf_conf_syntax_valid": pf_conf_valid,
            "etc_pf_conf_detail": pf_conf_note[:200],
        },
        "contamination_findings": {
            "legacy_hermes_and_pf_files_present": present_contam_files,
            "user_launch_agents_present": present_user_agents,
            "orphaned_network_extensions_active": orphan_ext_hits,
            "dangling_usr_local_bin_symlinks": dangling_symlinks,
            "orphaned_support_dirs": present_orphan_dirs,
        },
        "third_party_gui_enabled": tp_enabled,
        "apple_xpc_groups": group_summary,
        "apple_xpc_totals": {
            "catalog_protected_never_disable": len(catalog["never_disable"]["labels"]),
            "catalog_disable_targets": total_apple_targets,
            "already_disabled": total_apple_already_disabled,
            "remaining_to_disable": total_apple_targets - total_apple_already_disabled,
        },
    }


def _require_root() -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        raise PermissionError("Root privileges required (re-run with sudo).")


def create_rollback_backup(backup_dir: Path, uid: int) -> dict[str, Any]:
    backup_dir.mkdir(parents=True, exist_ok=True)
    launchd_db = Path("/var/db/com.apple.xpc.launchd")
    if launchd_db.is_dir():
        dst_db = backup_dir / "launchd_disabled_db"
        dst_db.mkdir(parents=True, exist_ok=True)
        for plist in launchd_db.glob("*.plist"):
            try:
                shutil.copy2(plist, dst_db / plist.name)
            except OSError:
                continue

    etc_pf_dst = backup_dir / "etc_pf"
    etc_pf_dst.mkdir(parents=True, exist_ok=True)
    for pf_file in Path("/etc").glob("pf*"):
        if pf_file.is_file():
            try:
                shutil.copy2(pf_file, etc_pf_dst / pf_file.name)
            except OSError:
                continue

    _, sys_dis, _ = _run(["/bin/launchctl", "print-disabled", "system"])
    _, gui_dis, _ = _run(["/bin/launchctl", "print-disabled", f"gui/{uid}"])
    _, pmset_out, _ = _run(["/usr/bin/pmset", "-g"])
    _, sysext_out, _ = _run(["/usr/bin/systemextensionsctl", "list"])
    (backup_dir / "print-disabled-system.txt").write_text(sys_dis + "\n", encoding="utf-8")
    (backup_dir / f"print-disabled-gui-{uid}.txt").write_text(gui_dis + "\n", encoding="utf-8")
    (backup_dir / "pmset-before.txt").write_text(pmset_out + "\n", encoding="utf-8")
    (backup_dir / "systemextensions-before.txt").write_text(sysext_out + "\n", encoding="utf-8")

    manifest = seal_tree(backup_dir, label="macos-pre-hardening-backup")
    seal_path = write_json_with_sidecar(backup_dir / "backup-seal.json", manifest)
    return {
        "backup_dir": str(backup_dir),
        "file_count": manifest["file_count"],
        "manifest_sha256": manifest["manifest_sha256"],
        "seal_sha256": seal_path,
    }


def _disable_label(domain: str, label: str, protected: set[str]) -> tuple[bool, str]:
    if label in protected:
        return False, "SKIPPED_PROTECTED"
    rc, _, err = _run(["/bin/launchctl", "disable", f"{domain}/{label}"])
    if rc == 0:
        # Best-effort immediate stop if currently loaded
        _run(["/bin/launchctl", "bootout", f"{domain}/{label}"])
        return True, "DISABLED"
    return False, err or f"rc={rc}"


CLEAN_BASELINE_PF_CONF = (
    "# Clean standalone baseline PF configuration (zero vendor bypass anchors)\n"
    "set skip on lo0\n"
    'set fingerprints "/etc/pf.os"\n'
    "scrub in all no-df random-id fragment reassemble\n"
)


def _restore_or_write_clean_etc_pf_conf() -> str:
    etc_pf = Path("/etc/pf.conf")
    if etc_pf.is_file():
        ok, _ = syntax_check_pf(etc_pf.read_text(encoding="utf-8", errors="replace"))
        if ok:
            return "already_valid"
    for cand in sorted(Path("/etc").glob("pf.conf.backup-*")):
        try:
            txt = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        ok, _ = syntax_check_pf(txt)
        if ok:
            shutil.copy2(cand, etc_pf)
            return f"restored_from_{cand.name}"
    ok, detail = syntax_check_pf(CLEAN_BASELINE_PF_CONF)
    if not ok:
        raise RuntimeError(f"Baseline pf.conf failed syntax check: {detail}")
    etc_pf.write_text(CLEAN_BASELINE_PF_CONF, encoding="utf-8")
    os.chmod(etc_pf, 0o644)
    return "wrote_clean_standalone_pf_conf"


def purge_hermes_and_reset_pf(
    backup_dir: Path,
    uid: int | None = None,
    remove_hermes_dir: bool = True,
) -> dict[str, Any]:
    """Stop, disable, SHA-256-quarantine, and remove all `.hermes` / `com.estate.*` persistence and repair `/etc/pf.conf`."""
    _require_root()
    catalog = load_catalog()
    contam = catalog["contamination_and_orphans"]
    target_uid = resolve_target_uid(uid)
    target_home = resolve_target_home(target_uid)

    quar_dir = backup_dir / "quarantine_hermes"
    quar_dir.mkdir(parents=True, exist_ok=True)

    etc_pf = Path("/etc/pf.conf")
    if etc_pf.is_file():
        shutil.copy2(etc_pf, quar_dir / "etc__pf.conf.corrupted")

    hermes_dir = target_home / ".hermes"
    hermes_scripts = hermes_dir / "scripts"
    if hermes_scripts.is_dir():
        dst_scripts = quar_dir / "USER__dot_hermes__scripts"
        if dst_scripts.exists():
            shutil.rmtree(dst_scripts)
        shutil.copytree(hermes_scripts, dst_scripts, symlinks=True)

    unloaded: list[str] = []
    for dspec in contam["launchd_daemons"]:
        lbl = dspec["label"]
        plist_p = Path(dspec["plist"])
        _run(["/bin/launchctl", "bootout", f"system/{lbl}"])
        if plist_p.exists():
            _run(["/bin/launchctl", "unload", "-w", str(plist_p)])
        _run(["/bin/launchctl", "disable", f"system/{lbl}"])
        unloaded.append(f"system/{lbl}")

    quarantined_files: list[str] = []
    for raw_p in contam["files_to_quarantine_and_remove"]:
        p = Path(raw_p)
        if p.is_file() or p.is_symlink():
            safe_name = raw_p.lstrip("/").replace("/", "__")
            shutil.copy2(p, quar_dir / safe_name, follow_symlinks=False)
            p.unlink(missing_ok=True)
            quarantined_files.append(raw_p)

    for uaspec in contam.get("user_launch_agents", []):
        lbl = uaspec["label"]
        ua_p = target_home / uaspec["rel_plist"]
        _run(["/bin/launchctl", "bootout", f"gui/{target_uid}/{lbl}"])
        _run(["/bin/launchctl", "disable", f"gui/{target_uid}/{lbl}"])
        _run(["/bin/launchctl", "disable", f"user/{target_uid}/{lbl}"])
        unloaded.append(f"gui/{target_uid}/{lbl}")
        if ua_p.is_file() or ua_p.is_symlink():
            safe_name = "USER__" + uaspec["rel_plist"].replace("/", "__")
            shutil.copy2(ua_p, quar_dir / safe_name, follow_symlinks=False)
            ua_p.unlink(missing_ok=True)
            quarantined_files.append(f"~/{uaspec['rel_plist']}")

    hermes_dir_removed = False
    if remove_hermes_dir and hermes_dir.exists():
        _run(["/usr/bin/pkill", "-9", "-f", str(hermes_dir)])
        shutil.rmtree(hermes_dir)
        hermes_dir_removed = True

    _run(["/sbin/pfctl", "-t", "zai", "-T", "kill"])
    _run(["/sbin/pfctl", "-t", "zcode", "-T", "kill"])
    _run(["/sbin/pfctl", "-F", "all"])
    _run(["/sbin/pfctl", "-d"])

    pf_repair_action = _restore_or_write_clean_etc_pf_conf()
    pf_valid, _ = syntax_check_pf(etc_pf.read_text(encoding="utf-8", errors="replace"))

    manifest = seal_tree(quar_dir, label="quarantined-hermes-and-corrupted-pf")
    seal_sidecar = write_json_with_sidecar(quar_dir / "hermes-quarantine-seal.json", manifest)

    return {
        "status": "HERMES_PURGED_AND_PF_CONF_REPAIRED",
        "unloaded_and_disabled": unloaded,
        "quarantined_and_removed_files": quarantined_files,
        "dot_hermes_directory_removed": hermes_dir_removed,
        "etc_pf_conf_action": pf_repair_action,
        "etc_pf_conf_syntax_valid": pf_valid,
        "quarantine_dir": str(quar_dir),
        "quarantine_manifest_sha256": manifest["manifest_sha256"],
        "quarantine_seal_sidecar": seal_sidecar,
    }


RAPPORT_SILENCE_DICT = (
    "{ ipEnabled = 0; clServerEnabled = 0; clClientEnabled = 0; clBLEClient = 0; "
    "btPipeEnabled = 0; clHomeKit = 0; clMaxConnectionCount = 0; idsEnabled = 0; "
    "siriEnabled = 0; mcEnabled = 0; hidEnabled = 0; touchEnabled = 0; "
    "rdServerEnabled = 0; rdClientEnabled = 0; rdPairingServer = 0; rdBLEServer = 0; "
    "rdBLEClient = 0; rdNearbyActionV2 = 0; rdNoInfra = 1; rdNoUSB = 1; }"
)


def silence_rapportd_listeners(target_uid: int) -> None:
    """Disable rapportd wildcard TCP/BLE servers via CFPreferences (persists with SIP enabled)."""
    try:
        uname = pwd.getpwuid(target_uid).pw_name
    except KeyError:
        return
    prefix = ["/usr/bin/sudo", "-u", uname]
    _run(prefix + ["/usr/bin/defaults", "write", "com.apple.rapport", RAPPORT_SILENCE_DICT])
    _run(prefix + ["/usr/bin/defaults", "-currentHost", "write", "com.apple.controlcenter", "AirplayRecieverEnabled", "-bool", "false"])
    _run(prefix + ["/usr/bin/defaults", "write", "com.apple.coreservices.useractivityd", "ActivityAdvertisingAllowed", "-bool", "false"])
    _run(prefix + ["/usr/bin/defaults", "write", "com.apple.coreservices.useractivityd", "ActivityReceivingAllowed", "-bool", "false"])
    _run(["/usr/bin/notifyutil", "-p", "com.apple.rapport.prefsChanged"])


def apply_live_pass(
    backup_dir: Path,
    uid: int | None = None,
    keep_icloud: bool = False,
    keep_proton_drive: bool = False,
    radios_off: bool = False,
) -> dict[str, Any]:
    """Phase 1 (SIP-ON): Backup, quarantine `.hermes` root artifacts, disable 3rd-party bloat, harden pmset/ALF/AWDL."""
    _require_root()
    catalog = load_catalog()
    protected = set(catalog["never_disable"]["labels"])
    target_uid = resolve_target_uid(uid)

    backup_info = create_rollback_backup(backup_dir, target_uid)

    # 1. Quarantine and unload legacy root daemons & files + repair /etc/pf.conf
    contam = catalog["contamination_and_orphans"]
    hermes_res = purge_hermes_and_reset_pf(backup_dir=backup_dir, uid=target_uid, remove_hermes_dir=True)
    unloaded_daemons = hermes_res["unloaded_and_disabled"]
    quarantined_files = hermes_res["quarantined_and_removed_files"]
    quar_dir = backup_dir / "quarantine"
    quar_dir.mkdir(parents=True, exist_ok=True)

    # 2. Remove broken dangling symlinks in /usr/local/bin (only if target is missing!)
    removed_dangling_links: list[str] = []
    for raw_link in contam["orphaned_paths_and_symlinks"]:
        if os.path.islink(raw_link) and not os.path.exists(raw_link):
            Path(raw_link).unlink(missing_ok=True)
            removed_dangling_links.append(raw_link)

    # 3. Disable 3rd-party background LaunchAgents
    tp_labels = list(catalog["third_party_gui_labels"]["always_disable"])
    if not keep_proton_drive:
        tp_labels.extend(catalog["third_party_gui_labels"]["optional_proton_drive"])

    tp_disabled: list[str] = []
    for lbl in tp_labels:
        ok, _ = _disable_label(f"gui/{target_uid}", lbl, protected)
        _disable_label(f"user/{target_uid}", lbl, protected)
        if ok:
            tp_disabled.append(lbl)

    # 4. Attempt Apple groups that may succeed under SIP-ON, queue SIP-blocked ones for Phase 2
    apple_succeeded = 0
    apple_sip_blocked = 0
    for gname, gspec in catalog["apple_groups"].items():
        if keep_icloud and gname == "icloud_ids_tunnels":
            continue
        for lbl in gspec.get("system", []):
            ok, reason = _disable_label("system", lbl, protected)
            if ok:
                apple_succeeded += 1
            elif "150" in reason or "System Integrity Protection" in reason or "not permitted" in reason.lower():
                apple_sip_blocked += 1
        for lbl in gspec.get("gui", []):
            ok, reason = _disable_label(f"gui/{target_uid}", lbl, protected)
            if ok:
                apple_succeeded += 1
            elif "150" in reason or "System Integrity Protection" in reason or "not permitted" in reason.lower():
                apple_sip_blocked += 1

    # 5. Power, sleep-wake, Bonjour multicast, AWDL, ALF stealth, and SIP-safe rapportd listener shutdown
    _run(["/usr/bin/pmset", "-a", "powernap", "0", "tcpkeepalive", "0", "womp", "0", "proximitywake", "0", "ttyskeepawake", "0"])
    _run(["/usr/bin/defaults", "write", "/Library/Preferences/com.apple.mDNSResponder.plist", "NoMulticastAdvertisements", "-bool", "YES"])
    _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setglobalstate", "on"])
    _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setstealthmode", "on"])
    _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setallowsigned", "off"])
    _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--setallowsignedapp", "off"])
    _run(["/sbin/ifconfig", "awdl0", "down"])
    _run(["/sbin/ifconfig", "llw0", "down"])
    silence_rapportd_listeners(target_uid)

    wifi_powered_off = False
    if radios_off:
        def_iface = detect_default_route_iface()
        if def_iface and def_iface != "en0":
            _run(["/usr/sbin/networksetup", "-setairportpower", "en0", "off"])
            wifi_powered_off = True

    seal_manifest = seal_tree(quar_dir, label="quarantined-legacy-artifacts")
    write_json_with_sidecar(quar_dir / "quarantine-seal.json", seal_manifest)

    return {
        "status": "LIVE_PASS_COMPLETE",
        "backup": backup_info,
        "unloaded_legacy_daemons": unloaded_daemons,
        "quarantined_and_removed_files": quarantined_files,
        "removed_dangling_symlinks": removed_dangling_links,
        "third_party_disabled_count": len(tp_disabled),
        "apple_disabled_under_sip_on": apple_succeeded,
        "apple_queued_for_sip_pass": apple_sip_blocked,
        "wifi_powered_off": wifi_powered_off,
    }


def apply_sip_pass(
    uid: int | None = None,
    keep_icloud: bool = False,
    reset_sysexts: bool = True,
) -> dict[str, Any]:
    """Phase 2 (run while SIP is temporarily off): purge orphaned ProtonVPN/Tailscale SystemExtensions + disable all ~220 nonessential Apple XPC services."""
    _require_root()
    sip_on = get_sip_enabled()
    if sip_on is True:
        raise RuntimeError(
            "SIP is currently ENABLED. To run Phase 2 (`apply-sip-pass`), boot to Recovery "
            "(hold Power button -> Options -> Terminal -> `csrutil disable`), boot macOS, "
            "run this command once, then IMMEDIATELY boot Recovery and run `csrutil enable`."
        )

    catalog = load_catalog()
    protected = set(catalog["never_disable"]["labels"])
    target_uid = resolve_target_uid(uid)

    sysext_result = "SKIPPED"
    if reset_sysexts:
        # Reset purges orphaned ProtonVPN WireGuard, ProtonVPN Transparent-Proxy, and Tailscale extensions
        rc, out, err = _run(["/usr/bin/systemextensionsctl", "reset"], timeout=15.0)
        sysext_result = f"rc={rc} {out or err}".strip()
        tailscale_dir = Path("/Library/Tailscale")
        if tailscale_dir.is_dir():
            shutil.rmtree(tailscale_dir, ignore_errors=True)

    disabled_system = 0
    disabled_gui = 0
    errors: list[str] = []

    for gname, gspec in catalog["apple_groups"].items():
        if keep_icloud and gname == "icloud_ids_tunnels":
            continue
        for lbl in gspec.get("system", []):
            ok, reason = _disable_label("system", lbl, protected)
            if ok:
                disabled_system += 1
            else:
                errors.append(f"system/{lbl}: {reason}")
        for lbl in gspec.get("gui", []):
            # Write override to both user/<uid> and gui/<uid> so persistent disabled.<uid>.plist records it even if GUI isn't loaded
            ok_u, reason_u = _disable_label(f"user/{target_uid}", lbl, protected)
            ok_g, _ = _disable_label(f"gui/{target_uid}", lbl, protected)
            if ok_u or ok_g:
                disabled_gui += 1
            else:
                errors.append(f"user/{target_uid}/{lbl}: {reason_u}")

    return {
        "status": "SIP_PASS_COMPLETE",
        "target_uid": target_uid,
        "systemextensions_reset": sysext_result,
        "disabled_system_daemons": disabled_system,
        "disabled_user_agents": disabled_gui,
        "error_count": len(errors),
        "errors_sample": errors[:20],
        "CRITICAL_NEXT_STEP": "IMMEDIATELY reboot into macOS Recovery and run `csrutil enable` before starting any forensic work!",
    }


def rollback_from_backup(backup_dir: Path) -> dict[str, Any]:
    _require_root()
    src_db = backup_dir / "launchd_disabled_db"
    restored_plists: list[str] = []
    if src_db.is_dir():
        dst_db = Path("/var/db/com.apple.xpc.launchd")
        for p in src_db.glob("*.plist"):
            shutil.copy2(p, dst_db / p.name)
            restored_plists.append(p.name)

    etc_pf_src = backup_dir / "etc_pf" / "pf.conf.backup-2026-10-18-0521"
    if not etc_pf_src.is_file():
        etc_pf_src = backup_dir / "etc_pf" / "pf.conf"
    restored_pf = False
    if etc_pf_src.is_file():
        shutil.copy2(etc_pf_src, Path("/etc/pf.conf"))
        restored_pf = True

    return {
        "status": "ROLLED_BACK",
        "restored_launchd_plists": restored_plists,
        "restored_etc_pf_conf": restored_pf,
        "note": "Reboot to reload restored /var/db/com.apple.xpc.launchd/disabled*.plist state.",
    }


INCIDENT_WINDOWS = (
    ("oct22_window", "2026-10-21", "2026-10-24"),
    ("oct30_window", "2026-10-29", "2026-11-01"),
    ("nov08_window", "2026-11-08", "2026-11-10"),
)

SUSPICIOUS_CODE_EXTS = (
    ".js",
    ".mjs",
    ".cjs",
    ".sh",
    ".py",
    ".dylib",
    ".so",
    ".node",
    ".asar",
)


def _sha256_short(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _resolve_proton_paths(home: Path, spec: dict[str, Any]) -> list[tuple[str, Path]]:
    resolved: list[tuple[str, Path]] = []
    for rel in spec.get("rel_paths", []):
        resolved.append((f"~/{rel}", home / rel))
    for pattern in spec.get("glob_rel_paths", []):
        for match in sorted(home.glob(pattern)):
            try:
                rel_m = match.relative_to(home).as_posix()
                resolved.append((f"~/{rel_m}", match))
            except ValueError:
                continue
    return resolved


def audit_proton_library(
    uid: int | None = None,
    apps: list[str] | None = None,
    home_override: Path | None = None,
) -> dict[str, Any]:
    """Read-only targeted forensic inspection of Proton user-library state (`vpn`, `mail`, `pass`, `drive`)."""
    catalog = load_catalog()
    proton_map = catalog.get("proton_user_library_map", {})
    target_uid = resolve_target_uid(uid)
    home = home_override if home_override is not None else resolve_target_home(target_uid)

    selected = apps or list(proton_map.keys())
    unknown = [a for a in selected if a not in proton_map]
    if unknown:
        raise ValueError(f"Unknown Proton app selector(s): {unknown}; valid: {sorted(proton_map.keys())}")

    report_apps: dict[str, Any] = {}
    for app_key in selected:
        spec = proton_map[app_key]
        existing_entries: list[dict[str, Any]] = []
        missing_entries: list[str] = []

        for display_rel, full_path in _resolve_proton_paths(home, spec):
            if not full_path.exists() and not full_path.is_symlink():
                missing_entries.append(display_rel)
                continue

            file_count = 0
            total_bytes = 0
            latest_mtime = 0.0
            window_hits: list[dict[str, str]] = []
            code_or_config_artifacts: list[dict[str, Any]] = []

            candidates: list[Path] = [full_path] if full_path.is_file() or full_path.is_symlink() else []
            if full_path.is_dir() and not full_path.is_symlink():
                for root, _, files in os.walk(full_path, followlinks=False):
                    for fn in files:
                        candidates.append(Path(root) / fn)

            for fp in candidates:
                try:
                    st = fp.lstat()
                except OSError:
                    continue
                file_count += 1
                total_bytes += st.st_size
                if st.st_mtime > latest_mtime:
                    latest_mtime = st.st_mtime

                mtime_dt = dt.datetime.fromtimestamp(st.st_mtime, tz=dt.timezone.utc)
                date_str = mtime_dt.strftime("%Y-%m-%d")
                mtime_iso = mtime_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                try:
                    rel_fp = "~/" + fp.relative_to(home).as_posix()
                except ValueError:
                    rel_fp = fp.name

                for win_name, start_d, end_d in INCIDENT_WINDOWS:
                    if start_d <= date_str <= end_d and len(window_hits) < 40:
                        window_hits.append(
                            {"window": win_name, "mtime_utc": mtime_iso, "path": rel_fp}
                        )

                low_name = fp.name.lower()
                is_cache_sw = "/Cache/" in rel_fp or "/Code Cache/" in rel_fp or "/GPUCache/" in rel_fp
                if not is_cache_sw and (
                    low_name.endswith(SUSPICIOUS_CODE_EXTS)
                    or low_name in ("config.json", "preferences", "settings.json")
                ):
                    if len(code_or_config_artifacts) < 40 and fp.is_file() and not fp.is_symlink():
                        try:
                            digest = _sha256_short(fp)
                        except OSError:
                            digest = "unreadable"
                        code_or_config_artifacts.append(
                            {
                                "path": rel_fp,
                                "size": st.st_size,
                                "mtime_utc": mtime_iso,
                                "sha256": digest,
                            }
                        )

            latest_iso = (
                dt.datetime.fromtimestamp(latest_mtime, tz=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                if latest_mtime > 0
                else None
            )
            existing_entries.append(
                {
                    "path": display_rel,
                    "file_count": file_count,
                    "total_bytes": total_bytes,
                    "latest_mtime_utc": latest_iso,
                    "incident_window_hits": window_hits,
                    "code_and_config_files": code_or_config_artifacts,
                }
            )

        report_apps[app_key] = {
            "bundle_id": spec["bundle_id"],
            "team_id": spec["team_id"],
            "note": spec["note"],
            "present_paths": existing_entries,
            "absent_paths_count": len(missing_entries),
        }

    return {
        "schema": "shriek.defsec.macos.proton-library-audit.v1",
        "audited_utc": utc_now_iso(),
        "target_uid": target_uid,
        "apps": report_apps,
    }


def quarantine_proton_library(
    apps: list[str],
    quarantine_dir: Path,
    uid: int | None = None,
    home_override: Path | None = None,
) -> dict[str, Any]:
    """Copy selected Proton user-library artifacts to `quarantine_dir` with a SHA-256 seal before removing live copies."""
    catalog = load_catalog()
    proton_map = catalog.get("proton_user_library_map", {})
    target_uid = resolve_target_uid(uid)
    home = home_override if home_override is not None else resolve_target_home(target_uid)

    if "all" in apps:
        selected = list(proton_map.keys())
    else:
        selected = apps
    unknown = [a for a in selected if a not in proton_map]
    if unknown:
        raise ValueError(f"Unknown Proton app selector(s): {unknown}; valid: {sorted(proton_map.keys())} or 'all'")

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest_root = quarantine_dir / f"proton_library_{ts}"
    dest_root.mkdir(parents=True, exist_ok=True)

    if "drive" in selected and home_override is None:
        protected = set(catalog["never_disable"]["labels"])
        for lbl in catalog["third_party_gui_labels"]["optional_proton_drive"]:
            _disable_label(f"gui/{target_uid}", lbl, protected)
            _disable_label(f"user/{target_uid}", lbl, protected)

    moved_paths: list[str] = []
    skipped_cloudstorage_paths: list[str] = []
    for app_key in selected:
        spec = proton_map[app_key]
        app_dest = dest_root / app_key
        for display_rel, full_path in _resolve_proton_paths(home, spec):
            if not full_path.exists() and not full_path.is_symlink():
                continue
            # Hard safety invariant: NEVER copy, move, or delete FileProvider
            # CloudStorage mounts (user cloud files; deleting locally can sync
            # deletions upstream or touch multi-hundred-GB trees).
            rel_norm = display_rel.lstrip("~/")
            if rel_norm.startswith("Library/CloudStorage/") or "/CloudStorage/" in str(full_path):
                skipped_cloudstorage_paths.append(display_rel)
                continue
            safe_leaf = rel_norm.replace("/", "__")
            target_copy = app_dest / safe_leaf
            app_dest.mkdir(parents=True, exist_ok=True)
            if full_path.is_symlink() or full_path.is_file():
                shutil.copy2(full_path, target_copy, follow_symlinks=False)
                full_path.unlink(missing_ok=True)
            elif full_path.is_dir():
                shutil.copytree(full_path, target_copy, symlinks=True)
                shutil.rmtree(full_path)
            moved_paths.append(display_rel)

    manifest = seal_tree(dest_root, label=f"quarantined-proton-library-{'-'.join(selected)}")
    seal_sidecar = write_json_with_sidecar(dest_root / "proton-quarantine-seal.json", manifest)
    return {
        "status": "PROTON_LIBRARY_QUARANTINED",
        "apps": selected,
        "quarantine_dir": str(dest_root),
        "quarantined_paths": moved_paths,
        "skipped_cloudstorage_paths": skipped_cloudstorage_paths,
        "sealed_file_count": manifest["file_count"],
        "manifest_sha256": manifest["manifest_sha256"],
        "seal_sidecar": seal_sidecar,
    }


ROOT_PENTEST_REMOVAL_PATHS: tuple[str, ...] = (
    "/Library/Filesystems/tuxera_ntfs.fs",
    "/Library/Application Support/Tuxera NTFS",
    "/usr/local/bin/tntfs",
    "/usr/local/sbin/mount_tuxera_ntfs",
    "/usr/local/sbin/newfs_tuxera_ntfs",
    "/Applications/Mounty.app",
    "/usr/local/bin/tailscale",
    "/opt/local",
    "/Library/Frameworks/Python.framework",
    "/Library/Frameworks/PythonT.framework",
    "/Applications/Python 3.14",
    "/Applications/Adobe Acrobat DC",
    "/Library/Application Support/Adobe",
    "/Library/Application Support/regid.1986-12.com.adobe",
    "/Library/Application Support/.excire-foto",
    "/Library/Google/Chrome/NativeMessagingHosts/com.adobe.acrobat.chrome_webcapture.json",
    "/Library/Application Support/Mozilla",
    "/Applications/Canon Utilities",
    "/Library/Application Support/Canon",
    "/Library/Application Support/Microsoft",
    "/Library/Application Support/Wireshark",
    "/etc/paths.d/Wireshark",
    "/etc/manpaths.d/Wireshark",
)

ROOT_BLOAT_PLIST_PREFIXES: tuple[str, ...] = (
    "com.tuxera.",
    "com.adobe.",
    "com.microsoft.",
    "org.wireshark.ChmodBPF",
    "org.macports.",
    "jp.co.canon.",
    "com.canon.",
)

ROOT_PKG_RECEIPTS_TO_FORGET: tuple[str, ...] = (
    "com.tuxera.pkg.Tuxera_NTFS",
    "org.macports.MacPorts",
    "org.wireshark.ChmodBPF.pkg",
    "org.python.Python.PythonFramework-3.14",
    "org.python.Python.PythonApplications-3.14",
    "org.python.Python.PythonUnixTools-3.14",
    "org.python.Python.PythonDocumentation-3.14",
)


def find_python_framework_symlinks(bin_dir: Path) -> list[Path]:
    """Locate Python.org framework symlinks or broken dangling symlinks in `bin_dir` without touching Mullvad."""
    if not bin_dir.is_dir():
        return []
    targets: list[Path] = []
    for entry in sorted(bin_dir.iterdir()):
        if not entry.is_symlink():
            continue
        if entry.name.startswith("mullvad"):
            continue
        try:
            link_dest = os.readlink(entry)
        except OSError:
            continue
        if (
            "Python.framework" in link_dest
            or "PythonT.framework" in link_dest
            or not entry.exists()
        ):
            targets.append(entry)
    return targets


def write_chrome_managed_policy(pref_paths: list[Path] | tuple[Path, ...]) -> list[str]:
    """Enforce `EnableMediaRouter = False` in Chrome plist preferences to silence `*.5353` mDNS sockets."""
    written: list[str] = []
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    for path in pref_paths:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            existing: dict[str, Any] = {}
            if path.is_file():
                try:
                    loaded = plistlib.loads(path.read_bytes())
                    if isinstance(loaded, dict):
                        existing = loaded
                except Exception:
                    existing = {}
            existing["EnableMediaRouter"] = False
            path.write_bytes(plistlib.dumps(existing, fmt=plistlib.FMT_XML))
            os.chmod(path, 0o644)
            if is_root:
                os.chown(path, 0, 0)
            written.append(str(path))
        except OSError:
            continue
    return written


def _strip_world_writable_if_unrestricted(target: Path) -> tuple[bool, str | None]:
    """Strip `o+w` from `target` unless protected by XNU SIP (`SF_RESTRICTED`) or Data Vault."""
    sf_restricted = getattr(stat, "SF_RESTRICTED", 0x00080000)
    try:
        if target.is_symlink() or not target.exists():
            return False, None
        st = target.stat()
        if getattr(st, "st_flags", 0) & sf_restricted:
            return False, f"sip_restricted:{target}"
        if st.st_mode & stat.S_IWOTH:
            os.chmod(target, stat.S_IMODE(st.st_mode) & ~stat.S_IWOTH)
            return True, None
        return False, None
    except OSError as exc:
        return False, f"{target}:{exc.errno or 'oserror'}"


def pentest_remediate_root(
    uid: int | None = None,
    lock_applications_ownership: bool = True,
) -> dict[str, Any]:
    """Execute root-tier attack-surface remediation: SUID purge, MacPorts/Python.org removal, DAC lock, and kernel NIC teardown."""
    _require_root()
    catalog = load_catalog()
    protected = set(catalog["never_disable"]["labels"])
    target_uid = resolve_target_uid(uid)
    try:
        target_user = pwd.getpwuid(target_uid).pw_name
    except KeyError:
        target_user = ""

    # 1. Unload and delete root LaunchDaemons & LaunchAgents belonging to removed bloat
    removed_plists: list[str] = []
    for plist_dir, dom in (
        (Path("/Library/LaunchDaemons"), "system"),
        (Path("/Library/LaunchAgents"), f"gui/{target_uid}"),
    ):
        if not plist_dir.is_dir():
            continue
        for pl in sorted(plist_dir.glob("*.plist")):
            if any(pl.name.startswith(pref) for pref in ROOT_BLOAT_PLIST_PREFIXES):
                lbl = pl.stem
                _run(["/bin/launchctl", "bootout", f"{dom}/{lbl}"])
                _run(["/bin/launchctl", "disable", f"{dom}/{lbl}"])
                try:
                    pl.unlink(missing_ok=True)
                    removed_plists.append(str(pl))
                except OSError:
                    continue

    # 2. Remove Tuxera NTFS (4x SUID-root), MacPorts (/opt/local), Python.org 3.14, and root bloat/world-writable dirs
    removed_paths: list[str] = []
    for raw_p in ROOT_PENTEST_REMOVAL_PATHS:
        p = Path(raw_p)
        try:
            if p.is_symlink() or p.is_file():
                p.unlink(missing_ok=True)
                removed_paths.append(raw_p)
            elif p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
                if not p.exists():
                    removed_paths.append(raw_p)
        except OSError:
            continue

    # 3. Clean Python.org & dangling symlinks in /usr/local/bin while preserving Mullvad CLI symlinks
    removed_usr_local_links: list[str] = []
    for sym in find_python_framework_symlinks(Path("/usr/local/bin")):
        try:
            sym.unlink(missing_ok=True)
            removed_usr_local_links.append(str(sym))
        except OSError:
            continue

    # 4. Forget stale installer receipts
    forgotten_receipts: list[str] = []
    for pkg_id in ROOT_PKG_RECEIPTS_TO_FORGET:
        rc, _, _ = _run(["/usr/sbin/pkgutil", "--forget", pkg_id])
        if rc == 0:
            forgotten_receipts.append(pkg_id)

    # 5. Strip world-writable bits on non-SIP-restricted /Library paths (skipping SF_RESTRICTED AudioSettings vault)
    hardened_modes: list[str] = []
    skipped_sip_modes: list[str] = []
    changed_audio, note_audio = _strip_world_writable_if_unrestricted(
        Path("/Library/Preferences/Audio/Data")
    )
    if changed_audio:
        hardened_modes.append("/Library/Preferences/Audio/Data")
    elif note_audio:
        skipped_sip_modes.append(note_audio)

    lib_app_sup = Path("/Library/Application Support")
    if lib_app_sup.is_dir():
        try:
            children = sorted(lib_app_sup.iterdir())
        except OSError:
            children = []
        for child in children:
            changed_c, note_c = _strip_world_writable_if_unrestricted(child)
            if changed_c:
                hardened_modes.append(str(child))
            elif note_c:
                skipped_sip_modes.append(note_c)

    # 6. Remove unprivileged user from Wireshark `access_bpf` packet-capture group
    bpf_group_removed = False
    if target_user:
        rc_bpf, _, _ = _run(
            ["/usr/sbin/dseditgroup", "-o", "edit", "-d", target_user, "-t", "user", "access_bpf"]
        )
        bpf_group_removed = rc_bpf == 0

    # 7. Enforce Chrome EnableMediaRouter=False to eliminate 14x wildcard *.5353 mDNS listeners
    chrome_policies = write_chrome_managed_policy(
        (
            Path("/Library/Managed Preferences/com.google.Chrome.plist"),
            Path("/Library/Preferences/com.google.Chrome.plist"),
        )
    )

    # 8. Disable Continuity replication & GoogleUpdater labels in user/gui domains
    for extra_lbl in (
        "com.apple.replicatord",
        "com.apple.rapportd",
        "com.google.GoogleUpdater.wake",
        "com.google.keystone.agent",
        "com.google.keystone.xpcservice",
    ):
        _disable_label(f"gui/{target_uid}", extra_lbl, protected)
        _disable_label(f"user/{target_uid}", extra_lbl, protected)

    # 9. Lock /Applications bundle ownership to root:wheel and strip group/other write bits
    locked_apps: list[str] = []
    apps_dir = Path("/Applications")
    if lock_applications_ownership and apps_dir.is_dir():
        for entry in sorted(apps_dir.iterdir()):
            if entry.is_symlink() or entry.name in (
                ".localized",
                ".DS_Store",
                "Safari.app",
                "Utilities",
                "Google Chrome Beta.app",
            ):
                continue
            _run(["/usr/sbin/chown", "-RP", "root:wheel", str(entry)], timeout=60.0)
            _run(["/bin/chmod", "-R", "go-w", str(entry)], timeout=60.0)
            locked_apps.append(entry.name)

    # 10. Down-then-destroy bridge0/gif0/stf0, down idle NICs, kill link-local IPv6, and persist via LaunchDaemon
    wan_iface = detect_default_route_iface()
    apply_kernel_hardening(
        allow_ipv6=False,
        allow_awdl=False,
        active_wan_iface=wan_iface,
    )
    daemon_res = install_launchdaemon()
    boot_res = ensure_boot_policy()

    return {
        "status": "PENTEST_ROOT_REMEDIATION_COMPLETE",
        "target_uid": target_uid,
        "removed_launchd_plists": removed_plists,
        "removed_root_paths": removed_paths,
        "removed_usr_local_symlinks": removed_usr_local_links,
        "forgotten_pkg_receipts": forgotten_receipts,
        "world_writable_stripped": hardened_modes,
        "sip_protected_paths_skipped": skipped_sip_modes,
        "access_bpf_membership_removed": bpf_group_removed,
        "chrome_media_router_disabled_plists": chrome_policies,
        "locked_applications_count": len(locked_apps),
        "locked_applications": locked_apps,
        "active_wan_iface": wan_iface,
        "pfwall_daemon": daemon_res.get("status"),
        "pfwall_boot_policy": boot_res.get("status"),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Shriek macOS 26 Tahoe XPC service triage, ProtonVPN/SystemExtension purger & rollback tool."
    )
    subs = ap.add_subparsers(dest="cmd", required=True)

    p_audit = subs.add_parser("audit", help="Read-only live signal-vs-noise audit of this Mac")
    p_audit.add_argument("--uid", type=int, default=None, help="Target user UID (auto-detected)")

    p_backup = subs.add_parser("backup", help="Create a SHA-256-sealed rollback snapshot")
    p_backup.add_argument("--out-dir", required=True, type=Path, help="External backup directory")
    p_backup.add_argument("--uid", type=int, default=None, help="Target user UID")

    p_live = subs.add_parser(
        "apply-live",
        help="Phase 1 (SIP-ON, sudo): quarantine .hermes daemons, disable 3rd-party bloat, harden pmset/ALF/AWDL",
    )
    p_live.add_argument("--backup-dir", required=True, type=Path, help="Directory to store rollback & quarantine seals")
    p_live.add_argument("--uid", type=int, default=None, help="Target user UID")
    p_live.add_argument("--keep-icloud", action="store_true", help="Do not disable iCloud/IDS services")
    p_live.add_argument("--keep-proton-drive", action="store_true", help="Keep Proton Drive background agents enabled")
    p_live.add_argument("--radios-off", action="store_true", help="Turn off Wi-Fi radio if wired Ethernet carries default route")

    p_sip = subs.add_parser(
        "apply-sip-pass",
        help="Phase 2 (run once during brief `csrutil disable` window): purge orphaned ProtonVPN/Tailscale SystemExtensions + disable ~220 Apple XPC bloat services",
    )
    p_sip.add_argument("--uid", type=int, default=None, help="Target user UID")
    p_sip.add_argument("--keep-icloud", action="store_true", help="Keep iCloud/IDS/FaceTime/iMessage XPC services enabled")
    p_sip.add_argument("--no-sysext-reset", action="store_true", help="Skip `systemextensionsctl reset`")

    p_rb = subs.add_parser("rollback", help="Restore launchd disabled*.plist & /etc/pf.conf from backup")
    p_rb.add_argument("--backup-dir", required=True, type=Path, help="Path to backup directory created by apply-live/backup")

    p_pa = subs.add_parser(
        "proton-audit",
        help="Read-only forensic inspection of Proton user-library artifacts (vpn, mail, pass, drive)",
    )
    p_pa.add_argument("--apps", default="vpn,mail,pass,drive", help="Comma-separated apps: vpn,mail,pass,drive")
    p_pa.add_argument("--uid", type=int, default=None, help="Target user UID")

    p_pq = subs.add_parser(
        "proton-quarantine",
        help="SHA-256-seal and remove selected Proton user-library state (default: vpn only)",
    )
    p_pq.add_argument("--apps", default="vpn", help="Comma-separated apps: vpn,mail,pass,drive or all")
    p_pq.add_argument("--quarantine-dir", required=True, type=Path, help="Destination directory for sealed quarantine copy")
    p_pq.add_argument("--uid", type=int, default=None, help="Target user UID")

    p_ph = subs.add_parser(
        "purge-hermes",
        help="Stop, disable, SHA-256-quarantine, and remove com.estate.*, ai.hermes.gateway, .hermes, and repair /etc/pf.conf",
    )
    p_ph.add_argument("--backup-dir", default=Path("/var/root/shriek-macos-backup"), type=Path)
    p_ph.add_argument("--uid", type=int, default=None, help="Target user UID")
    p_ph.add_argument("--keep-hermes-dir", action="store_true", help="Keep ~/.hermes directory after unloading daemons")

    p_pr = subs.add_parser(
        "pentest-remediate",
        help="Root pentest remediation: purge Tuxera SUID, MacPorts, Python.org, root bloat, access_bpf, world-writable dirs, and bridge0/IPv6",
    )
    p_pr.add_argument("--uid", type=int, default=None, help="Target user UID")
    p_pr.add_argument("--skip-app-chown", action="store_true", help="Skip chown root:wheel on /Applications")

    args = ap.parse_args(argv)

    try:
        if args.cmd == "audit":
            print(json.dumps(audit_host(uid=args.uid), indent=2, sort_keys=True))
            return 0

        if args.cmd == "pentest-remediate":
            res = pentest_remediate_root(
                uid=args.uid,
                lock_applications_ownership=not args.skip_app_chown,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "purge-hermes":
            res = purge_hermes_and_reset_pf(
                backup_dir=args.backup_dir,
                uid=args.uid,
                remove_hermes_dir=not args.keep_hermes_dir,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "proton-audit":
            app_list = [x.strip().lower() for x in args.apps.split(",") if x.strip()]
            print(json.dumps(audit_proton_library(uid=args.uid, apps=app_list), indent=2, sort_keys=True))
            return 0

        if args.cmd == "proton-quarantine":
            app_list = [x.strip().lower() for x in args.apps.split(",") if x.strip()]
            res = quarantine_proton_library(apps=app_list, quarantine_dir=args.quarantine_dir, uid=args.uid)
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "backup":
            _require_root()
            uid = resolve_target_uid(args.uid)
            print(json.dumps(create_rollback_backup(args.out_dir, uid), indent=2, sort_keys=True))
            return 0

        if args.cmd == "apply-live":
            res = apply_live_pass(
                backup_dir=args.backup_dir,
                uid=args.uid,
                keep_icloud=args.keep_icloud,
                keep_proton_drive=args.keep_proton_drive,
                radios_off=args.radios_off,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "apply-sip-pass":
            res = apply_sip_pass(
                uid=args.uid,
                keep_icloud=args.keep_icloud,
                reset_sysexts=not args.no_sysext_reset,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0

        if args.cmd == "rollback":
            print(json.dumps(rollback_from_backup(args.backup_dir), indent=2, sort_keys=True))
            return 0

    except (PermissionError, RuntimeError, ValueError, OSError) as exc:
        print(f"XPC-TRIAGE ERROR: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
