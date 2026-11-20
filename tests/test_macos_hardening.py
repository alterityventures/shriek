"""Unit tests for macOS M3 Tahoe PF default-deny firewall and XPC service catalog (`defsec/macos/`)."""
from __future__ import annotations

import datetime as dt
import os
import tempfile
import unittest
from pathlib import Path

import json
import plistlib
import subprocess
from unittest import mock
from defsec.macos.pfwall import (
    HOSTILE_NET_SYSCTLS,
    _inspect_sc_preferences,
    _parse_ifconfig_flags,
    _strip_nonloopback_ipv6_addrs,
    apply_kernel_hardening,
    detect_default_route_iface,
    discover_wifi_ifaces,
    inspect_dhcp_anomalies,
    load_mullvad_relay_tables,
    parse_ip_list,
    parse_port_list,
    render_captive_portal_ruleset,
    render_dhcp_hold_ruleset,
    render_panic_ruleset,
    render_pf_ruleset,
    syntax_check_pf,
)
from defsec.macos.xpc_triage import (
    ROOT_PENTEST_REMOVAL_PATHS,
    _strip_world_writable_if_unrestricted,
    audit_proton_library,
    find_python_framework_symlinks,
    load_catalog,
    parse_launchctl_disabled,
    quarantine_proton_library,
    validate_catalog,
    write_chrome_managed_policy,
)


class TestMacOSPFWall(unittest.TestCase):
    def test_port_and_ip_parsers(self) -> None:
        self.assertEqual(parse_port_list("443, 53, 22, 443"), [22, 53, 443])
        self.assertEqual(parse_port_list("none"), [])
        self.assertEqual(parse_port_list(""), [])
        with self.assertRaises(ValueError):
            parse_port_list("70000")
        with self.assertRaises(ValueError):
            parse_port_list("22;rm")

        self.assertEqual(parse_ip_list("9.9.9.9, 1.1.1.1"), ["9.9.9.9", "1.1.1.1"])
        with self.assertRaises(ValueError):
            parse_ip_list("999.1.1.1")

    def test_default_deny_ruleset_blocks_apple_anchors_ipv6_utun_anpi_and_validates_with_pfctl(self) -> None:
        ruleset = render_pf_ruleset(
            iface="en7",
            out_tcp=[22, 53, 443],
            out_udp=[53],
            in_tcp=[],
            in_udp=[],
            dns_servers=["9.9.9.9", "1.1.1.1"],
            allow_dhcp=True,
        )
        # Must NOT contain Apple's dynamic hole-punching anchor
        self.assertNotIn("com.apple", ruleset)
        self.assertIn("set block-policy drop", ruleset)
        self.assertIn("set state-policy if-bound", ruleset)
        self.assertIn("block drop log all", ruleset)
        self.assertIn("block drop log quick inet6 all", ruleset)
        self.assertIn("utun0", ruleset)
        self.assertIn("awdl0", ruleset)
        self.assertIn("anpi0", ruleset)
        self.assertIn("anpi1", ruleset)
        self.assertIn("table <shriek_dns> const { 9.9.9.9, 1.1.1.1 }", ruleset)
        self.assertIn("port { 22, 443 } flags any keep state", ruleset)
        self.assertNotIn("pass in quick on $wan_if inet proto tcp", ruleset)

        # Validate live against macOS /sbin/pfctl -nf!
        ok, detail = syntax_check_pf(ruleset)
        self.assertTrue(ok, msg=f"pfctl -nf rejected generated ruleset: {detail}")

        ok_panic, detail_panic = syntax_check_pf(render_panic_ruleset())
        self.assertTrue(ok_panic, msg=f"pfctl -nf rejected panic ruleset: {detail_panic}")

        hold = render_dhcp_hold_ruleset(allow_wifi=False, wifi_ifaces={"en0"})
        self.assertIn("en0", hold)
        self.assertIn("anpi0", hold)
        self.assertIn("port 67", hold)
        ok_hold, detail_hold = syntax_check_pf(hold)
        self.assertTrue(ok_hold, msg=f"pfctl -nf rejected DHCP hold ruleset: {detail_hold}")

    def test_self_hosted_wireguard_and_quic_exit_profile_validates_with_pfctl(self) -> None:
        with self.assertRaises(ValueError):
            render_pf_ruleset(iface="en5", profile="wireguard", out_tcp=[443], out_udp=[53])

        wg_quic = render_pf_ruleset(
            iface="en5",
            profile="wireguard",
            vpn_peers=["34.76.10.20"],
            vpn_udp_ports=[443],
            out_tcp=[22, 53, 443],
            out_udp=[53, 123, 443],
            dns_servers=["9.9.9.9"],
        )
        self.assertIn("# Profile                 : wireguard", wg_quic)
        self.assertNotIn('anchor "mullvad"', wg_quic)
        self.assertNotIn("10.64.0.1", wg_quic)
        self.assertIn("table <shriek_vpn_peers> const { 34.76.10.20 }", wg_quic)
        self.assertIn(
            "pass out quick on $wan_if inet proto udp from ($wan_if) to <shriek_vpn_peers> port 443 keep state",
            wg_quic,
        )
        ok, msg = syntax_check_pf(wg_quic)
        self.assertTrue(ok, msg=f"pfctl -nf rejected wireguard ruleset: {msg}")

    def test_inbound_ssh_flag_renders_and_validates_with_pfctl(self) -> None:
        ruleset = render_pf_ruleset(
            iface="en0",
            out_tcp=[53, 443],
            out_udp=[53, 123],
            in_tcp=[22],
        )
        self.assertIn("pass in quick on $wan_if inet proto tcp from any to ($wan_if) port 22", ruleset)
        ok, detail = syntax_check_pf(ruleset)
        self.assertTrue(ok, msg=f"pfctl -nf rejected inbound-22 ruleset: {detail}")

    def test_dynamic_physical_uplink_roaming_and_pre_dhcp_carrier_detection(self) -> None:
        hwports = (
            "Hardware Port: Ethernet Adapter (en3)\nDevice: en3\n\n"
            "Hardware Port: USB 10/100/1G/2.5G LAN\nDevice: en5\n\n"
            "Hardware Port: Wi-Fi\nDevice: en0\n"
        )
        self.assertEqual(discover_wifi_ifaces(hwports_output=hwports), {"en0"})

        # Tunnel owns unscoped default route via utun4 while Ethernet dongle moved to en5:
        route_vpn = "   route to: default\n  interface: utun4\n"
        netstat_vpn = (
            "Destination        Gateway            Flags               Netif Expire\n"
            "0/1                10.64.0.1          UGScg               utun4\n"
            "default            192.168.1.1        UGScIg                en5\n"
            "default            192.168.1.1        UGScIg                en0\n"
        )
        scutil_vpn = (
            "IPv4 network interface information\n"
            "   utun4 : flags      : 0x5 (IPv4,DNS)\n"
            "     en5 : flags      : 0x5 (IPv4,DNS)\n"
            "IPv6 network interface information\n"
        )
        resolved = detect_default_route_iface(
            prefer_wired=True,
            allow_wifi=False,
            route_output=route_vpn,
            netstat_output=netstat_vpn,
            scutil_output=scutil_vpn,
            hwports_output=hwports,
        )
        self.assertEqual(resolved, "en5")

        # If Ethernet cable is unplugged and only Wi-Fi en0 has link, allow_wifi=False fails closed (None):
        only_wifi_netstat = (
            "Destination        Gateway            Flags               Netif Expire\n"
            "default            192.168.1.1        UGScg                 en0\n"
        )
        self.assertIsNone(
            detect_default_route_iface(
                prefer_wired=True,
                allow_wifi=False,
                route_output="interface: en0\n",
                netstat_output=only_wifi_netstat,
                scutil_output="",
                hwports_output=hwports,
            )
        )

        # Pre-DHCP hotplug: USB Ethernet en5 has carrier (`status: active`) before DHCP assigns a route
        pre_dhcp_if = (
            "anpi0: flags=8863<UP>\n\tstatus: inactive\n"
            "en0: flags=8863<UP>\n\tstatus: active\n"
            "en5: flags=8863<UP>\n\tstatus: active\n"
        )
        self.assertEqual(
            detect_default_route_iface(
                prefer_wired=True,
                allow_wifi=True,
                route_output="",
                netstat_output="",
                scutil_output="",
                hwports_output=hwports,
                ifconfig_output=pre_dhcp_if,
            ),
            "en5",
        )

    def test_mullvad_openbsd_killswitch_profiles_validate_with_pfctl(self) -> None:
        # 1. Endpoint-pinned OpenBSD Mullvad WireGuard kill-switch on arbitrary physical port en5
        pinned = render_pf_ruleset(
            iface="en5",
            profile="mullvad",
            vpn_peers=["185.213.154.68", "146.70.201.2"],
            vpn_udp_ports=[51820],
            out_tcp=[22, 53, 443],
            out_udp=[53, 123],
            dns_servers=["10.64.0.1", "100.64.0.0/26"],
        )
        self.assertIn('wan_if = "en5"', pinned)
        self.assertIn("table <shriek_vpn_peers> const { 185.213.154.68, 146.70.201.2 }", pinned)
        self.assertIn(
            "pass out quick on $wan_if inet proto udp from ($wan_if) to <shriek_vpn_peers> port 51820 keep state",
            pinned,
        )
        self.assertIn("to 10.64.0.1 port 1337 flags any keep state", pinned)
        # Physical WAN must NOT pass general TCP 443 or plaintext DNS 53 when pinned!
        self.assertNotIn("pass out quick on $wan_if inet proto tcp", pinned)
        self.assertIn("table <shriek_dns> const { 10.64.0.1, 100.64.0.0/26 }", pinned)
        self.assertIn("awdl0", pinned)
        ok_pinned, msg_pinned = syntax_check_pf(pinned)
        self.assertTrue(ok_pinned, msg=f"pfctl -nf rejected pinned Mullvad ruleset: {msg_pinned}")

        # 2. Auto-radix Mullvad profile (uses offline relays.json when present; falls back cleanly when absent)
        unpinned = render_pf_ruleset(
            iface="en8",
            profile="mullvad",
            out_tcp=[22, 53, 443],
            out_udp=[53, 123],
            dns_servers=["10.64.0.1"],
            relays_json_path=Path("/nonexistent/relays.json"),
        )
        self.assertIn('wan_if = "en8"', unpinned)
        self.assertIn(
            "pass out quick on $wan_if inet proto tcp from ($wan_if) to any port 443 user root flags any keep state",
            unpinned,
        )
        ok_unp, msg_unp = syntax_check_pf(unpinned)
        self.assertTrue(ok_unp, msg=f"pfctl -nf rejected unpinned Mullvad ruleset: {msg_unp}")

    def test_hostile_wifi_and_captive_portal_profiles_validate_with_pfctl(self) -> None:
        hostile = render_pf_ruleset(
            iface="en0",
            profile="hostile-wifi",
            out_tcp=[22, 53, 443],
            out_udp=[53, 123],
            in_tcp=[22],  # Must be stripped automatically on hostile-wifi
            dns_servers=["10.64.0.1", "100.64.0.0/26"],
        )
        self.assertIn("# Profile                 : hostile-wifi", hostile)
        self.assertNotIn("pass in quick on $wan_if inet proto tcp", hostile)
        self.assertIn("block drop in log quick on $wan_if inet proto icmp all", hostile)
        self.assertIn("192.168.0.0/16", hostile)
        self.assertIn("block drop in log quick on $wan_if inet from <shriek_hostile_lan> to any", hostile)
        self.assertIn("block return out log quick on $wan_if inet from any to <shriek_hostile_lan>", hostile)
        self.assertIn(
            "pass out quick on $wan_if inet proto udp from ($wan_if) to any port { 443, 51820 } keep state",
            hostile,
        )
        self.assertIn(
            "pass out quick on $wan_if inet proto tcp from ($wan_if) to any port 443 user root flags any keep state",
            hostile,
        )
        self.assertIn("to 10.64.0.1 port 1337 flags any keep state", hostile)
        ok_hostile, msg_hostile = syntax_check_pf(hostile)
        self.assertTrue(ok_hostile, msg=f"pfctl -nf rejected hostile-wifi ruleset: {msg_hostile}")

        # Verify --iface auto still strictly prefers wired Ethernet en4 over Wi-Fi en0 whenever wired is present
        hwports = "Hardware Port: Wi-Fi\nDevice: en0\n\nHardware Port: USB LAN\nDevice: en4\n"
        both_netstat = (
            "Destination        Gateway            Flags               Netif Expire\n"
            "default            10.20.0.1          UGScg                 en0\n"
            "default            192.168.1.1        UGScIg                en4\n"
        )
        self.assertEqual(
            detect_default_route_iface(
                prefer_wired=True,
                allow_wifi=True,
                route_output="interface: en0\n",
                netstat_output=both_netstat,
                scutil_output="",
                hwports_output=hwports,
            ),
            "en4",
        )

        captive = render_captive_portal_ruleset("en0")
        self.assertNotIn("pass in quick on $wan_if inet proto tcp", captive)
        self.assertIn("block drop log quick inet6 all", captive)
        self.assertIn("block drop in log quick on $wan_if inet proto icmp all", captive)
        ok_cap, msg_cap = syntax_check_pf(captive)
        self.assertTrue(ok_cap, msg=f"pfctl -nf rejected captive-portal ruleset: {msg_cap}")

    def test_worst_case_hotel_profile_radix_pinning_and_tunnelvision_defense(self) -> None:
        sample_relays = {
            "wireguard": {
                "port_ranges": [[53, 53], [123, 123], [4000, 33433], [33565, 51820]],
                "shadowsocks_port_ranges": [[51900, 51949]],
                "relays": [
                    {
                        "hostname": "au-syd-wg-001",
                        "active": True,
                        "location": "au-syd",
                        "ipv4_addr_in": "146.70.201.2",
                        "shadowsocks_extra_addr_in": ["146.70.201.12", "2a04::1"],
                        "features": {"quic": {"addr_in": ["146.70.201.8", "2a04::2"]}},
                    },
                    {
                        "hostname": "se-sto-wg-001",
                        "active": True,
                        "location": "se-sto",
                        "ipv4_addr_in": "185.213.154.68",
                        "shadowsocks_extra_addr_in": [],
                        "features": None,
                    },
                ],
            },
            "bridge": {
                "relays": [
                    {"hostname": "au-syd-br-001", "active": True, "ipv4_addr_in": "146.70.141.154"}
                ]
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            relays_path = Path(tmp) / "relays.json"
            relays_path.write_text(json.dumps(sample_relays), encoding="utf-8")

            tables_au = load_mullvad_relay_tables(relays_json_path=relays_path, relay_country="au")
            self.assertEqual(tables_au["wg_peers"], ["146.70.201.2"])
            self.assertEqual(tables_au["quic_peers"], ["146.70.201.8"])
            self.assertIn("146.70.201.12", tables_au["tcp_peers"])
            self.assertIn("45.83.223.196", tables_au["tcp_peers"])
            self.assertNotIn("185.213.154.68", tables_au["wg_peers"])

            with self.assertRaises(ValueError):
                load_mullvad_relay_tables(relays_json_path=relays_path, relay_country="zz")

            hotel_rules = render_pf_ruleset(
                iface="en0",
                profile="hotel",
                out_tcp=[53, 443],
                out_udp=[53, 123],
                in_tcp=[22],  # Must be stripped on hotel profile
                dns_servers=["10.64.0.1", "100.64.0.0/26"],
                relay_country="au",
                relays_json_path=relays_path,
            )
            # Zero 'to any' rules on physical WAN (except DHCP UDP port 67)!
            for line in hotel_rules.splitlines():
                if line.startswith("pass out quick on $wan_if") and "port 67" not in line:
                    self.assertNotIn(" to any ", line, f"Leak risk 'to any' found on WAN: {line}")

            self.assertIn("table <shriek_wg_peers> const { 146.70.201.2 }", hotel_rules)
            self.assertIn("table <shriek_quic_peers> const { 146.70.201.8 }", hotel_rules)
            self.assertIn("to <shriek_quic_peers> port 443 keep state", hotel_rules)
            self.assertIn("to <shriek_tcp_peers> port { 80, 443, 5001 } user root flags any keep state", hotel_rules)
            self.assertIn("table <shriek_inner_bogon> const", hotel_rules)
            self.assertIn("!10.64.0.1", hotel_rules)
            self.assertIn("!100.64.0.0/26", hotel_rules)
            ok_hotel, msg_hotel = syntax_check_pf(hotel_rules)
            self.assertTrue(ok_hotel, msg=f"pfctl -nf rejected hotel ruleset: {msg_hotel}")

        # Also validate live host or bootstrap fallback when relays.json is uninstalled
        live_hotel = render_pf_ruleset(
            iface="en0",
            profile="hotel",
            out_tcp=[53, 443],
            out_udp=[53, 123],
            dns_servers=["10.64.0.1", "100.64.0.0/26"],
        )
        ok_live, msg_live = syntax_check_pf(live_hotel)
        self.assertTrue(ok_live, msg=f"pfctl -nf rejected hotel ruleset: {msg_live}")

        # Verify DHCP TunnelVision (Option 121) & WPAD (Option 252) anomaly detector
        poisoned_dhcp = (
            "yiaddr = 172.20.10.5\n"
            "server_identifier (ip): 172.20.10.1\n"
            "router (ip_mult): {172.20.10.1}\n"
            "classless_static_route (raw): 0x0100ac140a01\n"
            "auto_proxy_config (string): http://172.20.10.1/wpad.dat\n"
        )
        anom = inspect_dhcp_anomalies("en0", raw_packet=poisoned_dhcp)
        self.assertEqual(
            anom["anomalies"],
            [
                "TUNNELVISION_DHCP_OPTION_121_CLASSLESS_STATIC_ROUTE",
                "WPAD_DHCP_OPTION_252_AUTO_PROXY",
            ],
        )


class TestMacOSXPCServiceCatalog(unittest.TestCase):
    def test_catalog_safety_invariants_and_no_protected_overlap(self) -> None:
        catalog = load_catalog()
        validate_catalog(catalog)

        protected = set(catalog["never_disable"]["labels"])
        # Critical Apple Silicon / forensic workstation pillars must be protected
        for must_keep in (
            "com.apple.biometrickitd",
            "com.apple.WindowServer",
            "com.apple.apfsd",
            "com.apple.diskarbitrationd",
            "com.apple.mDNSResponder.reloaded",
            "com.apple.prngseedd",
            "com.apple.trustd",
            "com.apple.tccd",
        ):
            self.assertIn(must_keep, protected)

        # Verify ProtonVPN orphaned extensions & utun spawners are targeted
        orphan_bundles = {
            e["bundle_id"]
            for e in catalog["contamination_and_orphans"]["orphaned_system_extensions"]
        }
        self.assertIn("ch.protonvpn.mac.WireGuard-Extension", orphan_bundles)
        self.assertIn("ch.protonvpn.mac.Transparent-Proxy", orphan_bundles)
        self.assertIn("io.tailscale.ipn.macsys.network-extension", orphan_bundles)

        # Verify noisy listeners & utun spawners are in disable groups
        continuity_sys = set(catalog["apple_groups"]["continuity_mesh_awdl"]["system"])
        continuity_gui = set(catalog["apple_groups"]["continuity_mesh_awdl"]["gui"])
        icloud_gui = set(catalog["apple_groups"]["icloud_ids_tunnels"]["gui"])
        self.assertIn("com.apple.rapportd", continuity_sys)
        self.assertIn("com.apple.wifip2pd", continuity_sys)
        self.assertIn("com.apple.replicatord", continuity_gui)
        self.assertIn("com.apple.identityservicesd", icloud_gui)

    def test_parse_launchctl_disabled(self) -> None:
        sample = '''
        disabled services = {
            "com.apple.ftpd" => disabled
            "com.ollama.ollama" => enabled
            "com.apple.Siri.agent" => true
        }
        '''
        parsed = parse_launchctl_disabled(sample)
        self.assertEqual(
            parsed,
            {
                "com.apple.ftpd": True,
                "com.ollama.ollama": False,
                "com.apple.Siri.agent": True,
            },
        )

    def test_proton_library_audit_and_sealed_quarantine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            quar_dir = Path(tmp) / "quarantine"
            vpn_grp = fake_home / "Library/Group Containers/J6S6Q257EK.group.ch.protonvpn.mac"
            mail_sup = fake_home / "Library/Application Support/Proton Mail"
            vpn_grp.mkdir(parents=True)
            mail_sup.mkdir(parents=True)

            vpn_plist = vpn_grp / "wg-profile.plist"
            vpn_plist.write_text("<plist/>", encoding="utf-8")
            injected_js = mail_sup / "preload_hook.js"
            injected_js.write_text("console.log('hook');", encoding="utf-8")

            oct22_ts = dt.datetime(2026, 10, 22, 12, 0, tzinfo=dt.timezone.utc).timestamp()
            os.utime(injected_js, (oct22_ts, oct22_ts))

            report = audit_proton_library(apps=["vpn", "mail"], home_override=fake_home)
            self.assertEqual(len(report["apps"]["vpn"]["present_paths"]), 1)
            mail_entry = report["apps"]["mail"]["present_paths"][0]
            self.assertEqual(len(mail_entry["incident_window_hits"]), 1)
            self.assertEqual(mail_entry["incident_window_hits"][0]["window"], "oct22_window")
            self.assertEqual(len(mail_entry["code_and_config_files"]), 1)

            qres = quarantine_proton_library(
                apps=["vpn"], quarantine_dir=quar_dir, home_override=fake_home
            )
            self.assertEqual(qres["status"], "PROTON_LIBRARY_QUARANTINED")
            self.assertFalse(vpn_grp.exists())
            self.assertTrue(mail_sup.exists())
            self.assertGreaterEqual(qres["sealed_file_count"], 1)

            # Verify CloudStorage mount is NEVER touched even if 'drive' or 'all' is requested
            cloud_mount = fake_home / "Library/CloudStorage/ProtonDrive-example-folder"
            drive_cache = fake_home / "Library/Caches/ch.protonmail.drive"
            cloud_mount.mkdir(parents=True)
            drive_cache.mkdir(parents=True)
            precious_file = cloud_mount / "important.bin"
            precious_file.write_bytes(b"do-not-touch")

            qdrive = quarantine_proton_library(
                apps=["drive"], quarantine_dir=quar_dir, home_override=fake_home
            )
            self.assertTrue(cloud_mount.exists())
            self.assertTrue(precious_file.exists())
            self.assertFalse(drive_cache.exists())
            self.assertEqual(len(qdrive["skipped_cloudstorage_paths"]), 1)

    def test_ipv6_link_local_stripper_and_pentest_remediation_helpers(self) -> None:
        sample_ifconfig = (
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
            "\tinet 127.0.0.1 netmask 0xff000000\n"
            "\tinet6 ::1 prefixlen 128\n"
            "\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1\n"
            "en7: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tinet6 fe80::1c2d:8d28:5a27:cdd8%en7 prefixlen 64 secured scopeid 0x10\n"
            "\tinet 192.168.1.50 netmask 0xffffff00 broadcast 192.168.1.255\n"
            "llw0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tinet6 fe80::701e:d3ff:fee1:4dc1%llw0 prefixlen 64 scopeid 0x12\n"
            "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380\n"
            "\tinet6 fe80::abcd:1234%utun4 prefixlen 64 scopeid 0x18\n"
        )
        stripped = _strip_nonloopback_ipv6_addrs(sample_ifconfig, dry_run=True)
        self.assertEqual(
            stripped,
            [
                "en7:fe80::1c2d:8d28:5a27:cdd8",
                "llw0:fe80::701e:d3ff:fee1:4dc1",
            ],
        )

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            bin_dir = tpath / "usr_local_bin"
            bin_dir.mkdir()
            valid_target = tpath / "mullvad_real"
            valid_target.write_text("#!/bin/sh\n", encoding="utf-8")

            mullvad_link = bin_dir / "mullvad"
            mullvad_link.symlink_to(valid_target)
            py_link = bin_dir / "python3.14"
            py_link.symlink_to("/Library/Frameworks/Python.framework/Versions/3.14/bin/python3.14")
            pyt_link = bin_dir / "python3.14t"
            pyt_link.symlink_to("/Library/Frameworks/PythonT.framework/Versions/3.14/bin/python3.14t")
            dangling = bin_dir / "tailscale"
            dangling.symlink_to(tpath / "missing_tailscale")

            found = find_python_framework_symlinks(bin_dir)
            self.assertEqual([p.name for p in found], ["python3.14", "python3.14t", "tailscale"])

            managed_plist = tpath / "Managed Preferences/com.google.Chrome.plist"
            managed_plist.parent.mkdir(parents=True)
            managed_plist.write_bytes(plistlib.dumps({"ExistingPolicy": True}))
            write_chrome_managed_policy([managed_plist])
            parsed = plistlib.loads(managed_plist.read_bytes())
            self.assertEqual(parsed, {"ExistingPolicy": True, "EnableMediaRouter": False})

            ww_dir = tpath / "world_writable"
            ww_dir.mkdir()
            os.chmod(ww_dir, 0o777)
            changed_ww, note_ww = _strip_world_writable_if_unrestricted(ww_dir)
            self.assertTrue(changed_ww)
            self.assertIsNone(note_ww)
            self.assertEqual(ww_dir.stat().st_mode & 0o002, 0)

        sip_audio = Path("/Library/Preferences/Audio/Data")
        if sip_audio.exists():
            changed_sip, note_sip = _strip_world_writable_if_unrestricted(sip_audio)
            self.assertFalse(changed_sip)
            self.assertEqual(note_sip, "sip_restricted:/Library/Preferences/Audio/Data")

        self.assertIn("/Library/Filesystems/tuxera_ntfs.fs", ROOT_PENTEST_REMOVAL_PATHS)
        self.assertIn("/opt/local", ROOT_PENTEST_REMOVAL_PATHS)
        self.assertNotIn("/Applications/Mullvad VPN.app", ROOT_PENTEST_REMOVAL_PATHS)
        self.assertNotIn("/Applications/Wireshark.app", ROOT_PENTEST_REMOVAL_PATHS)

    def test_steady_state_kernel_hardening_makes_zero_scpreferences_writes(self) -> None:
        sample_if = (
            "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n"
            "\tinet 127.0.0.1 netmask 0xff000000\n"
            "\tinet6 ::1 prefixlen 128\n"
            "gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280\n"
            "stf0: flags=0<> mtu 1280\n"
            "anpi0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
            "en0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
            "awdl0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
            "llw0: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
            "ap1: flags=8822<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n"
            "en7: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n"
            "\tinet 192.168.1.50 netmask 0xffffff00\n"
            "utun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1260\n"
            "\tinet 10.64.0.2 --> 0.0.0.0 netmask 0xff000000\n"
        )
        flags = _parse_ifconfig_flags(sample_if)
        self.assertIn("UP", flags["en7"])
        self.assertNotIn("UP", flags["en0"])
        self.assertEqual(flags["stf0"], set())

        with tempfile.TemporaryDirectory() as tmp:
            prefs = Path(tmp) / "preferences.plist"
            prefs_data = {
                "CurrentSet": "/Sets/SET-1",
                "Sets": {
                    "SET-1": {
                        "Network": {
                            "Service": {
                                "SVC-WIFI": {"__LINK__": "/NetworkServices/SVC-WIFI"},
                                "SVC-LAN": {"__LINK__": "/NetworkServices/SVC-LAN"},
                                "SVC-HIDDEN": {"__LINK__": "/NetworkServices/SVC-HIDDEN"},
                            }
                        }
                    }
                },
                "NetworkServices": {
                    "SVC-WIFI": {
                        "UserDefinedName": "Wi-Fi",
                        "IPv6": {"ConfigMethod": "Automatic", "__INACTIVE__": True},
                        "Interface": {"DeviceName": "en0"},
                    },
                    "SVC-LAN": {
                        "UserDefinedName": "USB 10/100/1G/2.5G LAN",
                        "IPv6": {"ConfigMethod": "Automatic", "__INACTIVE__": True},
                        "Interface": {"DeviceName": "en7"},
                    },
                    "SVC-HIDDEN": {
                        "UserDefinedName": "Ethernet Adapter (en3)",
                        "IPv6": {"ConfigMethod": "Automatic"},
                        "Interface": {"DeviceName": "en3", "HiddenConfiguration": True},
                    },
                    "SVC-ORPHAN-BRIDGE": {
                        "UserDefinedName": "Thunderbolt Bridge",
                        "IPv6": {"ConfigMethod": "Automatic"},
                        "Interface": {"DeviceName": "bridge0"},
                    },
                },
            }
            prefs.write_bytes(plistlib.dumps(prefs_data))
            sc_steady = _inspect_sc_preferences(prefs)
            self.assertEqual(
                sc_steady,
                {"has_thunderbolt_bridge": False, "services_needing_v6off": []},
            )

            # Verify steady-state apply_kernel_hardening spawns ZERO networksetup, ifconfig down, or sysctl -w calls
            sysctl_lines = "\n".join(
                f"{oid}: {val}"
                for oid, val in list(HOSTILE_NET_SYSCTLS)
                + [("net.inet6.ip6.redirect", "0"), ("net.inet6.ip6.forwarding", "0")]
            ) + "\n"
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], *args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(list(cmd))
                if cmd[0].endswith("sysctl") and "-w" not in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=sysctl_lines, stderr="")
                if cmd[:2] == ["/sbin/ifconfig", "-a"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=sample_if, stderr="")
                raise AssertionError(f"Unexpected mutating subprocess in steady state: {cmd}")

            with (
                mock.patch("defsec.macos.pfwall._inspect_sc_preferences", return_value=sc_steady),
                mock.patch("defsec.macos.pfwall.subprocess.run", side_effect=fake_run),
            ):
                actions = apply_kernel_hardening(
                    allow_ipv6=False, allow_awdl=False, active_wan_iface="en7"
                )
            self.assertEqual(actions, [])
            self.assertEqual(len(calls), 2)  # Only 1 sysctl read + 1 ifconfig -a read!


if __name__ == "__main__":
    unittest.main()
