"""Unit tests for macOS M3 Tahoe PF default-deny firewall and XPC service catalog (`defsec/macos/`)."""
from __future__ import annotations

import datetime as dt
import os
import tempfile
import unittest
from pathlib import Path

from defsec.macos.pfwall import (
    detect_default_route_iface,
    discover_wifi_ifaces,
    parse_ip_list,
    parse_port_list,
    render_captive_portal_ruleset,
    render_panic_ruleset,
    render_pf_ruleset,
    syntax_check_pf,
)
from defsec.macos.xpc_triage import (
    audit_proton_library,
    load_catalog,
    parse_launchctl_disabled,
    quarantine_proton_library,
    validate_catalog,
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

    def test_default_deny_ruleset_blocks_apple_anchors_ipv6_utun_and_validates_with_pfctl(self) -> None:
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
        self.assertIn("table <shriek_dns> const { 9.9.9.9, 1.1.1.1 }", ruleset)
        self.assertIn("port { 22, 443 } flags any keep state", ruleset)
        self.assertNotIn("pass in quick on $wan_if inet proto tcp", ruleset)

        # Validate live against macOS /sbin/pfctl -nf!
        ok, detail = syntax_check_pf(ruleset)
        self.assertTrue(ok, msg=f"pfctl -nf rejected generated ruleset: {detail}")

        ok_panic, detail_panic = syntax_check_pf(render_panic_ruleset())
        self.assertTrue(ok_panic, msg=f"pfctl -nf rejected panic ruleset: {detail_panic}")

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

    def test_dynamic_physical_uplink_roaming_ignores_utun_and_wifi_when_wired_only(self) -> None:
        hwports = (
            "Hardware Port: Ethernet Adapter (en3)\nDevice: en3\n\n"
            "Hardware Port: USB 10/100/1G/2.5G LAN\nDevice: en5\n\n"
            "Hardware Port: Wi-Fi\nDevice: en0\n"
        )
        self.assertEqual(discover_wifi_ifaces(hwports_output=hwports), {"en0"})

        # Mullvad VPN owns unscoped default route via utun4 while Ethernet dongle moved to en5:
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

        # 2. Unpinned Mullvad profile (allows WG UDP 51820 + root-only API/WG-over-TCP 443 on WAN, forces DNS/SSH/NTP inside utun)
        unpinned = render_pf_ruleset(
            iface="en8",
            profile="mullvad",
            out_tcp=[22, 53, 443],
            out_udp=[53, 123],
            dns_servers=["10.64.0.1"],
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


if __name__ == "__main__":
    unittest.main()
