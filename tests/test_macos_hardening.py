"""Unit tests for macOS M3 Tahoe PF default-deny firewall and XPC service catalog (`defsec/macos/`)."""
from __future__ import annotations

import datetime as dt
import os
import tempfile
import unittest
from pathlib import Path

from defsec.macos.pfwall import (
    parse_ip_list,
    parse_port_list,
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
