# macOS Apple Silicon (M3 / Tahoe 26.7.2) Pre-Forensic Host Lockdown

Standalone kernel `pf` default-deny firewall + curated XPC service & `SystemExtension` hardening suite built specifically for Apple Silicon M3 running macOS Tahoe `26.7.2` (`Build 25G332`).

---

## Why `utun0..utun3` Still Exist After Deleting Proton VPN

Deleting `ProtonVPN.app` (and `Tailscale.app`) from `/Applications` **does not remove their kernel/system `NetworkExtensions`** because `/Library/SystemExtensions/` is protected by SIP (`sysextd`). When an app is deleted without deactivating its extension first, macOS keeps the staged `.systemextension` bundles `activated_enabled` permanently:
1. **`ch.protonvpn.mac.WireGuard-Extension`** (`J6S6Q257EK`) — WireGuard `utun` tunnel driver
2. **`ch.protonvpn.mac.Transparent-Proxy`** (`J6S6Q257EK`) — Split-tunneling transparent socket proxy
3. **`io.tailscale.ipn.macsys.network-extension`** (`W5364U7YZB`) — Tailscale `utun` extension
4. **Apple `identityservicesd` / `apsd` / `rapportd`** — Apple's IDS & Continuity XPC daemons also allocate `utun0..utun3` with `fe80::%utun*` IPv6 default routes at login.

This suite neutralizes **both** immediately in kernel `pf` (`block drop log quick inet6 all` + `block drop log quick on { utun0..utun15, awdl0, llw0, ap1 } all`), and permanently purges the orphaned extensions + XPC daemons during a 2-minute SIP window before re-enabling SIP.

---

## Three-Step Execution Sequence

### Step 1 — Live Cleanup & Kernel `pf` Firewall (Run Now, SIP Stays ON)

```bash
# 1. Inspect live host findings (non-root)
./defsec/macos/shriek_macos_lockdown.sh audit

# 2. Preview & syntax-check the standalone default-deny PF ruleset
#    (Zero Apple com.apple/* bypass anchors; dynamically resolves active wired Ethernet enX across USB-C/TB ports)
./defsec/macos/shriek_macos_lockdown.sh pf-render --iface auto-wired --out-tcp 53,443,22 --out-udp 53 --in-tcp none
./defsec/macos/shriek_macos_lockdown.sh pf-check  --iface auto-wired --out-tcp 53,443,22 --out-udp 53 --in-tcp none

# 3. Quarantine & remove legacy .hermes LaunchDaemons, disable 3rd-party bloat,
#    disable PowerNap/TCPKeepAlive/AWDL/Bonjour-multicast, and power off Wi-Fi on wired LAN
sudo ./defsec/macos/shriek_macos_lockdown.sh phase1-live /var/root/shriek-prelockdown-backup --radios-off

# 4. Raise the PF default-deny wall (arms a 60s auto-rollback deadman timer for safety)
sudo ./defsec/macos/shriek_macos_lockdown.sh pf-up --iface auto-wired --out-tcp 53,443,22 --out-udp 53 --in-tcp none --flush-states

# 5. Verify DNS + HTTPS still work, then disarm the deadman timer & install root boot LaunchDaemon
sudo ./defsec/macos/shriek_macos_lockdown.sh pf-confirm
```

*Need inbound SSH (`22`) temporarily?* Pass `--in-tcp 22`. *Need total airgap during volatile evidence examination?* Run `sudo ./defsec/macos/shriek_macos_lockdown.sh pf-panic`. *Watch dropped packets live:* `sudo tcpdump -n -e -ttt -i pflog0`.

### Hostile Public / Hotel Network Mode (`travel-on` / `travel-captive` / `travel-off`)

When wired Ethernet is unavailable and you must join an untrusted hotel, airport, or conference network:

```bash
sudo ./defsec/macos/shriek_macos_lockdown.sh travel-on
```

- Arms `--profile hostile-wifi` on `en0` **before** powering on the Wi-Fi radio (zero pre-join exposure), while keeping `--iface auto` (`prefer_wired=True`) so plugging in any USB-C/Thunderbolt Ethernet adapter (`en3`, `en4`, `en5`, `en7`, `en8`, ...) still automatically takes priority within ~2s.
- Enforces bidirectional `<shriek_hostile_lan>` L3 isolation (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `100.64/10` blocked both in and out), drops all inbound ICMP, sets anti-MITM kernel sysctls (`accept_rtadv=0`, `drop_redirect=1`, `ip.redirect=0`, `tcp.blackhole=2`, `udp.blackhole=1`), and restricts outer `$wan_if` strictly to `UDP { 443, 51820 }` + root-only (`user root`) `TCP 443` for Mullvad WireGuard/QUIC/UDP-over-TCP.
- If a hotel captive portal blocks initial tunnel establishment, open a self-expiring 90-second login window (`sudo ./defsec/macos/shriek_macos_lockdown.sh travel-captive 90`), authenticate in a disposable browser profile, and let it auto-relock + flush states (or re-run `travel-on` immediately).
- When finished traveling, run `sudo ./defsec/macos/shriek_macos_lockdown.sh travel-off` to power off `en0` and return strictly to `--iface auto-wired --profile mullvad`.

---

### Step 2 — Purge Orphaned `ProtonVPN` SystemExtensions & Disable ~220 Apple XPC Services (2-Minute SIP Window)

 overrides written to `/var/db/com.apple.xpc.launchd/disabled*.plist` **persist after SIP is turned back ON**, and `/System` is never modified (Signed System Volume seal stays 100% intact):

1. Shut down Mac → hold **Power (Touch ID)** until *Loading startup options* → **Options** → **Utilities > Terminal**:
   ```bash
   csrutil disable
   reboot
   ```
2. Log in (while offline / behind PF wall) and run **one command**:
   ```bash
   sudo ./defsec/macos/shriek_macos_lockdown.sh phase2-sip-off
   ```
   *(Add `--keep-icloud` only if you want iCloud Drive / iMessage / FaceTime kept active; omitting `--keep-icloud` also disables `identityservicesd`, `apsd`, `cloudd`, and `bird` so Apple stops spawning `utun0..3` tunnels.)*
3. **Immediately** shut down → hold **Power** → **Options** → **Utilities > Terminal**:
   ```bash
   csrutil enable
   reboot
   ```

---

### Step 3 — Verify Post-Reboot Posture Before Starting Forensic Work

```bash
csrutil status                     # Must read: System Integrity Protection status: enabled.
systemextensionsctl list           # Must read: 0 extension(s)
ifconfig -l                        # Verify utun* count collapsed & awdl0/llw0 inactive
/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN   # Verify rapportd *:60202 is GONE
sudo ./defsec/macos/shriek_macos_lockdown.sh pf-status
./defsec/macos/shriek_macos_lockdown.sh audit
```

---

## Safety Rails (`never_disable` Allowlist)

[`services_catalog.json`](services_catalog.json) + [`xpc_triage.py`](xpc_triage.py) hard-refuse to disable **126 core system services**, including:
- **Boot / UI / Input**: `WindowServer`, `loginwindow`, `Dock.agent`, `Finder`, `SystemUIServer.agent`, `WindowManager.agent`, `hidd`, `pboard` (clipboard)
- **Crypto / Secure Enclave / Touch ID**: `biometrickitd`, `applekeystored`, `mobile.keybagd`, `prngseedd`, `SecurityServer`, `securityd*`, `secd`, `trustd*`, `CoreAuthentication*`, `LocalAuthentication*`, `tccd*`, `sandboxd`, `endpointsecurityd`, `MobileFileIntegrity`
- **Storage & Forensic Disk Mounting**: `apfsd`, `diskarbitrationd`, `diskimagesiod*`, `storagekitd`, `fseventsd`, `fskitd`, `unmountassistant*`
- **Core Plumbing & Local DNS Stub**: `configd`, `mDNSResponder.reloaded` (required for `getaddrinfo()`; multicast advertisements are silenced via `NoMulticastAdvertisements=YES` + PF multicast drop), `cfprefsd*`, `notifyd`, `lsd`, `runningboardd`, `accountsd`, `akd`.
