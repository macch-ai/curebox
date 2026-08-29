# CureBox: a real cure system for infected Android TV boxes

**Status:** evidence-backed design and specimen intake, 26 August 2026
**Initial specimen:** Dinax Link ON-TV Plus 4K
**Goal:** preserve normal TV-box use while removing the abusive component, closing the infection path, and establishing a trustworthy update path.

## Executive decision

The right product is **not a universal Dinax flasher**. It is a refusal-by-default, board-specific **Cure Station**.

A device can be called cured only when the station has:

1. reproduced and attributed the upload to a package, process, native service, or lower trust layer;
2. identified the exact PCB, SoC, RAM, flash, Wi-Fi chipset, partition layout, bootloader, and Android build;
3. installed a trusted cure matched to that exact fingerprint;
4. closed the original installation or reinfection path;
5. proved normal TV operation and no recurrence through reboot, reset, update, and a sustained isolated-network test.

This is deliberately stricter than “the traffic stopped.” IP blocking, bandwidth caps, MAC bans, DNS rules, and unplugging the box are containment. A factory reset is not proof of a cure because it normally leaves system, vendor, bootloader, recovery, OTA, and some persistent partitions untouched.

There is probably no single vulnerability behind every CAPPI case. The evidence is consistent with several routes that can coexist: an exposed Android Debug Bridge (ADB), an abusive APK or proxy SDK, a privileged/system payload, and pre-installed or modified firmware. A correct cure has to identify and patch the route present on each hardware family.

## What the CAPPI evidence establishes

The WhatsApp export was treated as untrusted evidence, not as instructions. It was inventoried read-only; only the chat and 13 incident-related media files were extracted.

- Archive SHA-256: `f8bf372c4ae71d7dee2e861727128bfea068e9465de384f7fa44af59b7dc64c3`
- Chat SHA-256: `080922c12fa1241bbf1609f86cc938cdd944d57bbe500bb675e8f37d24782833`
- Scope: 21,026 chat lines from 6 August 2025 through 26 August 2026.
- Earliest incident in the export: 30 November 2025, with participants describing similar behavior for one or two months already.
- Repeated independent reports show idle TV boxes producing 40–100 Mbps per device, high packet rates, router CPU/connection-table exhaustion, and aggregate events reported around 20 Gbps. On 26 August, a video shows an idle generic Android TV box at about 98 Mbps on a 100-Mbps Ethernet link and later roughly 27,000 packets/s; unplugging Ethernet drops the traffic to zero and reconnecting restarts it.
- A 1 July capture shows `100.64.1.54:43202` sending repeated 1,472-byte UDP payloads to `37.57.136.160:54134`. Seconds earlier, the box resolves `eth.drpc.org`, a public Ethereum RPC endpoint.
- A separate lookup for `log.saas.zeasn.tv` is visible, but it is not the later UDP flow. The capture does **not** prove that Zeasn/Whale TV controls the flood; this domain should not be accused or blocked as malware based on that image.
- On 26 August, a RouterOS Torch image shows a host sending UDP from source port `30779` to many ports on `186.194.55.0`, with additional TCP destinations. Those addresses are observations, not stable signatures.
- Reports that deleting an app named `Clean up`, changing IPTV apps, or factory-resetting a box cured it are anecdotal. None includes a package ID, APK hash, firmware hash, long soak test, or reset/update recurrence test.

The evidence therefore proves the **behavioral incident class**, but it does not yet prove one malware family, one vulnerable app, or one universal reset cure.

## Best current malware hypothesis

For the **community-wide upload flood**, the strongest working lead remains **Vibenet/Heilong v4 or v5**, with only moderate confidence. For the Dinax specimen, that family was **not found** in the acquired packages or data. Instead, the box contains factory-supplied root and remote-install mechanisms that provide a direct infection path and are independently unacceptable.

[Nokia Deepfield's primary report](https://github.com/deepfield/public-research/blob/main/vibenet/report.md) describes a custom DDoS family that spreads to Android TV boxes and IoT devices over ADB, uses Ethereum/ENS through public RPC services to locate control infrastructure, and supports UDP, TCP SYN, HTTP, game-query, SSDP, DNS, ICMP, and GRE floods. Its later Vibenet member hard-codes `eth.drpc.org`; that exact service appears immediately before the CAPPI UDP stream. The timing also fits known ARM Android Vibenet builds first seen in April–May 2026.

That is a strong hunting lead, not attribution. dRPC is a legitimate shared service. The analyzed newer Vibenet v2 sample is x86-64 and resolves providers with DNS-over-HTTPS, whereas the likely Dinax hardware is ARM and the CAPPI image shows ordinary DNS. The specimen could contain an earlier Android Vibenet line, a different build, Kimwolf, CECbot, another Ethereum/ENS-using bot, or a separate abusive proxy/P2P component.

Verified Vibenet Android indicators from Deepfield's [machine-readable IOC set](https://github.com/deepfield/public-research/tree/main/vibenet/iocs):

| Generation | Package/file | SHA-256 |
|---|---|---|
| v1 | `com.android.tv.support` APK | `f3b927cad2739bc0a0f2d5a6f8f72e552ab0685149b58b8ff3e25fd8fce0a3fe` |
| v1 ARM32 | `libsupport.so` | `d3c34baf4731aeffc5be0d1b6d2eb4ca4bddf35af1a1a79877bdc687189f857f` |
| v1 ARM64 | `libsupport.so` | `82c2387197cee0a38d2db61d2d434702bc7803f6b09d7fc72f0f7ca5295e1a8d` |
| v4 | `com.google.android.system.service` APK | `0c1ca5cafd88b996617299733b0b4305bf901fe8ca097d0d309071e6fc2492c9` |
| v4 ARM32 | `libkys.so` | `22126b78d2e1d3939b32faa40b7bb29b8f849a7b489d31fe0d664de7fd8e558b` |
| v4 ARM64 | `libkys.so` | `af67e1b8f8b568bd86b790e98c74a40cb4492d152ee0b57ea9fa01c3efb60545` |
| v5 | `com.android.system.ui.support` APK | `73021a747bab23a60469f89a42ac4ff2a3d3531cd9d2f3d8816f1d97b46f6551` |

V5 is reported with at least eight persistence mechanisms. These exact package and file hashes should be hunted on the specimen, alongside behavioral attribution; their absence would not clear the device because builds and hashes change.

Other credible leads are:

- **Kimwolf v7:** Android-TV targeting, ADB propagation, Ethereum/ENS control discovery, and UDP/TCP/HTTP2 floods. Its published RPC list does not include `eth.drpc.org`, so the attached capture currently fits Vibenet somewhat better. See [Unit 42](https://unit42.paloaltonetworks.com/kimwolf-v7-botnet-malware/).
- **CECbot and the proxy-to-ADB ecosystem:** [Nokia Deepfield](https://github.com/deepfield/public-research/blob/main/cecbot/report.md) and [Synthient](https://synthient.com/blog/a-broken-system-fueling-botnets) document DDoS payload delivery through residential-proxy access to unauthenticated ADB.
- **BADBOX/abusive proxy SDKs or supply-chain software:** these strongly explain idle relay traffic and can provide the path used to reach local ADB. Google and HUMAN describe large populations of uncertified AOSP devices affected through supply-chain and unofficial-app routes: [Google](https://blog.google/innovation-and-ai/technology/safety-security/google-taking-legal-action-against-the-badbox-20-botnet/) and [HUMAN Security](https://www.humansecurity.com/learn/blog/satori-threat-intelligence-disruption-badbox-2-0/).
- **An IPTV app's own P2P or proxy component:** plausible for some earlier cases, but insufficient by itself to explain the demonstrated idle high-rate UDP flood unless that component is abusive or compromised.

## Current Dinax specimen: what is verified

The retail product is a **Dinax Link ON-TV Plus 4K**, but its hardware contradicts the case label. Live inspection identifies a HiSilicon `hi3798mv310` / `bigfish` ARMv7 platform with approximately **1 GB RAM and 8 GB flash**, not the advertised 8 GB RAM and 128 GB ROM. Its build claims Android 12.1 while exposing SDK 28 behavior, a 2019-10-05 security patch, `userdebug`, public AOSP test keys, SELinux permissive mode, and no verified boot.

The Mac controls it over a direct, Internet-isolated Ethernet link at `192.168.77.2:3222`. The firmware intentionally enables unauthenticated network ADB. Root is available through `/system/xbin/su`, and `init.bigfish.rc` starts `/system/bin/cmd_root` as root on TCP port 40000.

The decisive findings are supply-chain components present in the factory OTA:

- `com.example.himac` connects to `127.0.0.1:40000` and submits arbitrary shell commands to `cmd_root`. Its methods remount `/system`, change root/debug properties, copy files, create links, write device information, and invoke raw `dd` operations.
- `com.lz.sysplugin` is a persistent, system-UID, packed updater with privileged install/delete/reboot capabilities, MQTT push functionality, and cleartext update endpoints under `launch.diyoucloud.com`.
- `com.droidlogic.mboxlauncher`, the visible Iron Man launcher, contains a separate cleartext remote application-management channel. Remote responses can select packages, download URLs, actions, install modes, deletion, launch, and keep-alive behavior. Its fallback hosts include `sspadp.com`, `pvs1.xyz` through `pvs4`, `googlevpi.com`, and `192.99.215.40:6960`.

These files exactly match the copies embedded in the factory `update.zip`; they are not later-installed malware. The factory OTA SHA-256 is `519b24f1dbc82316d934121ede05a88d3702ca69348644d7a615824e496bd7dd`.

No known Vibenet/Kimwolf package or native filename was found in this specimen, and all eight data-installed APKs match their factory-preinstall sources. No active upload bot was reproduced while the device was isolated. The correct conclusion is therefore: **this unit is factory-vulnerable and remotely provisionable, but the present acquisition does not prove that it currently carries the CAPPI flood payload**.

The launcher was rebuilt with its remote-update activities, receivers, and services disabled, then signed with the exact factory platform certificate. A reversible live installation survived reboot; the Iron Man home screen, Settings, and YouTube remained functional. Disabling SysPlugin and HiMac also preserved normal UI operation. Package-disable alone is not the permanent cure because HiMac relaunched once after reboot; the firmware cure removes the binaries and their root server.

A two-stage signed cure has now been constructed from the box's own factory OTA:

1. **Audit stage:** replaces only `system`; removes `cmd_root`, setuid `su`, HiMac, and SysPlugin; removes the `cmd_root` init service; installs the patched launcher; deliberately retains isolated ADB for post-flash validation.
2. **Final stage:** repeats the cured `system`, sets production/debug properties, and patches `vendor` to disable network ADB ports. This deliberately does not modify bootloader, recovery, TEE, DRM, bootargs, or device-specific partitions.

Both ext filesystems pass offline consistency checks. Both OTA ZIPs are signed with the same AOSP test key accepted by this recovery; ZIP integrity passes, and every Brotli payload expands to its exact patched-image SHA-256. Before flashing, 17 device-specific boot/provisioning/recovery partitions were acquired read-only and hashed (260 MB total).

## Cure Station architecture

```text
quarantine -> fingerprint -> attribute -> select signed cure bundle
           -> acquire/verify backup -> patch or reimage -> harden
           -> functional + network validation -> cure certificate
```

### 1. Quarantined intake

The station uses a dedicated isolated VLAN or direct lab link with packet capture, no route to subscriber networks, and no personal Google/IPTV credentials. It records consent, case photos, labels, timestamps, screen state, capture hashes, and every command. An infected box is never trusted as a USB peripheral of a daily-use computer.

### 2. Exact hardware and trust-chain fingerprint

The hardware family ID must include:

- SoC and PCB revision;
- real DRAM size/configuration;
- eMMC/NAND model, geometry, and capacity;
- Wi-Fi/Bluetooth chipset;
- device-tree hash and partition table;
- bootloader, recovery, Android build fingerprint, kernel, security patch level;
- Android Verified Boot state, signing keys, and current partition hashes.

Every cure bundle carries predicates for all of these. Any mismatch aborts before the first write.

### 3. Attribution engine

The station correlates captured flows to sockets, UID, process, package, APK signing certificate, install source, services, boot receivers, jobs, device-admin/accessibility/VPN privileges, mounts, SELinux state, and system modifications. It hashes every APK and native ELF and compares both exact and behavioral indicators for Vibenet, Kimwolf, CECbot, Vo1d/BADBOX, and unknown payloads.

Controlled transitions—safe mode if supported, package force-stop/disable, reboot, and only later a data wipe—establish which trust layer owns the traffic. Destination IPs and domains rotate, so they are supporting evidence rather than the cure key.

### 4. Cure decision gate

| Proven cause | Real cure |
|---|---|
| Ordinary third-party APK/SDK | Remove its data and binary, replace it with a verified clean build, revoke device-admin/accessibility/VPN/unknown-source privileges, and close its installation route. |
| Insecure network ADB or management service | Remove the payload, disable unauthenticated/network ADB, clear old authorizations, ship a secure non-debug build, and prove that the route cannot reinstall it. |
| Privileged APK, native daemon, modified `init`, or behavior surviving a data wipe | Replace every affected executable partition from a trusted image; format tainted userdata/metadata; verify all bytes by readback. |
| Stock image itself contains the component | Obtain a fixed vendor image or build a clean board-specific AOSP/BSP image with audited blobs and a controlled update channel. |
| Behavior survives a verified complete reimage | Investigate bootloader, recovery, OTA, `persist`/factory data, peripheral firmware, or a poisoned reference image; do not certify. |
| Cause or trustworthy image remains unavailable | Mark the unit unsupported; replacement is the only honest permanent cure. |

If the exact IPTV application the customer wants to keep contains the abusive SDK, “keep this binary” and “cure the box” are mutually exclusive. The service needs a clean rebuilt client, a verified alternative app, or supported replacement hardware.

### 5. Signed cure bundle and recoverable executor

Each family-specific bundle contains:

- exact hardware predicates and supported input hashes;
- images, expected write/readback hashes, and partition actions;
- a narrow preservation map for unique calibration/provisioning data;
- rescue artifacts and an interruption-recovery procedure;
- postconditions, test plan, residual-risk tier, bundle ID, revocation state, and an offline project signature.

Before writing, the station establishes an unbrick path—vendor recovery, SoC loader/MaskROM, or UART—and makes two matching, hashed raw acquisitions. It preserves device-specific Wi-Fi calibration, MAC/serial data, DRM/HDCP/Widevine and TEE provisioning where possible, but never copies those identities between boxes. It must not blindly restore an entire `persist` partition because that partition may also carry persistence.

For this specimen, recovery and partition logic must target HiSilicon `hi3798mv310` and the verified `f9830000.himciv200.MMC` partition map. Rockchip procedures for similarly branded boxes are incompatible and could brick it.

### 6. Firmware standard and hardening

Best case is an exact board-revision-specific, vendor-signed fixed image with source/build provenance and a secure OTA channel. A vendor signature proves origin, not cleanliness, so it still requires static and dynamic analysis.

A custom image should use pinned AOSP/BSP sources, the minimum audited proprietary blobs, an SBOM, reproducible builds where feasible, offline signing, and a transparency/revocation log. Long-term required postconditions include:

- no unauthenticated or TCP ADB;
- USB debugging off by default and old ADB authorizations cleared;
- production/non-debug properties, no unauthorized root or `su`;
- SELinux enforcing;
- no unapproved admin, accessibility, VPN, app-store, installer, or launcher privileges;
- Verified Boot/dm-verity and rollback protection where the hardware supports them;
- signed updates only, from a controlled channel;
- unknown-source installation off by default.

The first Dinax cure is intentionally classified **remediated with residual risk**, not fully certified: enforcing SELinux on this old vendor build caused policy denials during analysis and is unsafe to turn on without a complete policy regression pass; the bootargs still disable verification; the firmware remains on a 2019 security baseline; and the public recovery signing key is not a trustworthy product update root. The cure removes the demonstrated remote-code and root mechanisms without pretending that it modernizes the closed HiSilicon BSP.

Official Android documentation confirms that normal USB ADB requires debugging to be enabled and, on modern Android, an accepted RSA authorization; [ADB documentation](https://developer.android.com/tools/adb). Bootloader unlocking and fastboot flashing can erase user data, and require an exact compatible image; [AOSP flashing documentation](https://source.android.com/docs/setup/test/running).

### 7. Acceptance and cure certificate

A unit earns **Certified cured** only if:

- the pre-cure behavior was reproduced and attributed;
- the hardware match and raw backup are verified;
- every installed executable byte matches the approved manifest;
- the original persistence and reinfection route is closed;
- HDMI modes, audio, Ethernet, Wi-Fi, Bluetooth, remote/IR, USB, suspend/wake, lawful streaming, DRM level, and signed update behavior pass;
- at least 72 hours of isolated idle/active testing—preferably a seven-day family pilot—shows no proxy relay, scanning, unexplained sustained upload, or recurrence after reboot;
- power-cycle, factory-reset, and signed-update regression tests do not restore it;
- an interrupted-flash recovery has already succeeded on a sacrificial identical unit.

“Zero upload” is not the threshold: DNS, NTP, streaming acknowledgements, and legitimate keepalives exist. The baseline must come from clean reference devices of the same family, with process ownership for every material flow.

The station reports one of three honest outcomes:

- **Certified cured:** trusted image, cause removed, vector closed, verified boot/update lifecycle validated.
- **Remediated with residual risk:** observed payload removed, but the old boot chain, unlocked loader, unverifiable blobs, DRM constraints, or insecure update lifecycle remains.
- **Unsupported:** no trustworthy image or recoverable trust chain; replace the hardware.

## Constraints that cannot be engineered away

Without Dinax/OEM source, exact board support, and signing cooperation, a custom image may preserve HDMI, Ethernet, Wi-Fi, remote control, and ordinary apps but lose Widevine level, HDCP keys, Netflix certification, or other DRM functionality. A locked vendor bootloader may refuse a custom OTA; an unlocked one may not provide a durable root of trust. Closed Wi-Fi/GPU/TEE blobs cannot be proven clean merely by reflashing them.

So a permanent cure is technically possible only for board families for which a trustworthy build and recovery path can be established. Promising every customer that every clone can be cured while retaining every service would be false. The Cure Station's refusal state is part of the security design.

## Exact next step for this specimen

The read-only evidence phase, live reversible validation, cure build, payload verification, and device-specific backups are complete. The remaining checkpoint is materially destructive: install the signed **audit-stage OTA** through the verified recovery, reboot, remove the temporary `/data` launcher update so the patched system copy is actually exercised, and validate HDMI, audio, remote, Ethernet, Wi-Fi, Settings, YouTube, package inventory, sockets, root absence, and reboot behavior.

Only after that audit passes should the **final-stage OTA** be installed. Its acceptance test must confirm that ports 3222/5555 and 40000 are closed, ADB is unavailable, the removed system packages do not return, the normal launcher still works, and no unexplained upload appears during a sustained isolated-network soak.

The cure packages must never be offered by retail brand/model name alone. A production tool must first confirm the exact HiSilicon SoC, partition geometry, build fingerprint, factory-image hash, and recovery key. Any mismatch is a hard refusal.

## Prototype roadmap

1. **Dinax evidence phase:** reproduce and attribute the current specimen; identify the physical board and boot chain.
2. **Recovery phase:** acquire two verified dumps and prove an unbrick path on an identical sacrificial unit.
3. **Image decision:** secure a clean vendor image, build a board-specific image, or mark the family unsupported.
4. **Single-unit cure:** issue one signed exact-match bundle and run the full acceptance suite.
5. **Family pilot:** test every observed PCB/flash/RAM/Wi-Fi variant; stop on unexplained mismatches.
6. **ISP rollout:** locked service stations, serial-scanned jobs, signed audit reports, encrypted evidence, bundle revocation, and separate counts for certified, residual-risk, recovered failure, and unsupported devices.
7. **Lifecycle:** signed updates and continuous regression testing. Without this, the first successful flash is cleanup, not a durable cure.
