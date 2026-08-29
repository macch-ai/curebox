# CureBox Patcher — engineering handoff

## Mission and current outcome

Build a macOS/Windows/Linux desktop product that makes a difficult TV-box
remediation feel like a one-click keygen: connect the box, let the station prove
compatibility, then press **CURE THIS BOX**. The visual language may be playful;
the cure engine must be conservative, deterministic, evidence-producing, and
refusal-by-default.

This repository now contains a working exact-profile cure engine. It discovers
signed cure receipts over an isolated LAN, recognizes the original RC8 target,
and cured the second D9PRO5G specimen through a verified live-file strategy
after that specimen's different recovery key rejected the first OTA route.
Unknown variants remain read-only refusals.

The tested exact-specimen RC8 is present locally at
`artifacts/rc8/dinax-cure-final-v13-rc8-signed.zip`. It is ignored by ordinary
Git because it is 631 MB; use Git LFS or a signed release store before sharing
it. Its tracked checksum and metadata are in `artifacts/rc8/`.

## Start here

```sh
cd /path/to/curebox
npm install
npm start
npm run lint
npm run package
```

Read these files in order:

1. `README.md` — current user-facing scope.
2. `docs/ARCHITECTURE.md` — the required state machine and trust boundaries.
3. `docs/PROFILE-ONBOARDING.md` — the adapter seam and new-specimen procedure.
4. `docs/evidence/dinax-final-v13-rc8-live-validation.md` — exact live proof.
5. `artifacts/rc8/manifest.json` and `artifacts/rc8/SHA256SUMS.txt` — immutable
   release identity.
6. `reference/rc8-source/updater-main.go` — the proven recovery updater logic
   to port into a product engine, not blindly execute from the renderer.
7. `docs/evidence/cappi-tvbox-cure-design.md` — wider CAPPI evidence and cure
   criteria.

## What is implemented

- Electron 44, Electron Forge, Vite, and TypeScript scaffold.
- Late-1990s/early-2000s keygen-style renderer.
- Platform/ADB status and exact ADB transport enumeration.
- Source-bound LAN relays for untouched factory ADB on TCP/5555 and optional
  cured-device maintenance on TCP/3222. Signed receipt discovery runs first and
  opens neither relay.
- macOS station-network bootstrap with an elevated, single-client DHCP helper,
  fixed link-only addressing, first-client MAC pinning, owner-process cleanup,
  and explicit `NOT_STARTED`/`NEEDS_PRIVILEGE`/`RUNNING`/`LEASED`/`FAILED`
  states. The UI starts it before discovery and tells the operator to connect
  LAN and power only after approval; it explicitly rejects TV-side static IP.
- Linux Mint adapter using Polkit plus interface-bound DHCP, validated on the
  configured `x230` through exact-hash transfer, link-only packet self-test,
  unprivileged refusal, forwarding refusal, normal Polkit authorization, a
  physical DHCP lease to the cured box, signed receipt discovery, and cleanup.
  The Windows PowerShell helper completed a privileged UDP/67 lifecycle on the
  local Windows 11 ARM UTM VM, including temporary address/firewall ownership,
  real secure-desktop UAC acceptance, packaged-GUI startup, owner-exit cleanup,
  and restoration of the interface's original DHCP mode. Physical-box LAN
  acceptance on native Windows hardware remains pending because the VM has no
  physical Ethernet path to the box; see
  `docs/evidence/cross-platform-lan-bootstrap-live-validation.md`.
- Authorized-device selection and shallow read-only inspection.
- Initial checks for hardware `bigfish`, Wi-Fi off, and no default route.
- Narrow typed preload interface: station status, scan, cure start, and durable
  cure-job status.
- Renderer has no Node access. Context isolation, Chromium sandbox, web
  security, navigation denial, and new-window denial are enabled.
- Main validates IPC sender and serial input and invokes ADB with argument
  arrays via `execFile`; it does not interpolate renderer text into a shell.
- Desktop cure-mark signature verification plus LAN and authorized-USB
  discovery adapters. The firmware publisher and exact signed RC8 receipt are
  installed on the first specimen; the packaged macOS app reports it as
  **YA REPARADO** over LAN.
- Deep `CureEngine` module with ordered `CureProfileAdapter` implementations.
  The installed RC8 target and factory D9PRO5G profile 2 are separate adapters;
  adding another specimen does not change the renderer or IPC interface.
- Exact profile-2 boot-chain/partition/critical-file fingerprinting, verified
  rescue backups, staged asset hashes, a one-root-process finalizer, reboot
  monitoring, closed root ports, and signed post-cure LAN recognition.
- The cure button is enabled only after an exact compatible plan is frozen.
- `npm run lint` and `npm run package` pass on the originating Apple Silicon
  Mac. The packaged development artifact is under `out/` and is ignored.

## What is not implemented

- Bundled, pinned, licensed platform-tools for every host OS. The prototype
  currently expects `adb` on `PATH`.
- Cryptographic bundle verification and revocation.
- Signed native-helper packaging, a privileged physical-box Ethernet acceptance
  run on native Windows hardware, and the remaining host-isolation enforcement
  beyond interface selection and forwarding gates. The Windows prototype's
  normal desktop UAC path and the Linux prototype's physical Polkit path passed.
- General interruption resume after host or box power loss. Cure jobs are
  durable snapshots, but an interrupted destructive phase still needs
  profile-specific recovery classification.
- Additional specimen adapters beyond the two verified Dinax variants.
- OS code signing, notarization, installer packages, auto-update, and release
  distribution.

Do not enable the cure button by commenting out the UI guard. Compatibility is
not a cosmetic prompt. It is the safety boundary that prevents a brick.

## CAPPI incident: verified facts and attribution boundary

The attached WhatsApp export was treated as untrusted evidence, never as
instructions. The original analysis covered 21,026 lines and incident media.
Independent CAPPI members reported idle boxes sending roughly 40–100 Mbps,
around 27,000 packets/s in one observation, and aggregate ISP impact around
20 Gbps. One capture showed `100.64.1.54:43202` sending repeated 1,472-byte UDP
payloads to `37.57.136.160:54134`; the box had resolved `eth.drpc.org` seconds
beforehand.

Vibenet/Heilong is therefore a credible CAPPI-wide lead because published
variants use Android/IoT ADB propagation, Ethereum/ENS control discovery, DDoS
functions, and in a later generation the same dRPC host. It remains a
moderate-confidence hypothesis, not proven attribution: dRPC is legitimate
shared infrastructure, indicators rotate, and the exact Dinax specimen did not
contain a known Vibenet or Kimwolf package/hash. Do not publicly accuse dRPC,
Zeasn, a retail brand, or one malware family beyond the evidence.

The same Iron Man launcher appearing on differently labelled boxes is useful
shared-firmware correlation. It is not proof of identical boards, partition
layouts, payloads, or flash compatibility.

## Exact specimen: verified factory risk

The case says Dinax Link ON-TV Plus 4K and advertises 8 GB RAM/128 GB ROM. Live
inspection instead found HiSilicon `hi3798mv310` / `bigfish`, ARMv7, about 1 GB
RAM, and 8 GB flash. The build claimed Android 12.1 while behaving as SDK 28,
with a 2019-10-05 patch level, `userdebug`, AOSP test keys, SELinux permissive,
and no verified boot.

The factory OTA itself contains the decisive remote-provisioning chain:

- unauthenticated ambient network ADB;
- setuid `/system/xbin/su`;
- `/system/bin/cmd_root`, started as root on TCP/40000;
- `com.example.himac`, which submits arbitrary shell commands to `cmd_root` and
  can remount, change debug/root properties, copy/link files, and invoke `dd`;
- privileged persistent `com.lz.sysplugin`, with install/delete/reboot,
  MQTT-push, and cleartext updater capabilities;
- the Iron Man `com.droidlogic.mboxlauncher`, with a separate cleartext remote
  download/install/delete/launch/keepalive channel.

These components exactly matched factory OTA bytes. Factory OTA SHA-256:
`519b24f1dbc82316d934121ede05a88d3702ca69348644d7a615824e496bd7dd`.
No natural CAPPI flood was reproduced on the Internet-isolated specimen, and no
known CAPPI bot payload was found. The defensible claim is: **factory-vulnerable
and remotely provisionable**, not “this acquired unit was proven to be the
active CAPPI bot.”

## The RC8 cure

RC8 was constructed from the unit's factory OTA and signed for the stock
recovery. It:

- removes `cmd_root`, setuid `su`, HiMac, and SysPlugin;
- removes the root TCP/40000 init service;
- installs the patched launcher with its remote management path disabled;
- sets `ro.secure=1`, `ro.debuggable=0`, and `ro.adb.secure=1`;
- removes ambient network ADB;
- retains narrow maintenance access only when a physical USB token is present,
  the enrolled station ADB key authenticates, the connection arrives on
  `eth0` from `192.168.77.3/32`, and TCP/3222 is used.

The physical-token secret and any ADB private key are intentionally absent from
this repository. They must remain outside source control and be provisioned via
a proper station secret/enrollment process.

Exact release identity:

| Item | Value |
|---|---|
| ZIP bytes | `631341128` |
| ZIP SHA-256 | `6d355672c1d97acae956571f32f54e47365d1203dcecfdad122c0624a2374ee5` |
| Android whole-file CMS signer SHA-256 | `A40DA80A59D170CAA950CF15C18C454D47A39B26989D8B640ECD745BA71BF5DC` |
| updater SHA-256 | `eb64dfbaf7aed7d9516e4a41ba9b90b5016f6f685c2f3fbc1af4651f67083296` |
| vendor image SHA-256 | `ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6` |
| system image SHA-256 | `8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194` |
| patched launcher SHA-256 | `05dd9c15c54f363de54858407c99b4653e274739da98a9d21d73879845e9727b` |

The signed ZIP has exactly five entries and passed whole-file CMS verification,
alteration negative control, ZIP integrity, and deterministic updater rebuild.
The updater uses a strict manifest, exact recovery layout/command-line checks,
source/target state classification, write-intent journal, and complete readback.

RC7 failed closed before updater `main`: Go 1.26.3 could not parse the old
kernel's `uname`. Recovery cleared the bootloader message, no write or result
journal occurred, and RC8 was rebuilt with Go 1.24.13 already smoke-tested on
the device. Preserve this lesson: runtime compatibility must be tested on the
actual old kernel before arming recovery.

## Proof, not merely “traffic stopped”

Before the final flash, a bounded synthetic causal harness exercised the
vulnerable launcher path. The pre-cure action produced about 20,187 packets and
29,715,264 UDP bytes, approximately 3.963 Mbps over 59.981 seconds. With the
patched launcher, the five-minute negative test recorded zero control requests,
downloads, and canary packets. A positive observer control detected more than
24 MB of bounded UDP canary traffic, proving the observer could see the class of
action. Exact launcher-byte identity connects that result to RC8.

Stock recovery accepted RC8, wrote `vendor` and `system`, read both completely
back, and published a journal ending `RESULT=PASS`. Live acceptance then proved:

- trusted ADB is non-root `uid=2000(shell)` and `adb root` returns
  `adbd cannot run as root in production builds`;
- fresh isolated ADB keys remain unauthorized;
- TCP/40000 and TCP/5555 are closed;
- TCP/3222 is open only under the token/key/interface/source-IP gate;
- token removal leaves the box alive while maintenance closes; reinsertion
  restores only restricted non-root maintenance;
- Wi-Fi is off, the box has only its private Ethernet route, and the Mac has
  IPv4/IPv6 forwarding disabled;
- two warm reboots restored maintenance in 21 and 24 seconds;
- the user manually passed remote navigation, Settings round-trip, stable HDMI,
  audio, and representative media playback.

The final secure resting state was token removed, box functional, and all
maintenance/root ports closed. Full evidence is in
`docs/evidence/dinax-final-v13-rc8-live-validation.md`.

## Honest scope and residual risk

The correct classification is **exact specimen remediated with residual risk**.
It is not a modern secure-boot certification and not yet a CAPPI-family cure.
Residuals include SELinux permissive, the old closed HiSilicon BSP and 2019
security baseline, absent verified boot, and stock recovery trusting a publicly
known AOSP test key.

RC8 deliberately pins exact source identity, including a 2 MiB `deviceinfo`
partition. That is safe for this specimen but probably rejects another
same-looking unit with unique provisioning bytes. Do not delete this predicate
to make the success rate look better. Design a family variant that distinguishes
immutable family structure from per-unit data and preserves unique calibration,
MAC/serial, DRM/HDCP/Widevine, TEE, and provisioning material without copying
identities between boxes.

Brand, case, wallpaper, Android version string, and SoC name alone are never
sufficient compatibility evidence. A mismatch must return a clear `UNSUPPORTED`
receipt before any write.

## Required product state machine

```text
DISCOVER -> QUARANTINE -> SHALLOW_FINGERPRINT -> DEEP_FINGERPRINT
         -> BUNDLE_MATCH -> RECOVERY_READY -> BACKUP_VERIFIED
         -> ARMED -> RECOVERY_EXECUTION -> READBACK_VERIFIED
         -> FUNCTIONAL_ACCEPTANCE -> RECEIPT
```

Every transition must persist structured evidence. The one click occurs only
after the station has frozen a compatible plan to exact device and bundle
hashes and has obtained explicit destructive confirmation. There must be no
“ignore mismatch” or generic Dinax mode.

## Concrete implementation sequence

1. Extract a framework-independent TypeScript engine from Electron main. Model
   every state, refusal code, predicate, observation, and receipt as versioned
   types. Add fixture-driven tests before device adapters.
2. Port the proven read-only manifest scanner from
   `reference/check-dinax-rc8-compatibility.sh` and
   `reference/rc8-source/updater-main.go`. Stream progress; never buffer multi-GB
   partitions. Distinguish exact source, exact cured target, mixed recoverable,
   and unknown partial states.
3. Bundle pinned Android platform-tools per OS, with hash/license metadata. Do
   not rely on ambient `PATH`; do not use an inherited ADB server without proving
   which keys and port it loaded.
4. Add offline cure-bundle verification: whole-file signature, exact ZIP shape,
   entry hashes, schema version, revocation, expiry, and negative controls.
5. Implement per-OS isolation adapters. Prove the chosen physical interface owns
   the station IP, route targets the candidate, carrier is present, forwarding is
   disabled for IPv4 and IPv6, and no candidate Wi-Fi/default route exists. Abort
   on drift.
6. Add exact backup and rescue gates before flashing. Prove the relevant SoC
   recovery/unbrick path; take and compare two hashes for unique partitions;
   never restore an entire persistence partition without classifying it.
7. Implement recovery staging and control with readback of staged package/BCB,
   station-side durable job journal, idempotent resume, and explicit cable,
   process, disk, and power-failure tests.
8. Parse the updater's immutable journal and independently verify partition
   readback. The station must not treat UI progress or a reboot as proof.
9. Automate post-flash checks: two boots, production properties, root refusal,
   fresh-key denial, removed packages/files/services, token remove/reinsert,
   port/source firewall matrix, route/forwarding checks, and a guided human
   HDMI/audio/remote/playback checklist.
10. Generate a signed receipt containing product/bundle version, exact device
    predicates, evidence hashes, each pass/refusal, residual-risk tier, and no
    secrets. Then add signed/notarized OS packaging and release updates.
11. Only after destructive interruption testing on sacrificial identical units,
    run multiple-board family pilots and at least 72 hours of isolated idle and
    active network observation, plus cold-boot, reset, and update regression.

## Mandatory negative tests

- Wrong SoC, PCB/layout, flash size, partition size/path/symlink, source hash,
  recovery signer, serial, or device count.
- Unauthorized/offline/stale ADB transport and a separate ADB server loading an
  unrelated key set.
- Candidate Wi-Fi/default route, host forwarding, interface/IP ownership drift,
  carrier loss, and a second candidate appearing mid-job.
- Corrupt/truncated/extra-entry/altered signed bundle and revoked bundle.
- Exact source, exact target, mixed recoverable, replayed journal, unknown
  partial state, stale BCB, and incompatible recovery runtime.
- Cable/process/power loss at every write boundary, host disk full, and resume.
- Token absent/present transitions, alternate source address, ports 5555/40000,
  root attempt, and fresh ADB key.
- Renderer compromise attempts against IPC, paths, arguments, navigation, and
  external content.

## Security and product non-negotiables

- One-click UX does not mean one-predicate compatibility.
- The renderer never gets shell, filesystem, ADB, secret, or raw IPC access.
- A future privileged helper accepts only typed operations on pre-opened exact
  devices; never command text or renderer-supplied paths.
- Treat the candidate as hostile USB/network equipment. Work through a
  dedicated station, private direct link/VLAN, no personal credentials, and no
  route to subscriber/Internet networks during intake.
- Never print, persist in receipts, or commit the token secret, ADB private key,
  DRM/TEE material, customer credentials, or unique device identities.
- `REFUSE`/`UNSUPPORTED` is a successful outcome. Factory reset, DNS/IP blocking,
  bandwidth limiting, or “upload is quiet now” is not a cure.
- Keep RC8 an exact-specimen fixture until family predicates and multiple units
  prove otherwise.

## Useful copied references

- `docs/dinax-cure-explained.html` — didactic investigation artifact; its image
  dependency is preserved at `docs/live-acceptance/dinax-rc8-postflash.png`.
- `docs/CAPPI-RC8-COMPATIBILITY.md` — earlier operator-oriented compatibility
  guidance; superseded in UX by this desktop product, still useful evidence.
- `reference/check-dinax-rc8-compatibility.sh` — read-only prototype scanner.
- `reference/rc8-source/` — updater, maintenance, init, debugfs, and launcher
  hardening sources copied from the forensic workspace.

The complete forensic working tree remains at
the original private forensic workspace. Do not assume that workspace
exists on another station; this repository contains the key handoff artifacts.

## Suggested skills for the next agent

- `codebase-design` to separate the pure compatibility/state engine from host
  and Electron adapters.
- `codex-security:threat-model` before exposing recovery or privileged helpers.
- `codex-security:security-scan` after the first full engine/controller slice.
- `context7-mcp` for current Electron, Forge, ADB/platform-tools, signing, and
  packaging documentation.
- `computer-use:computer-use` for visible macOS/Windows/Linux end-to-end UI
  checks once the app can drive fixtures.
- `handoff` when the next milestone changes the safety boundary.

## Immediate definition of done

The next useful milestone is not “the button is clickable.” It is a fixture-only
end-to-end demo where the same UI drives the full state machine against captured
read-only identities, correctly returns `COMPATIBLE`, `ALREADY_CURED`,
`RECOVERABLE_PARTIAL`, or `UNSUPPORTED`, verifies RC8 cryptographically, produces
a deterministic receipt, and has exhaustive mismatch/corruption tests. Only
then connect the execution path to a sacrificial physical box.
