# Dinax final v13 RC8 live validation

Status: **EXACT-SPECIMEN LIVE ACCEPTANCE PASS — REMEDIATED WITH RESIDUAL RISK**

Date: 27 August 2026

Scope: the single captured Dinax Link ON-TV Plus 4K specimen on the verified
HiSilicon `hi3798mv310` / `bigfish` partition layout. This is not evidence that
every Dinax-labelled box, every visually identical box, or every CAPPI incident
uses the same hardware or payload.

## Signed candidate actually installed

- Package: `work/dinax_forensics/cure_build/cure_update_v13_rc8_package/dinax-cure-final-v13-rc8-signed.zip`
- Bytes: `631341128`
- SHA-256: `6d355672c1d97acae956571f32f54e47365d1203dcecfdad122c0624a2374ee5`
- Android whole-file CMS signer SHA-256: `A40DA80A59D170CAA950CF15C18C454D47A39B26989D8B640ECD745BA71BF5DC`
- Whole-file CMS verification: PASS
- Altered signed-content negative control: PASS
- ZIP integrity and exact five-entry shape: PASS
- All ZIP entry timestamps: `2009-01-01 00:00:00`

| Entry | SHA-256 |
|---|---|
| `META-INF/com/android/metadata` | `ef9b81b76195ffd11d7a0148fccb9dc81a5e39a3623571434d1ef7b24977c18d` |
| `META-INF/com/google/android/update-binary` | `eb64dfbaf7aed7d9516e4a41ba9b90b5016f6f685c2f3fbc1af4651f67083296` |
| `META-INF/com/android/otacert` | `a4384ba815b9499a5ce349b4e33c1755278873fe2eac150a068823f526e6dbde` |
| `vendor.img` | `ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6` |
| `system.img` | `8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194` |

The updater was built twice to identical bytes with Go 1.24.13. `go vet`, 100
repeated test runs, the race detector, and coverage execution passed. A harmless
real-device runtime smoke test reached the updater's controlled argument-count
refusal on the specimen before recovery was armed.

## Recovery result

The signed package verified in stock recovery. The updater pinned the exact
source partition identity before writing, verified both complete image payloads,
then wrote and read back `vendor` and `system`. Its init-owned published journal
is root-owned, shell-readable, and ends with:

```text
READBACK partition=vendor bytes=419430400 sha256=ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6 status=PASS
WRITE partition=system bytes=1782579200 sha256=8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194 status=PASS
READBACK partition=system bytes=1782579200 sha256=8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194 status=PASS
RESULT=PASS
```

The earlier RC7 package failed closed before its updater `main` function because
the Go 1.26.3 runtime could not parse this old kernel's `uname`. Recovery cleared
the bootloader message; no partition write or result journal occurred. RC8 was
rebuilt with the exact Go 1.24.13 toolchain already proven on this device. This
incident is retained because a safe failure is part of the recovery evidence.

## Live security acceptance

Verified after the flash and again across two warm reboots:

| Check | Result |
|---|---|
| Android completed boot | PASS |
| Trusted station key | PASS, `uid=2000(shell)` / `u:r:shell:s0` |
| `adb root` | PASS, refused: `adbd cannot run as root in production builds` |
| Fresh unrelated ADB keys | PASS, transport remained `unauthorized`; shell denied |
| `ro.secure` / `ro.debuggable` / `ro.adb.secure` | PASS: `1` / `0` / `1` |
| Persistent TCP ADB | PASS: `persist.adb.tcp.port=-1` |
| Token-gated maintenance ADB | PASS while token present: TCP/3222 |
| Physical token removal | PASS: live box remained reachable by ICMP while TCP/3222 closed and fresh ADB connect failed |
| Physical token reinsertion | PASS: trusted non-root ADB restored; alternate source and ports 5555/40000 remained closed |
| Maintenance firewall from `192.168.77.3` on `eth0` | PASS, accepted |
| Same port from `192.168.77.1` | PASS, timed out |
| TCP/5555 and TCP/40000 | PASS, closed |
| Box Wi-Fi | PASS, off |
| Box routes | PASS, only `192.168.77.0/24 dev eth0` |
| Mac IPv4 and IPv6 forwarding | PASS, `0` / `0` |
| First reboot | PASS, maintenance returned in 21 seconds |
| Second reboot | PASS, maintenance returned in 24 seconds |
| Recovery journal after both reboots | PASS, retained `RESULT=PASS` |

The fresh-key test was repeated with an explicitly isolated ADB server using
`-P 5041` and auth tracing. It loaded only two newly generated key fingerprints,
received `failed to authenticate`, showed the device as `unauthorized`, and was
denied a shell. An earlier attempt that used `ADB_SERVER_PORT` was rejected as
invalid evidence because this Mac ADB build ignored that environment variable
and reused the trusted default server.

## Removed attack surface and causal link

Live inspection after both reboots confirms:

- `com.example.himac`: absent;
- `com.lz.sysplugin`: absent;
- `/system/xbin/su`: absent;
- `/system/bin/cmd_root`: absent;
- TCP/40000 root-command server: closed;
- only TCP/3222 listens, and only under the physical token/key/source-IP gate;
- active home component: `com.droidlogic.mboxlauncher/.Launcher`;
- launcher APK SHA-256:
  `05dd9c15c54f363de54858407c99b4653e274739da98a9d21d73879845e9727b`.

That launcher hash is byte-for-byte identical to the patched launcher that
passed the earlier isolated five-minute causal acceptance harness:

```text
NEGATIVE PASS seconds=300 control_requests=0 downloads=0 canary_packets=0
POSITIVE PASS observer=sensitive bounded_canary=yes
RESULT=PASS causal_loader_negative=yes observer_positive=yes cleanup=yes mac_online=yes
```

The positive control delivered more than 24 MB of bounded UDP canary traffic,
proving that the observer would have detected the synthetic CAPPI-class action.
RC8's production ADB intentionally cannot rerun the privileged cage and packet
capture; instead, exact launcher-byte identity connects the prior causal result
to the final image.

## Functional evidence

The system launcher is running after the flash and after two reboots. A captured
1920 x 1080 screenshot shows the expected Iron Man home screen. Settings and the
launcher had already passed reversible pre-flash tests with these exact launcher
bytes.

On 28 August 2026, the user confirmed at the TV that the requested manual
checklist works: physical remote navigation, opening Settings and returning
home, stable HDMI picture, and representative media playback/audio. This is a
human acceptance result rather than an instrumented DRM, HDMI-mode, or acoustic
measurement. USB media browsing and suspend/wake were not separately claimed.

## Physical fail-closed test

The USB flash drive was removed while Android was running. An initially stale
ADB transport and simultaneously absent Ethernet carrier were rejected as
evidence. After the short UTP link was reseated, the Mac showed active 100 Mbps
carrier, retained the exact `192.168.77.3` and `192.168.77.1` lab addresses,
and had an ARP/route entry for the box. The box answered three ICMP probes with
zero packet loss while:

- repeated TCP/3222 probes from both Mac lab addresses remained closed;
- the stale transport was discarded and a new ADB connection failed;
- TCP/5555 and TCP/40000 remained closed; and
- Mac IPv4 and IPv6 forwarding remained `0` / `0`.

This proves the token-absent fail-closed state independently of a dead cable.
Reinserting the exact token restored TCP/3222 immediately on the trusted source.
The enrolled key authenticated as `uid=2000(shell)` / `u:r:shell:s0`, while the
Mac's alternate `192.168.77.1` source remained blocked and TCP/5555 and
TCP/40000 remained closed. The box still had Wi-Fi off, only its private
Ethernet route, production ADB properties, and the published recovery
`RESULT=PASS`. This completes the physical fail-closed and recovery test.

## Final secure resting state

At `2026-08-28T09:12:52-03:00`, after the user removed the maintenance USB
token for normal operation, the direct Ethernet carrier remained active at
100 Mbps and the box answered two ICMP probes with zero packet loss. A fresh
ADB connection failed, TCP/3222 remained closed across three samples, and
TCP/5555 and TCP/40000 were closed. Mac IPv4 and IPv6 forwarding remained
`0` / `0`. The specimen was therefore left powered and functional with its
maintenance path closed.

## Honest classification

The correct result for this specimen is **remediated with residual risk**, not a modern secure-boot
certification and not yet a CAPPI-family-wide cure. SELinux remains permissive,
the vendor BSP carries a 2019 security baseline, verified boot is absent, and
stock recovery trusts a publicly known AOSP test key. The signed patch removes
the verified factory root/remote-install chain and closes ambient ADB without
pretending to repair those deeper legacy-platform limits.

A public family claim needs exact hardware fingerprinting on each candidate,
at least 72 hours of isolated idle/active traffic observation, a cold power-cycle,
factory-reset and update-regression tests, and preferably multiple boxes from
different labels that share the same board and factory-image hashes.
