# CureBox Patcher architecture

## Product promise

The desired user experience is one click. The internal workflow is a strict
state machine:

```text
DISCOVER -> QUARANTINE -> SHALLOW_FINGERPRINT -> DEEP_FINGERPRINT
         -> BUNDLE_MATCH -> RECOVERY_READY -> BACKUP_VERIFIED
         -> ARMED -> RECOVERY_EXECUTION -> READBACK_VERIFIED
         -> FUNCTIONAL_ACCEPTANCE -> RECEIPT
```

Before discovery, the station runs a host-network bootstrap:

```text
NOT_STARTED -> NEEDS_PRIVILEGE -> RUNNING -> LEASED
                                  \-> FAILED
```

The DHCP helper binds only the selected physical Ethernet interface, assigns
the fixed link-only lease `192.168.77.2/24`, pins the first client MAC, and
advertises neither a router nor DNS. The host is `192.168.77.3`; IPv4 and IPv6
forwarding must both be disabled. A foreign UDP/67 listener is a refusal.

Every transition is fail-closed. `REFUSE` is a successful product outcome.

The final `RECEIPT` transition also installs a signed, non-secret CureBox cure
mark. A minimal read-only firmware publisher makes that receipt discoverable
over the isolated LAN; supported USB transports expose the same bytes. Receipt
recognition never opens shell maintenance. See `docs/CURE-MARK.md`.

## Runtime seams

- **Renderer:** presentation only. No Node integration, ADB, paths, secrets, or
  raw IPC primitives.
- **Preload:** exposes specific typed operations through `contextBridge`.
- **Main process:** validates the sender and input, then calls engine modules
  with argument arrays. Never interpolate a renderer string into a shell.
- **Engine:** pure compatibility/state-machine decisions separated from device
  adapters. Every predicate produces structured evidence.
- **Privileged helper:** the macOS/Linux helper and Windows PowerShell helper
  accept only a validated physical Ethernet interface, fixed address plan, and
  owner PID. They exit with the app, clean up only the address/rule they created,
  restore the interface's prior DHCP mode, pin the first client MAC, and emit a
  link-only lease. macOS uses system authorization, Linux uses Polkit, and
  Windows uses UAC. A future hardened release should replace these script
  prototypes with the smallest possible signed native helpers.

Electron runs with context isolation, Node integration disabled, Chromium
sandbox enabled, navigation/new windows denied, and restrictive package fuses.

## Profile architecture

The renderer and Electron main process call one deep `CureEngine` module. Its
interface is deliberately limited to:

```text
inspect(serial) -> ScanResult
start(serial) -> CureJobSnapshot
status(jobId) -> CureJobSnapshot
```

All specimen knowledge lives behind the `CureProfileAdapter` seam. An adapter
either returns `null` because the specimen is not its exact variant, returns a
structured result that claims or refuses it, or returns `COMPATIBLE` together
with an installed execution adapter. A matched refusal stops catalog traversal;
there is never a fallback from a strict refusal to a looser profile.

The public catalog currently installs
`dinax-hi3798mv310-family-400m-v1`. It matches immutable hardware, recovery
layout/trust, by-name mappings, and partition geometry while treating the
source Android build fingerprint as evidence rather than an equality gate. Its
target `system` and `vendor` images and signed package remain exact.

Earlier exact-specimen adapters remain in the repository as laboratory history
and test fixtures; they are not registered or packaged in the public build.

Signed cure-mark discovery is profile-independent and runs before maintenance
ADB. An already-cured box therefore needs only LAN and power.

For an uncured box, the transport module probes source-bound relays for factory
ADB on TCP/5555 and optional cured-device maintenance on TCP/3222. Cure
recognition never opens either relay; the signed receipt on TCP/3232 wins first.

Adding a specimen means proving that it belongs to an existing immutable
hardware family, or adding a new family adapter and its tests to
`src/profiles/`, then registering it once in `src/profiles/catalog.ts`. The
renderer, IPC interface, DHCP module, job monitor, and receipt discovery do not
change. See `docs/PROFILE-ONBOARDING.md`.

## Bundle model

Each cure family is a signed bundle with hardware and boot-chain predicates,
accepted input and target hashes, partition actions, preservation rules,
recovery requirements, postconditions, revocation data, and a signature.

The Dinax RC8 package in `artifacts/rc8/` is evidence and a single-specimen
fixture. It must not become a brand-name default.

## One-click semantics

The button becomes enabled only after the engine returns `COMPATIBLE` and an
operation plan frozen to exact device/bundle hashes. The click must show a short
human summary, acquire explicit destructive confirmation, then execute without
requiring terminal knowledge. It may not provide an “ignore mismatch” option.

Power loss and partial writes are handled by durable write-intent journaling,
idempotent source/target classification, exact readback, and recovery resume.

## Required tests before enabling cure

- manifest parser and signature negative controls;
- exact source, exact target, mixed recoverable, unknown partial states;
- wrong SoC, layout, size, symlink, hash, serial, recovery, or signer;
- cable loss, process crash, power loss, disk full, stale journal, and replay;
- multiple/unauthorized/offline ADB transports;
- host forwarding, candidate Wi-Fi/default route, and interface drift;
- updater package staging and BCB readback;
- two boots, token remove/reinsert, root refusal, fresh-key denial;
- signed cure-mark LAN/USB discovery, tampering/replay boundaries, and closed
  maintenance during recognition;
- launcher causal negative plus bounded positive observer control;
- platform packaging and signed update/revocation behavior.
