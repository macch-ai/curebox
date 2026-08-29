# CureBox

CureBox is a cross-platform desktop cure station for vulnerable Android TV
boxes. It prepares an isolated direct-LAN network, identifies supported
hardware families, installs a signed full-image cure through stock recovery,
and leaves a signed, non-secret device mark that remains detectable after a
normal factory reset.

> [!WARNING]
> The first public release is an engineering preview. Its desktop packages are
> not code-signed or notarized. CureBox writes firmware only after a compatible
> hardware, recovery-layout, partition-geometry, and signed-bundle plan has
> been verified, but old TV-box platforms still have residual risk and no
> verified boot. Keep specimens on the isolated CureBox link.

## Operator flow

1. Open CureBox and approve the operating-system network prompt.
2. Connect the TV box directly to the station with a LAN cable.
3. Connect power to the TV box. Do not configure a static IP, router, or DNS.
4. Wait for automatic detection, then select **VERIFICAR DISPOSITIVO**.
5. Review the compatibility evidence. CureBox never starts a repair by itself.
6. Select **INICIAR REPARACIÓN** and leave LAN and power connected until the
   signed receipt and final control complete.

No maintenance USB token is part of this flow. A cured box needs only power and
the isolated LAN connection for CureBox to report **YA REPARADO**. The cure
removes network ADB; its passive receipt service exposes no shell or mutation
operation.

## Supported public profile

The initial bundle supports the verified Dinax `bigfish` / HiSilicon
Hi3798MV310 400 MiB system-partition family. Compatibility is deliberately
family-based rather than Android-build-fingerprint-based: the immutable
hardware, recovery trust/layout, by-name mappings, partition sizes, and bundle
signer must match. The complete signed `system` and `vendor` targets are fixed;
the source build fingerprint is recorded for evidence but is not an equality
gate.

A nearby-looking box is not automatically compatible. Unsupported geometry,
recovery, signer, or hardware produces a safe refusal before any write. See
[profile onboarding](docs/PROFILE-ONBOARDING.md),
[architecture](docs/ARCHITECTURE.md), and the
[cure-mark contract](docs/CURE-MARK.md).

## Development

Requirements: Node.js/npm, Go 1.24.13 for reproducible on-device binaries, and
the Android image utilities used by the bundle verifier.

```sh
npm install
npm run prepare:platform-tools
npm run prepare:family-bundle
npm run lint
npm test
npm run verify:family-bundle
npm start
```

`prepare:platform-tools` downloads the pinned Android Platform-Tools archives,
checks their SHA-256 digests and declared version, and stages only `adb`, its
required Windows DLLs, and upstream notices. Packaged apps use these bundled
executables instead of an operator-installed `adb`.

## Linux soak station

The repository includes a host-neutral Linux soak harness for long-running
post-cure validation. It isolates one enrolled box, provides tightly controlled
Internet exposure, records durable evidence, and quarantines locally when the
signed receipt, forbidden ports, or traffic thresholds fail. It is not tied to
the reference x230 deployment. See the [soak-test runbook](docs/SOAK-TEST.md).

## Security and licensing

Security boundaries and disclosure guidance are in [SECURITY.md](SECURITY.md).
Third-party attributions are in [NOTICE.md](NOTICE.md).

Copyright Macch. The repository is public for auditability, but no license to
copy, modify, or redistribute the CureBox source or firmware is granted unless
Macch provides one separately. Third-party components remain under their own
licenses.
