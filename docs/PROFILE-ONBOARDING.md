# CureBox specimen-profile onboarding

## Safety rule

A retail brand, case, or Android build fingerprint is not a CureBox profile. A
profile represents one immutable hardware/recovery/partition family and one
verified full-target cure strategy. A mismatch is a successful fail-closed
result, never permission to try a generic image.

## Module interface

The external interface is the `CureEngine` module:

```text
inspect -> start -> status
```

Profile adapters sit behind that seam. Their interface is intentionally small:

- stable profile ID;
- `inspect(serial)`, returning `null` for another variant or a structured
  result for a claimed variant; and
- an optional execution adapter implementing `start` and `status`.

An installed-target adapter may be read-only. A factory-source adapter exposes
execution only after it has frozen an exact compatible plan. The execution
must revalidate that plan before its first write.

## Onboard a new specimen

1. Connect it only to the isolated CureBox LAN. Preserve the untouched source.
   CureBox checks the signed receipt first, then source-bound factory ADB on
   TCP/5555; no maintenance USB token is part of ordinary onboarding.
2. Capture hardware, SoC/PCB, flash geometry, partition map, bootloader,
   recovery bytes and embedded verification keys, build fingerprint, critical
   files, packages, launcher, provisioning partitions, and current ports.
3. Compare those facts to every existing profile. Reuse an adapter when all of
   its immutable hardware, recovery, signer, mapping, and geometry predicates
   match. Record source fingerprints and hashes as evidence, but do not turn
   mutable source builds into unnecessary equality gates.
4. If it is a new variant, assign a new profile ID. Do not weaken an existing
   profile to absorb it.
5. Select one evidence-backed strategy: authorized signed recovery, exact
   live-file cure through a verified factory-root path, or refusal.
6. Define source identity, preservation rules, rescue backups, approved assets,
   required removals, atomicity/resume behavior, and post-cure evidence.
7. Add the adapter under `src/profiles/` and register it once in
   `src/profiles/catalog.ts`. Add its release assets to packaging.
8. Test exact source, exact target, nearby variant, altered critical file,
   wrong recovery/signer, unsafe network, missing bundle, interrupted execution,
   root-helper sequencing, signed receipt, and closed legacy ports.
9. Perform physical HDMI/remote/audio/playback acceptance before promoting the
   profile from laboratory use.

## Catalog ordering

Put installed-target evidence adapters first, followed by exact factory-source
adapters. An adapter returns `null` only when the immutable variant identity is
not its own. Once it claims a specimen, its refusal is final; later adapters are
not consulted.

The public Dinax 400M adapter intentionally accepts multiple source build
fingerprints inside one proven immutable family. A same-looking box with a
different recovery key or partition geometry still needs a separate family
profile; weakening those predicates would weaken the write boundary.

## Third-specimen expectation

When the third box is connected, CureBox will do one of three things:

- show **YA REPARADO** if its signed cure mark is already present;
- show **COMPATIBLE** if every predicate of an installed factory profile
  matches; or
- refuse without writing and expose the mismatched evidence needed to decide
  whether it is a new profile.
