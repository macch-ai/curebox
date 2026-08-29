# How a CAPPI member checks RC8 compatibility

## The short answer

Do **not** decide from the retail brand, enclosure, box artwork, claimed RAM or
storage, Android version screen, MAC prefix, or Iron Man launcher. Those are
useful leads only.

The current RC8 package is intentionally bound to one captured specimen. A box
is eligible only when the recovery command line, partition path/geometry, and
all ten pinned complete partition hashes match. This includes the 2 MiB
`deviceinfo` partition, which may differ between otherwise identical units.
Therefore, most same-looking boxes should be expected to return **REFUSE**.

## Safe workflow

1. Quarantine the candidate on a direct Ethernet link or isolated VLAN. Do not
   attach it to a subscriber LAN or give it Internet access.
2. Disable its Wi-Fi using the TV interface. The checker refuses any default
   route or Wi-Fi-on state; it does not change either one.
3. Establish an already-authorized ADB transport. Current ADB supports TCP
   connections with `adb connect IP:PORT`, lists transport state with
   `adb devices -l`, and selects the exact device with `-s SERIAL`.
4. Confirm the transport is privileged enough to read raw block devices. The
   checker does not run `adb root` or invoke `su`. If `adb -s SERIAL shell id -u`
   is not `0`, submit the device for controlled lab acquisition.
5. Run:

   ```sh
   ./check-dinax-rc8-compatibility.sh --serial IP:PORT
   ```

   Complete hashing reads about 2.31 GB on the box and can take several minutes.
   Only hash text crosses ADB; no partition image is copied.

## Result meanings

- `RESULT=COMPATIBLE_EXACT_RC8_SOURCE`: all immutable bytes and both original
  writable partitions match the captured specimen. This makes the unit
  eligible for a **separate controlled flash workflow**; it does not itself
  flash anything.
- `RESULT=ALREADY_EXACT_RC8_TARGET`: the box already contains both exact RC8
  target filesystems. Do not flash it again.
- `RESULT=COMPATIBLE_EXACT_MIXED_STATE`: one writable partition is source and
  the other target. Stop and review the recovery journal before any action.
- `RESULT=REFUSE`: at least one safety predicate differs. Never override the
  mismatch, edit the manifest, or try the OTA “to see whether recovery accepts
  it.” Preserve the output and add the unit as a new-family investigation.
- `RESULT=NEEDS_PRIVILEGED_LAB_ACQUISITION`: the candidate cannot be proven
  compatible through the current read-only transport. This is not permission
  to exploit or root it.

## What the checker verifies

- recovery command-line hardware: `bigfish`;
- root partition and the complete `blkdevparts` layout;
- exact HiSilicon MMC by-name root;
- exact by-name-to-`mmcblk0pN` mapping;
- exact byte size and full SHA-256 for:
  `fastboot`, `bootargs`, `bootargsbak`, `recovery`, `deviceinfo`, `dtbo`,
  `recoverybak`, `boot`, `system`, and `vendor`;
- stock/source versus RC8-target state for `system` and `vendor`;
- box isolation before raw hashing.

The signed recovery updater repeats the critical checks before its first write,
so the external checker is a screening layer, not a substitute for the updater's
own fail-closed preflight.

## How to grow this into a family cure

When a box looks related but returns REFUSE, collect its read-only fingerprint
and compare the differences across several specimens. If only truly unique
provisioning fields vary, a future family bundle can preserve and structurally
validate those fields instead of requiring the exact specimen hash. That change
must be designed and tested; simply deleting the `deviceinfo` predicate would
remove an important anti-brick boundary.

Each accepted family variant needs its own evidence: board/SoC, DRAM and flash
geometry, Wi-Fi chipset, partition map, boot/recovery hashes, factory system and
vendor provenance, recovery signature behavior, backup/unbrick path, functional
tests, causal traffic test, and long isolated soak.
