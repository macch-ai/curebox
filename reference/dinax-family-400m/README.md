# Dinax 400M family recovery updater

This updater deliberately profiles compatibility by hardware and flash geometry,
not by Android build fingerprint. It requires the canonical bigfish recovery
layout, by-name mappings, block sizes, signed package path, and exact target
payload hashes. It records but does not equality-gate the source hashes of
partitions it preserves. It only writes complete `system` and `vendor` images.

The resulting bundle contains the family receipt and passive CureBox publisher,
so the operator does not need a maintenance USB token after recovery. The
publisher verifies the signed receipt and immutable cured files rather than
`/cache`; normal factory reset therefore does not erase recognition.

Build the recovery updater only through:

```sh
npm run build:family-updater
npm run build:family-mark
```

The build refuses any toolchain other than Go 1.24.13, builds twice with fresh
caches, and requires byte-identical output. This pin is mandatory because newer
Go runtimes abort before `main` when this recovery reports its vendor-suffixed
legacy kernel version. After signing the OTA, run `npm run verify:family-bundle`;
it checks the package identity, embedded updater hash, and embedded Go version.
