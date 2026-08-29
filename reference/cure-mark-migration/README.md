# RC8 cure-mark migration overlay

This directory describes the smallest source delta needed to add passive
cure-mark discovery to the already-installed exact-specimen RC8 firmware. It
is an overlay, not a flashable package.

Validate the overlay without changing the preserved RC8 reference:

```sh
patch -p1 --dry-run -d reference/rc8-source \
  < reference/cure-mark-migration/rc8-to-cure-mark.patch
```

An image builder must stage the signed receipt and deterministic ARM publisher
from this repository, apply the overlay to a private copy of the RC8 sources,
provision the maintenance token only in protected build staging, and assign the
publisher a verified executable SELinux label from the target vendor image.

The v1 artifact is cache-path-only. Apply `updater-external-media.patch` after
`updater-main.patch`, and apply `updater-external-media-test.patch` to the RC8
updater tests, to build the v2 package accepted from stock-recovery USB paths.
For Android's platform-signed recovery helper, also apply
`updater-cache-owner.patch` and `updater-cache-owner-test.patch`. They accept
UID/GID `1000` only at the exact approved `/cache` package path; external-media
packages remain root-owned, and every accepted package must have mode `0400`
and exactly one hard link.

Before an external-media package is ready to install, the builder still must:

- accept only the exact installed RC8 system/vendor hashes as source;
- write only the new exact target image and read it back completely;
- validate file modes, ownership, xattrs, hashes, init wiring, and firewall
  ordering in the completed image;
- normalize the ext filesystem write/check timestamps with
  `scripts/normalize-ext2-times.mjs` only after `e2fsck`, then prove two
  independent builds have the same complete-image hash;
- runtime-smoke the publisher on the specimen's old kernel;
- pass the negative tests in `docs/CURE-MARK.md`; and
- stage it on operator-controlled removable media and confirm its complete
  package hash before stock recovery writes the device.
