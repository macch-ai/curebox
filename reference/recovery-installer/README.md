# One-shot RC8 recovery installer

This helper exists only for the first exact Dinax specimen whose hardened RC8
system no longer permits a shell process to arm Android recovery. It requests
only `android.permission.RECOVERY`, joins `android.uid.system` because this
vendor framework writes `/cache/recovery/uncrypt_file` in the caller, pins the
complete migration package path, size, and SHA-256, verifies Android's
whole-file OTA signature, copies it atomically to the exact updater-approved
`/cache` path with the updater-required `0400` mode, verifies the staged copy
again, and then calls the platform recovery service. An already-staged copy is
reused only after its size and SHA-256 are revalidated, avoiding the need for
two package-sized files on the small cache partition. Staging in `/cache`
avoids Android's block-map pseudo-path,
which this deliberately standalone Go updater does not accept.

After the migration, rerunning the helper verifies the exact installed receipt
hash and removes both recovery staging paths instead of arming recovery again.

The APK must be signed with the exact Android platform test certificate already
present on the specimen. The corresponding AOSP test private key is public, but
it is deliberately not stored in this repository. The helper must be removed
after the migration boots successfully. It is not part of the CureBox operator
application and must never be generalized to production-signed devices.
