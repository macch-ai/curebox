# CureBox cure mark (the device "dent")

## Product contract

After a successful cure, reconnecting the box by the isolated LAN—or by a
supported USB device-mode transport—must make CureBox report **YA REPARADO**
without opening maintenance ADB, inserting a service token, or asking the
operator to select the device.

The recognition signal is a signed, non-secret cure receipt. It records that a
specific CureBox workflow completed and identifies the exact target hashes and
residual-risk classification. It contains no customer data, ADB key, token,
DRM/TEE material, MAC address, or device serial.

## Receipt envelope

`artifacts/rc8/cure-mark.json` is the first exact-specimen receipt. The envelope
contains only:

- schema version;
- signing-key ID;
- base64url-encoded JSON payload bytes; and
- an Ed25519 signature over those exact payload bytes.

The public trust anchor is compiled into the desktop main process. The private
signing key is stored outside this repository and must never be copied into a
box, desktop build, cure bundle, log, or receipt. Key rotation is additive:
release a desktop build trusting the new public key before issuing receipts
with it, then revoke the old key in a later signed release.

The desktop verifier rejects unknown keys, altered signatures, extra fields,
invalid hashes/dates, oversized input, and unsupported schema or result values.
An unverified JSON file is not a cure mark.

## LAN adapter

The cured firmware exposes exactly one read-only resource:

```text
GET http://192.168.77.2:3232/.well-known/curebox/v1/receipt
```

The publisher:

- binds only the exact isolated box address;
- is firewalled to `192.168.77.3/32` arriving on `eth0`;
- accepts only a query-free `GET` for the fixed path;
- has strict header and time limits;
- rechecks the exact signed receipt and immutable cured files before every
  response; family publishers must not depend on `/cache` or `/data`, so normal
  factory reset preserves recognition; and
- returns no shell, upload, filesystem, debug, mutation, or maintenance
  operation.

The receipt is public by design; its signature provides integrity. TLS would
not add device trust on this old board because it has no protected CureBox
private key or verified boot root.

## USB adapter

If the board exposes an authorized USB ADB device transport, CureBox reads the
same read-only receipt from `/vendor/etc/curebox/receipt.json` and passes it to
the identical verifier. USB is an adapter, not a second receipt format. Boards
without usable USB device mode use the LAN adapter.

## What the dent proves

The signed receipt proves that Macch issued a receipt for the exact cure result
and target identity recorded in it. The firmware publisher additionally refuses
to serve unless the immutable receipt bytes and completed recovery journal are
present.

This old platform has no verified boot or usable hardware-backed CureBox key.
A sufficiently privileged adversary could therefore emulate the publisher or
replay a copied receipt. The UI wording is deliberately **the cure process was
performed**, not **the device is currently tamper-proof**. A current forensic
audit still requires the gated maintenance path and live postcondition checks.

## First RC8 specimen migration

The RC8 image already installed on the first box predates this publisher. Its
recovery journal is a good cure record, but it is unreachable while the secure
maintenance gate is closed. No desktop-only change can make closed firmware
serve a new receipt.

The first box received one final, explicit exact-target migration. Stock
recovery accepted
`artifacts/rc8/dinax-cure-mark-migration-v2-signed.zip`, the updater verified
the complete installed RC8 source, wrote only `vendor`, read all 419,430,400
bytes back, and ended with `RESULT=PASS`. The packaged desktop app then found
the signed receipt at `192.168.77.2:3232` and reported **YA REPARADO** over LAN.

The migration gates are:

1. Build a new signed package from the verified RC8 target, adding only the
   receipt, publisher, init entry, and narrow firewall rule.
2. Make the updater accept the exact RC8 target hashes as its only source and
   produce new target hashes; retain complete write/readback journaling.
3. Smoke-test both ARM binaries on the specimen's old kernel before arming
   recovery; build them with the already-proven Go 1.24.13 runtime and a fresh,
   isolated Go build cache, then verify the embedded version.
4. Run negative tests for missing/altered receipt, incomplete journal, wrong
   source address/interface, alternate paths/methods, oversized requests, and
   ports 3222/5555/40000.
5. Flash only with explicit destructive approval, validate LAN recognition and
   USB where physically supported, then remove the maintenance token.

The firmware overlay is
`reference/cure-mark-migration/rc8-to-cure-mark.patch`. Its README records the
remaining installation gates. The updater delta is recorded beside it as
`updater-main.patch`; neither patch file is itself a flashable artifact.

The migration is installed on the exact first specimen. Recognition now uses
the passive LAN publisher and does not depend on maintenance ADB. Exact live
evidence is in
`docs/evidence/dinax-cure-mark-migration-live-validation.md`.
