# Dinax RC8 cure-mark migration live validation

Date: 2026-08-28

Scope: the single previously cured Dinax/HiSilicon `bigfish` specimen running
the exact pinned RC8 system and vendor hashes. This evidence does not generalize
the package to another same-looking box.

## Installed artifact

- Package: `artifacts/rc8/dinax-cure-mark-migration-v2-signed.zip`
- Bytes: `68101840`
- SHA-256: `5ec36874b18c9ccba361ea13a2ab8dacde56e5c808a018a8437ecdfe67f0b70d`
- Android whole-file signer SHA-256:
  `A40DA80A59D170CAA950CF15C18C454D47A39B26989D8B640ECD745BA71BF5DC`
- Updater SHA-256:
  `bbcebefca93dd2359fdcdc0eba0310f2ffddec6663433e84b692b88407a3dfe5`
- Target vendor SHA-256:
  `b4192759274da7268fd890e9e5b44636fa50bd244da5c0b84a7368783457cb23`

Two isolated-cache Go 1.24.13 ARMv7 builds were byte-identical. Two SignApk
whole-file signing runs were byte-identical. Whole-file verification, a tamper
negative control, exact four-entry ZIP shape, and payload hashes passed.

## Recovery result

Stock recovery verified the package signature, and the updater ran as root from
the exact cache path. Its relevant final journal was:

```text
PREFLIGHT_RESULT=PASS
payload=vendor.img bytes=419430400 sha256=b4192759274da7268fd890e9e5b44636fa50bd244da5c0b84a7368783457cb23 status=PASS
WRITE_INTENT partition=vendor device=/dev/block/mmcblk0p19 bytes=419430400 sha256=b4192759274da7268fd890e9e5b44636fa50bd244da5c0b84a7368783457cb23
WRITE partition=vendor bytes=419430400 sha256=b4192759274da7268fd890e9e5b44636fa50bd244da5c0b84a7368783457cb23 status=PASS
READBACK partition=vendor bytes=419430400 sha256=b4192759274da7268fd890e9e5b44636fa50bd244da5c0b84a7368783457cb23 status=PASS
RESULT=PASS
```

The exact source preflight also rehashed the 1,782,579,200-byte RC8 system
partition and the 419,430,400-byte RC8 vendor partition before any write.

## Live acceptance

- `vendor.curebox.mark=active`.
- `init.svc.vendor.curebox-mark=running`.
- `/vendor/bin/curebox-mark-server` SHA-256:
  `fe239bffc63194515e8dbdae82bc33306a775f3294bcea0d65eaa145b989e049`.
- `/vendor/etc/curebox/receipt.json` is root-owned, read-only, 974 bytes, SHA-256
  `813b6df3d0458bffd74d3985e2ceae0db872328dc1b1f9041e0f807440e5797c`.
- The marker listens only on `192.168.77.2:3232`.
- The allowed station source `192.168.77.3` receives HTTP 200 and the exact
  signed receipt; source `192.168.77.1` times out.
- Alternate path, query-bearing receipt path, and `POST` requests each return
  HTTP 404 without exposing another operation.
- The packaged macOS app displays `RECIBO LAN`, `YA REPARADO`, and
  `192.168.77.2:3232`, with receipt ID
  `dinax-exact-specimen-v13-rc8-20260828`.
- The one-shot platform-signed installer and its `/data/local/tmp` package were
  removed. Before uninstall, the helper verified the installed receipt hash and
  removed both recovery staging paths.

- With LAN and power left connected, physically removing the maintenance token
  closed TCP/3222 within the monitor interval. TCP/5555 and TCP/40000 remained
  closed, and all local ADB server instances reported no attached device.
- After token removal, the signed receipt endpoint remained available from the
  authorized station source at HTTP 200 with the exact receipt media type.
- The packaged macOS app continued to display `RECIBO LAN`, `YA REPARADO`,
  `192.168.77.2:3232`, and receipt ID
  `dinax-exact-specimen-v13-rc8-20260828`.
