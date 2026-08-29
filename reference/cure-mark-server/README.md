# Cure-mark publisher

This is the firmware-side, read-only adapter for the signed CureBox receipt.
It is not installed on the first RC8 specimen.

Reproducible ARMv7 build:

```sh
toolroot="$(GOTOOLCHAIN=go1.24.13 go env GOROOT)"
buildcache="$(mktemp -d)"
GOTOOLCHAIN=local \
GOCACHE="$buildcache" \
GO111MODULE=off \
GOOS=linux \
GOARCH=arm \
GOARM=7 \
CGO_ENABLED=0 \
"$toolroot/bin/go" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
  -o reference/cure-mark-server/curebox-mark-server \
  ./reference/cure-mark-server
"$toolroot/bin/go" version -m reference/cure-mark-server/curebox-mark-server
```

Expected SHA-256 is recorded in `artifacts/cure-mark-manifest.json`. Go 1.24.13
is mandatory for this board because the newer runtime previously failed before
`main` on its old kernel. A fresh `GOCACHE` and `GOTOOLCHAIN=local` are also
mandatory: a shared cache previously returned Go 1.26 build objects even though
the launcher selected Go 1.24.13. The embedded version printed by
`go version -m` is the authoritative acceptance check.

Before building a signed firmware image, copy the publisher and receipt into the
exact image-build staging directory referenced by the debugfs command file.
Provision the maintenance token only in that protected staging directory; the
tracked maintenance script intentionally contains a fail-closed placeholder.
Assign the publisher the same SELinux file label as an existing executable under
`/vendor/bin`; do not guess the label or rely on permissive mode. Then inspect
the completed image's inode metadata, xattrs, file hashes, and init entry before
using it as an updater payload.
