#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 OUTPUT" >&2
  exit 2
fi

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
case "$1" in
  /*) output=$1 ;;
  *) output="$repo_root/$1" ;;
esac

tool_root=${CUREBOX_GO_1_24_13_ROOT:-$(GOTOOLCHAIN=go1.24.13 go env GOROOT)}
go_binary="$tool_root/bin/go"
version=$($go_binary version)
case "$version" in
  "go version go1.24.13 "*) ;;
  *) echo "Refusing updater build with $version; Go 1.24.13 is mandatory" >&2; exit 1 ;;
esac

cache_one=$(mktemp -d "${TMPDIR:-/tmp}/curebox-go124-a.XXXXXX")
cache_two=$(mktemp -d "${TMPDIR:-/tmp}/curebox-go124-b.XXXXXX")
cleanup() {
  rm -rf -- "${cache_one:?}" "${cache_two:?}"
}
trap cleanup EXIT HUP INT TERM

mkdir -p -- "$(dirname -- "$output")"
cd "$repo_root"

GOTOOLCHAIN=local GOCACHE="$cache_one" GO111MODULE=off \
  "$go_binary" test -count=20 \
    ./reference/dinax-family-400m/updater-main.go \
    ./reference/dinax-family-400m/updater-blockdev_other.go \
    ./reference/dinax-family-400m/updater-main_test.go

GOTOOLCHAIN=local GOCACHE="$cache_one" GO111MODULE=off CGO_ENABLED=0 \
  GOOS=linux GOARCH=arm GOARM=7 \
  "$go_binary" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
  -o "$output" \
    ./reference/dinax-family-400m/updater-main.go \
    ./reference/dinax-family-400m/updater-blockdev_linux.go

reproducible="$cache_two/update-binary"
GOTOOLCHAIN=local GOCACHE="$cache_two" GO111MODULE=off CGO_ENABLED=0 \
  GOOS=linux GOARCH=arm GOARM=7 \
  "$go_binary" build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' \
  -o "$reproducible" \
    ./reference/dinax-family-400m/updater-main.go \
    ./reference/dinax-family-400m/updater-blockdev_linux.go

cmp "$output" "$reproducible"
"$go_binary" version -m "$output" | grep -F 'go1.24.13' >/dev/null
shasum -a 256 "$output"
