#!/bin/sh
set -eu

expected_version=go1.24.13
tool_root=${CUREBOX_GO_1_24_13_ROOT:-$(GOTOOLCHAIN=go1.24.13 go env GOROOT)}
go_binary=${GO_BINARY:-$tool_root/bin/go}
output=${1:-artifacts/dinax-family-400m/curebox-mark-server}

actual_version=$($go_binary version | awk '{print $3}')
if [ "$actual_version" != "$expected_version" ]; then
  echo "refusing mark publisher toolchain $actual_version; expected $expected_version" >&2
  exit 1
fi

build_root=$(mktemp -d /tmp/curebox-family-mark.XXXXXX)
trap 'find "$build_root" -depth -delete' EXIT HUP INT TERM
mkdir -p "$(dirname "$output")"

for cache in test build-a build-b; do
  mkdir -p "$build_root/$cache/gocache" "$build_root/$cache/gopath"
done
GO111MODULE=off GOCACHE="$build_root/test/gocache" GOPATH="$build_root/test/gopath" \
  "$go_binary" test -count=20 \
    ./reference/dinax-family-400m/curebox-mark-server.go \
    ./reference/dinax-family-400m/curebox-mark-server_test.go
for variant in a b; do
  GO111MODULE=off GOCACHE="$build_root/build-$variant/gocache" GOPATH="$build_root/build-$variant/gopath" \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 \
    "$go_binary" build -trimpath -ldflags='-s -w -buildid=' \
      -o "$build_root/mark-$variant" ./reference/dinax-family-400m/curebox-mark-server.go
done
cmp "$build_root/mark-a" "$build_root/mark-b"
cp "$build_root/mark-a" "$output"
chmod 0755 "$output"
"$go_binary" version -m "$output"
