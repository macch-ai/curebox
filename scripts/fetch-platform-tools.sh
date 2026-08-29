#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
manifest="$project_root/resources/platform-tools-manifest.json"
destination="$project_root/resources/platform-tools"
temporary=$(mktemp -d "${TMPDIR:-/tmp}/curebox-platform-tools.XXXXXX")
trap 'rm -rf "$temporary"' EXIT INT TERM

read_manifest() {
  node -e '
    const manifest = require(process.argv[1]);
    const item = manifest.archives[process.argv[2]];
    process.stdout.write(`${manifest.version}\t${item.url}\t${item.sha256}`);
  ' "$manifest" "$1"
}

rm -rf "$destination"
mkdir -p "$destination"

for platform in darwin linux win32; do
  values=$(read_manifest "$platform")
  version=$(printf '%s' "$values" | cut -f1)
  url=$(printf '%s' "$values" | cut -f2)
  expected=$(printf '%s' "$values" | cut -f3)
  archive="$temporary/$platform.zip"
  unpacked="$temporary/$platform"

  curl --fail --location --silent --show-error "$url" --output "$archive"
  actual=$(shasum -a 256 "$archive" | awk '{print $1}')
  test "$actual" = "$expected" || {
    echo "Platform-Tools checksum mismatch for $platform" >&2
    exit 1
  }

  mkdir -p "$unpacked" "$destination/$platform"
  unzip -q "$archive" -d "$unpacked"
  revision=$(sed -n 's/^Pkg.Revision=//p' "$unpacked/platform-tools/source.properties")
  test "$revision" = "$version" || {
    echo "Platform-Tools version mismatch for $platform" >&2
    exit 1
  }

  cp "$unpacked/platform-tools/source.properties" "$destination/$platform/"
  cp "$unpacked/platform-tools/NOTICE.txt" "$destination/$platform/"
  if test "$platform" = win32; then
    cp "$unpacked/platform-tools/adb.exe" "$destination/$platform/"
    cp "$unpacked/platform-tools/AdbWinApi.dll" "$destination/$platform/"
    cp "$unpacked/platform-tools/AdbWinUsbApi.dll" "$destination/$platform/"
  else
    cp "$unpacked/platform-tools/adb" "$destination/$platform/"
    chmod 0755 "$destination/$platform/adb"
  fi
done

echo "Prepared Android Platform-Tools in $destination"
