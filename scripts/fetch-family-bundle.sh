#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
destination="$project_root/artifacts/dinax-family-400m/dinax-cure-family-400m-v1-signed.zip"
url="https://github.com/macch-ai/curebox/releases/download/v0.1.1/CureBox-Dinax-family-400m-v1-signed.zip"
expected_bytes=633650220
expected_sha256="89406e8d6d5aacd274a16e6fc66fa66842faf8503769b57e13aa3abd6109ffe3"
temporary=$(mktemp "${TMPDIR:-/tmp}/curebox-family-bundle.XXXXXX")
trap 'rm -f "$temporary"' EXIT INT TERM

curl --fail --location --silent --show-error "$url" --output "$temporary"
actual_bytes=$(stat -f '%z' "$temporary" 2>/dev/null || stat -c '%s' "$temporary")
actual_sha256=$(shasum -a 256 "$temporary" | awk '{print $1}')

test "$actual_bytes" = "$expected_bytes" || {
  echo "Family bundle size mismatch" >&2
  exit 1
}
test "$actual_sha256" = "$expected_sha256" || {
  echo "Family bundle checksum mismatch" >&2
  exit 1
}

mkdir -p "$(dirname "$destination")"
mv "$temporary" "$destination"
trap - EXIT INT TERM
echo "Prepared signed family bundle at $destination"
