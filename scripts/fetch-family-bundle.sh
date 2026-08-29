#!/bin/sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
destination="$project_root/artifacts/dinax-family-400m/dinax-cure-family-400m-v1-signed.zip"
url="https://github.com/macch-ai/curebox/releases/download/v0.1.0/CureBox-Dinax-family-400m-v1-signed.zip"
expected_bytes=633649827
expected_sha256="8fcbf52207a9c63bccde68a1a8f5e98c9db9bf38ff8c57d8ff02cbb4d86b9979"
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
