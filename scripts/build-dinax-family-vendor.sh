#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
  echo "Usage: $0 BASE_VENDOR OUTPUT TOOLBOX_SELINUX CONFIG_SELINUX" >&2
  exit 1
fi

base_vendor=$1
output=$2
toolbox_context=$3
config_context=$4
debugfs=${DEBUGFS:-/opt/homebrew/opt/e2fsprogs/sbin/debugfs}
e2fsck=${E2FSCK:-/opt/homebrew/opt/e2fsprogs/sbin/e2fsck}
epoch_hex=0x495b9700
epoch_decimal=1230739200

for required in "$base_vendor" "$toolbox_context" "$config_context" \
  artifacts/dinax-family-400m/curebox-mark-server \
  artifacts/dinax-family-400m/cure-mark.json \
  reference/dinax-family-400m/dinax-maintenance-disabled.sh; do
  [ -f "$required" ] || { echo "missing $required" >&2; exit 1; }
done
[ "$(stat -f '%z' "$base_vendor")" = "419430400" ] || {
  echo "refusing vendor image with unexpected size" >&2
  exit 1
}

cp "$base_vendor" "$output"
replace_file() {
  source=$1
  destination=$2
  mode=$3
  context_file=$4
  "$debugfs" -w -R "rm $destination" "$output" >/dev/null 2>&1
  "$debugfs" -w -R "write $source $destination" "$output" >/dev/null 2>&1
  "$debugfs" -w -R "set_inode_field $destination mode $mode" "$output" >/dev/null 2>&1
  "$debugfs" -w -R "set_inode_field $destination uid 0" "$output" >/dev/null 2>&1
  "$debugfs" -w -R "set_inode_field $destination gid 0" "$output" >/dev/null 2>&1
  "$debugfs" -w -R "ea_set -f $context_file $destination security.selinux" "$output" >/dev/null 2>&1
}

replace_file artifacts/dinax-family-400m/curebox-mark-server \
  /bin/curebox-mark-server 0100755 "$toolbox_context"
replace_file artifacts/dinax-family-400m/cure-mark.json \
  /etc/curebox/receipt.json 0100444 "$config_context"
replace_file reference/dinax-family-400m/dinax-maintenance-disabled.sh \
  /etc/dinax-maintenance.sh 0100644 "$config_context"

set +e
"$e2fsck" -fy "$output" >/dev/null
fsck_status=$?
set -e
[ "$fsck_status" -le 1 ] || exit "$fsck_status"
for item in /bin/curebox-mark-server /etc/curebox/receipt.json /etc/dinax-maintenance.sh; do
  for field in ctime mtime atime; do
    "$debugfs" -w -R "set_inode_field $item $field $epoch_hex" "$output" >/dev/null 2>&1
  done
done
node scripts/normalize-ext2-times.mjs "$output" 419430400 "$epoch_decimal"
"$e2fsck" -fn "$output" >/dev/null 2>&1
