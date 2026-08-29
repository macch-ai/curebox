#!/bin/sh

# Read-only compatibility checker for the single-specimen Dinax RC8 cure.
#
# This script deliberately does not connect, root, install, push, pull, reboot,
# remount, enter recovery, stage an OTA, or write a device path. It only runs
# read-only shell commands through an already established ADB transport.

set -eu

usage() {
    cat <<'EOF'
Usage:
  check-dinax-rc8-compatibility.sh --serial ADB_SERIAL

The box must already be connected through ADB on a physically isolated lab
link. The selected transport must provide read-only root access so complete
block-device hashes can be acquired. If it does not, the checker refuses; it
never runs "adb root" or invokes su.
EOF
}

refuse() {
    printf 'RESULT=REFUSE reason=%s\n' "$1"
    exit 2
}

needs_lab() {
    printf 'RESULT=NEEDS_PRIVILEGED_LAB_ACQUISITION reason=%s\n' "$1"
    exit 3
}

if [ "$#" -ne 2 ] || [ "$1" != "--serial" ] || [ -z "$2" ]; then
    usage >&2
    exit 64
fi

SERIAL=$2
ADB_BIN=${ADB:-}
if [ -z "$ADB_BIN" ]; then
    ADB_BIN=$(command -v adb || true)
fi
[ -n "$ADB_BIN" ] && [ -x "$ADB_BIN" ] || refuse "adb_not_found"

adb_selected() {
    "$ADB_BIN" -s "$SERIAL" "$@"
}

device_shell() {
    adb_selected shell "$@" | tr -d '\r'
}

state=$(adb_selected get-state 2>/dev/null || true)
[ "$state" = "device" ] || refuse "adb_transport_not_authorized_device_state_${state:-absent}"

uid=$(device_shell id -u 2>/dev/null || true)
[ "$uid" = "0" ] || needs_lab "complete_partition_hashing_requires_read_only_root_transport"

# Isolation is a prerequisite for examining a potentially compromised box.
wifi=$(device_shell settings get global wifi_on 2>/dev/null || true)
[ "$wifi" = "0" ] || refuse "box_wifi_not_off"
routes=$(device_shell ip route 2>/dev/null || true)
if printf '%s\n' "$routes" | grep -Eq '(^|[[:space:]])default([[:space:]]|$)'; then
    refuse "box_has_default_route"
fi

cmdline=$(device_shell cat /proc/cmdline 2>/dev/null || true)
[ -n "$cmdline" ] || refuse "cannot_read_kernel_cmdline"
for token in \
    'androidboot.hardware=bigfish' \
    'androidboot.serialno=0123456789' \
    'root=/dev/mmcblk0p17' \
    'blkdevparts=mmcblk0:1M(fastboot),512K(bootargs),512K(bootargsbak),20M(recovery),2M(deviceinfo),8M(securestore),8M(baseparam),8M(pqparam),2M(dtbo),10M(logo),10M(logobak),20M(fastplay),20M(recoverybak),60M(boot),20M(misc),20M(trustedcore),1700M(system),796M(cache),400M(vendor),800M(backup),50M(private),-(userdata)'
do
    case " $cmdline " in
        *" $token "*) : ;;
        *) refuse "kernel_cmdline_mismatch" ;;
    esac
done

BY_NAME=/dev/block/platform/soc/f9830000.himciv200.MMC/by-name
mismatch_count=0
system_state=unknown
vendor_state=unknown

printf 'CHECK serial=%s adb=%s\n' "$SERIAL" "$ADB_BIN"
printf 'CHECK isolation=PASS wifi=off default_route=absent\n'
printf 'CHECK cmdline=PASS hardware=bigfish root=mmcblk0p17 layout=exact\n'

# name|partition-number|bytes|source-sha256|target-sha256-or-dash
while IFS='|' read -r name number bytes source_hash target_hash; do
    [ -n "$name" ] || continue
    by_name_path=$BY_NAME/$name
    expected_device=/dev/block/mmcblk0p$number

    printf 'HASHING partition=%s bytes=%s\n' "$name" "$bytes"
    resolved=$(device_shell readlink -f "$by_name_path" 2>/dev/null || true)
    if [ "$resolved" != "$expected_device" ]; then
        printf 'MISMATCH partition=%s field=by_name actual=%s expected=%s\n' \
            "$name" "${resolved:-unreadable}" "$expected_device"
        mismatch_count=$((mismatch_count + 1))
        continue
    fi

    actual_bytes=$(device_shell blockdev --getsize64 "$expected_device" 2>/dev/null || true)
    if [ "$actual_bytes" != "$bytes" ]; then
        printf 'MISMATCH partition=%s field=bytes actual=%s expected=%s\n' \
            "$name" "${actual_bytes:-unreadable}" "$bytes"
        mismatch_count=$((mismatch_count + 1))
        continue
    fi

    hash_line=$(device_shell sha256sum "$expected_device" 2>/dev/null || true)
    actual_hash=$(printf '%s\n' "$hash_line" | awk 'NF == 2 {print $1}')
    case "$actual_hash" in
        *[!0-9a-f]*|'')
            printf 'MISMATCH partition=%s field=sha256 actual=unreadable\n' "$name"
            mismatch_count=$((mismatch_count + 1))
            continue
            ;;
    esac

    if [ "$actual_hash" = "$source_hash" ]; then
        state_name=SOURCE
    elif [ "$target_hash" != "-" ] && [ "$actual_hash" = "$target_hash" ]; then
        state_name=TARGET
    else
        state_name=MISMATCH
        mismatch_count=$((mismatch_count + 1))
    fi

    [ "$name" != "system" ] || system_state=$state_name
    [ "$name" != "vendor" ] || vendor_state=$state_name
    printf 'PARTITION name=%s bytes=%s sha256=%s state=%s\n' \
        "$name" "$actual_bytes" "$actual_hash" "$state_name"
done <<'EOF'
fastboot|1|1048576|45863e2d5453719b936c1501da5328d8ad32757b87b2303b363980546e4f9295|-
bootargs|2|524288|73994a621dc9aceb5e2029f9fc3f1f9e723556d1fded70795e852bc42f0c53de|-
bootargsbak|3|524288|73994a621dc9aceb5e2029f9fc3f1f9e723556d1fded70795e852bc42f0c53de|-
recovery|4|20971520|9cca32f0728e64e29b02677fecf64b85aedf5bb14c5773c4ea7eb54a7d575580|-
deviceinfo|5|2097152|a9a0affa8744957cafde7235e76d260157a6ba367c5b017f488329d6e8f8b914|-
dtbo|9|2097152|74d884acc799c79900e0271799c323c109028f08c2e0a6938edd2b7b190ef2e5|-
recoverybak|13|20971520|58f7bb7dfcbb9dc1bddd17ddb9dd96bbf769d5651c60e5854e071fce2c3cda25|-
boot|14|62914560|cd7e78d773701f50abe6c46e0e577cbb03447712f68abb8c02c265150245b532|-
system|17|1782579200|da683803f2e1037d8f0232b928335dc004dff5a8f73422ac7a84db92a218b917|8f31f0f15443af4333f839d43d89f1c67d41b0797451943b0907e96b7e187194
vendor|19|419430400|9d3e00345d99eb163d488cb317a139ba99e95bc0ccfa449c3f8824c3a62164ef|ba875b4f16c8a3108fb7930ef59dfbd1f96b582bb43b5c9b197ed984b8d53da6
EOF

[ "$mismatch_count" -eq 0 ] || refuse "partition_identity_mismatch_count_${mismatch_count}"

case "$system_state:$vendor_state" in
    SOURCE:SOURCE)
        printf 'RESULT=COMPATIBLE_EXACT_RC8_SOURCE action=eligible_for_separate_controlled_flash_workflow\n'
        ;;
    TARGET:TARGET)
        printf 'RESULT=ALREADY_EXACT_RC8_TARGET action=do_not_flash\n'
        ;;
    SOURCE:TARGET|TARGET:SOURCE)
        printf 'RESULT=COMPATIBLE_EXACT_MIXED_STATE action=requires_recovery_journal_review_before_any_flash\n'
        ;;
    *)
        refuse "unexpected_mutable_partition_state"
        ;;
esac
