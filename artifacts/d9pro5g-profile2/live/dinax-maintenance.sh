#!/vendor/bin/sh

# Dinax Cure physical maintenance gate.
#
# Network ADB is disabled by the immutable boot properties. It is enabled only
# while a mounted USB drive contains the exact per-station token below. Even
# then, adbd still requires the public key already enrolled in
# /data/misc/adb/adb_keys, and the firewall admits only the direct lab Mac on
# the dedicated Ethernet link.

TOKEN_NAME=".DINAX-CURE-MAINTENANCE"
EXPECTED_TOKEN="__PROVISION_OUTSIDE_SOURCE_CONTROL__"
ADB_PORT="3222"
MARK_PORT="3232"
MAINTENANCE_INTERFACE="eth0"
MAINTENANCE_CLIENT="192.168.77.3/32"
IPTABLES="/system/bin/iptables"
SETPROP="/system/bin/setprop"
SLEEP="/system/bin/sleep"
RESULT_SOURCE="/cache/dinax-cure-d9pro5g-v1-result.txt"
RESULT_COPY="/data/local/tmp/dinax-cure-d9pro5g-v1-result.txt"

publish_recovery_result() {
    [ -f "${RESULT_SOURCE}" ] || return 1
    temporary_result="${RESULT_COPY}.new"
    /system/bin/cp "${RESULT_SOURCE}" "${temporary_result}" || return 1
    /system/bin/chown 0.2000 "${temporary_result}" || return 1
    /system/bin/chmod 0640 "${temporary_result}" || return 1
    /system/bin/mv "${temporary_result}" "${RESULT_COPY}" || return 1
    return 0
}

token_is_present() {
    for volume in /mnt/media_rw/*; do
        token_file="${volume}/${TOKEN_NAME}"
        [ -f "${token_file}" ] || continue
        IFS= read -r supplied_token < "${token_file}"
        [ "${supplied_token}" = "${EXPECTED_TOKEN}" ] && return 0
    done
    return 1
}

delete_firewall_rules() {
    while "${IPTABLES}" -w -C INPUT -i "${MAINTENANCE_INTERFACE}" \
        -s "${MAINTENANCE_CLIENT}" -p tcp --dport "${ADB_PORT}" \
        -j ACCEPT 2>/dev/null; do
        "${IPTABLES}" -w -D INPUT -i "${MAINTENANCE_INTERFACE}" \
            -s "${MAINTENANCE_CLIENT}" -p tcp --dport "${ADB_PORT}" \
            -j ACCEPT || break
    done
    while "${IPTABLES}" -w -C INPUT -p tcp --dport "${ADB_PORT}" \
        -j DROP 2>/dev/null; do
        "${IPTABLES}" -w -D INPUT -p tcp --dport "${ADB_PORT}" \
            -j DROP || break
    done
}

install_firewall_rules() {
    delete_firewall_rules

    # Insert DROP first, then the narrow ACCEPT above it.
    "${IPTABLES}" -w -I INPUT 1 -p tcp --dport "${ADB_PORT}" -j DROP || return 1
    "${IPTABLES}" -w -I INPUT 1 -i "${MAINTENANCE_INTERFACE}" \
        -s "${MAINTENANCE_CLIENT}" -p tcp --dport "${ADB_PORT}" \
        -j ACCEPT || {
            delete_firewall_rules
            return 1
        }

    "${IPTABLES}" -w -C INPUT -i "${MAINTENANCE_INTERFACE}" \
        -s "${MAINTENANCE_CLIENT}" -p tcp --dport "${ADB_PORT}" \
        -j ACCEPT >/dev/null 2>&1 || return 1
    "${IPTABLES}" -w -C INPUT -p tcp --dport "${ADB_PORT}" \
        -j DROP >/dev/null 2>&1 || return 1
    return 0
}

install_mark_firewall_rules() {
    while "${IPTABLES}" -w -C INPUT -i "${MAINTENANCE_INTERFACE}" \
        -s "${MAINTENANCE_CLIENT}" -p tcp --dport "${MARK_PORT}" \
        -j ACCEPT 2>/dev/null; do
        "${IPTABLES}" -w -D INPUT -i "${MAINTENANCE_INTERFACE}" \
            -s "${MAINTENANCE_CLIENT}" -p tcp --dport "${MARK_PORT}" \
            -j ACCEPT || return 1
    done
    while "${IPTABLES}" -w -C INPUT -p tcp --dport "${MARK_PORT}" \
        -j DROP 2>/dev/null; do
        "${IPTABLES}" -w -D INPUT -p tcp --dport "${MARK_PORT}" \
            -j DROP || return 1
    done
    "${IPTABLES}" -w -I INPUT 1 -p tcp --dport "${MARK_PORT}" -j DROP || return 1
    "${IPTABLES}" -w -I INPUT 1 -i "${MAINTENANCE_INTERFACE}" \
        -s "${MAINTENANCE_CLIENT}" -p tcp --dport "${MARK_PORT}" \
        -j ACCEPT || return 1
    "${IPTABLES}" -w -C INPUT -i "${MAINTENANCE_INTERFACE}" \
        -s "${MAINTENANCE_CLIENT}" -p tcp --dport "${MARK_PORT}" \
        -j ACCEPT >/dev/null 2>&1 || return 1
    "${IPTABLES}" -w -C INPUT -p tcp --dport "${MARK_PORT}" \
        -j DROP >/dev/null 2>&1 || return 1
}

disable_maintenance() {
    # Close adbd before removing the firewall so there is no exposed interval.
    "${SETPROP}" service.adb.tcp.port -1
    "${SETPROP}" ctl.restart adbd
    "${SLEEP}" 1
    delete_firewall_rules
    "${SETPROP}" vendor.dinax.maintenance inactive
}

enable_maintenance() {
    if ! install_firewall_rules; then
        disable_maintenance
        "${SETPROP}" vendor.dinax.maintenance firewall-failed
        return 1
    fi

    "${SETPROP}" service.adb.tcp.port "${ADB_PORT}"
    "${SETPROP}" ctl.restart adbd
    "${SETPROP}" vendor.dinax.maintenance active
    return 0
}

last_state="unknown"
result_published="no"
if install_mark_firewall_rules; then
    "${SETPROP}" vendor.curebox.mark active
else
    "${SETPROP}" vendor.curebox.mark firewall-failed
fi
while true; do
    if [ "${result_published}" != "yes" ] && publish_recovery_result; then
        result_published="yes"
    fi

    if token_is_present; then
        current_state="active"
    else
        current_state="inactive"
    fi

    if [ "${current_state}" != "${last_state}" ]; then
        if [ "${current_state}" = "active" ]; then
            enable_maintenance || current_state="inactive"
        else
            disable_maintenance
        fi
        last_state="${current_state}"
    fi

    "${SLEEP}" 2
done
