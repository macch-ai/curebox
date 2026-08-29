#!/vendor/bin/sh

# Public CureBox image policy: there is no reusable maintenance credential and
# cured devices never expose network ADB. Recognition uses the signed passive
# receipt publisher on TCP/3232 over the isolated direct Ethernet link.

MARK_PORT="3232"
MARK_INTERFACE="eth0"
MARK_CLIENT="192.168.77.3/32"
IPTABLES="/system/bin/iptables"
SETPROP="/system/bin/setprop"
SLEEP="/system/bin/sleep"

close_network_adb() {
    "${SETPROP}" persist.adb.tcp.port -1
    "${SETPROP}" service.adb.tcp.port -1
    "${SETPROP}" ctl.restart adbd
    "${SETPROP}" vendor.dinax.maintenance disabled
}

install_mark_firewall_rules() {
    while "${IPTABLES}" -w -C INPUT -i "${MARK_INTERFACE}" \
        -s "${MARK_CLIENT}" -p tcp --dport "${MARK_PORT}" \
        -j ACCEPT 2>/dev/null; do
        "${IPTABLES}" -w -D INPUT -i "${MARK_INTERFACE}" \
            -s "${MARK_CLIENT}" -p tcp --dport "${MARK_PORT}" \
            -j ACCEPT || return 1
    done
    while "${IPTABLES}" -w -C INPUT -p tcp --dport "${MARK_PORT}" \
        -j DROP 2>/dev/null; do
        "${IPTABLES}" -w -D INPUT -p tcp --dport "${MARK_PORT}" \
            -j DROP || return 1
    done
    "${IPTABLES}" -w -I INPUT 1 -p tcp --dport "${MARK_PORT}" -j DROP || return 1
    "${IPTABLES}" -w -I INPUT 1 -i "${MARK_INTERFACE}" \
        -s "${MARK_CLIENT}" -p tcp --dport "${MARK_PORT}" \
        -j ACCEPT || return 1
}

close_network_adb
if install_mark_firewall_rules; then
    "${SETPROP}" vendor.curebox.mark active
else
    "${SETPROP}" vendor.curebox.mark firewall-failed
fi

while true; do
    close_network_adb
    "${SLEEP}" 30
done
