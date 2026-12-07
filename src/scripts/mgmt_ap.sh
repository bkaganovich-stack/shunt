#!/usr/bin/env bash
# Out-of-band management Wi-Fi AP for the gateway.
#
# Brings up an isolated, management-only access point on the built-in Wi-Fi
# (Intel 3165 / wlan0). Lets you reach the web UI at http://192.168.99.1 from
# a phone/laptop without depending on the wired topology — a rescue channel
# that survives interface/topology switches.
#
# Isolated by design:
#   * static 192.168.99.1/24 on wlan0 (no overlap with LAN/router subnets)
#   * its own DHCP via a DEDICATED dnsmasq instance (DHCP-only, port=0) so the
#     production DNS dnsmasq is never touched
#   * management-only: AP clients reach the gateway itself, their traffic is
#     NOT forwarded/proxied to the internet (minimal attack surface)
#
# Usage: mgmt_ap.sh up | down | status
set -euo pipefail

# Auto-detect the wireless interface to run the AP on.
# Prefer a NON-iwlwifi radio: the built-in Intel 3165 advertises AP but its
# firmware tears the AP down ~2s after START_AP (won't beacon). An external
# ath9k_htc / rtl* / mt7* dongle is the real AP. Fall back to whatever exists.
#
# Only an interface udev has finished with counts (its /run/udev/data/n<index>
# entry exists): the card appears as wlan0 and is renamed wlp2s0 a moment
# later. At boot this unit starts while the driver is still loading, and on
# 2026-11-27 it took the name before the rename (hostapd then asked for a
# wlan0 that no longer existed) and, on the boot before, found no card at all
# and carried on with an empty name.
SYSNET="${SHUNT_SYSNET:-/sys/class/net}"
UDEVDB="${SHUNT_UDEVDB:-/run/udev/data}"
WIFI_WAIT="${SHUNT_WIFI_WAIT:-30}"

detect_ap_if() {
    local d ifn drv idx fallback=""
    for d in "$SYSNET"/*/wireless; do
        [ -e "$d" ] || continue
        ifn=$(basename "$(dirname "$d")")
        idx=$(cat "$SYSNET/$ifn/ifindex" 2>/dev/null) || continue
        [ -e "$UDEVDB/n$idx" ] || continue
        drv=$(basename "$(readlink -f "$SYSNET/$ifn/device/driver" 2>/dev/null)" 2>/dev/null)
        [ -z "$fallback" ] && fallback="$ifn"
        if [ "$drv" != "iwlwifi" ]; then echo "$ifn"; return; fi
    done
    echo "$fallback"
}

wait_ap_if() {
    local _
    for _ in $(seq 1 "$WIFI_WAIT"); do
        command -v udevadm >/dev/null 2>&1 && udevadm settle -t 5 2>/dev/null || true
        AP_IF=$(detect_ap_if)
        [ -n "$AP_IF" ] && return 0
        sleep 1
    done
    AP_IF=$(detect_ap_if)
    [ -n "$AP_IF" ]
}

AP_IF="${AP_IF:-}"
[ -n "$AP_IF" ] || AP_IF=$(detect_ap_if)
AP_IP=192.168.99.1
AP_CIDR=24
DHCP_START=192.168.99.10
DHCP_END=192.168.99.50
HOSTAPD_CONF=/opt/shunt/config/mgmt-ap-hostapd.conf
DNSMASQ_PID=/run/mgmt-ap-dnsmasq.pid
HOSTAPD_PID=/run/mgmt-ap-hostapd.pid

ACTION="${1:-status}"

ap_down() {
    [ -f "$HOSTAPD_PID" ] && kill "$(cat $HOSTAPD_PID)" 2>/dev/null || true
    [ -f "$DNSMASQ_PID" ] && kill "$(cat $DNSMASQ_PID)" 2>/dev/null || true
    pkill -f "mgmt-ap-hostapd.conf" 2>/dev/null || true
    pkill -f "dnsmasq.*mgmt-ap" 2>/dev/null || true
    rm -f "$HOSTAPD_PID" "$DNSMASQ_PID"
    ip addr flush dev "$AP_IF" 2>/dev/null || true
    ip link set "$AP_IF" down 2>/dev/null || true
    echo "mgmt-AP down"
}

ap_status() {
    if pgrep -f "mgmt-ap-hostapd.conf" >/dev/null 2>&1; then
        echo "running"
        ip -br addr show "$AP_IF" 2>/dev/null || true
    else
        echo "stopped"
    fi
}

ap_up() {
    [ -f "$HOSTAPD_CONF" ] || { echo "ERROR: $HOSTAPD_CONF not found (generate it first)"; exit 1; }
    if [ -z "$AP_IF" ] && ! wait_ap_if; then
        echo "mgmt-ap: Wi-Fi-адаптер не появился за $WIFI_WAIT с — точка доступа не поднимется" >&2
        logger -t shunt-mgmt-ap "Wi-Fi-адаптер не найден, запасной вход недоступен" 2>/dev/null || true
        exit 1
    fi
    [ -d "$SYSNET/$AP_IF" ] || { echo "ERROR: $AP_IF not present (Wi-Fi firmware?)"; exit 1; }

    rfkill unblock wifi 2>/dev/null || true
    # Free the radio from any station-mode manager (EBUSY on AP otherwise)
    pkill -f "wpa_supplicant.*$AP_IF" 2>/dev/null || true
    # Lift the world-domain "00" no-IR ban so the AP may transmit/beacon
    iw reg set "${AP_COUNTRY:-RU}" 2>/dev/null || true
    # Point hostapd at the detected interface (names vary by adapter/MAC)
    sed -i "s/^interface=.*/interface=$AP_IF/" "$HOSTAPD_CONF"
    ap_down 2>/dev/null || true
    sleep 1

    ip link set "$AP_IF" up

    # Without hostapd there is no access point at all, and the interface is left
    # holding the AP address with the link down -- which is exactly what happened
    # here: the out-of-band way into the gateway was silently gone for a day, and
    # the only trace was one line in the journal nobody had reason to read.
    if ! command -v hostapd >/dev/null 2>&1; then
        echo "mgmt-ap: hostapd не установлен — точка доступа не поднимется." >&2
        echo "mgmt-ap: установите её: apt-get install -y hostapd" >&2
        logger -t shunt-mgmt-ap "hostapd отсутствует, запасной вход недоступен"
        exit 1
    fi

    # hostapd (foreground -B = daemonize)
    hostapd -B -P "$HOSTAPD_PID" "$HOSTAPD_CONF"

    # Address AFTER hostapd, not before. Taking the radio over re-initialises
    # the interface and the kernel drops its IPv4 address on the way, so the
    # old order produced an access point that answered on no address at all:
    # a client could associate, get a lease, be told the gateway was
    # 192.168.99.1, and find nothing there. Assign it once hostapd holds the
    # interface, then check that it stuck rather than announcing success.
    for _ in $(seq 1 10); do
        ip addr show dev "$AP_IF" | grep -q "inet $AP_IP/" && break
        ip addr add "$AP_IP/$AP_CIDR" dev "$AP_IF" 2>/dev/null || true
        sleep 1
    done
    if ! ip addr show dev "$AP_IF" | grep -q "inet $AP_IP/"; then
        echo "mgmt-ap: не удалось закрепить $AP_IP на $AP_IF — входа по Wi-Fi нет" >&2
        logger -t shunt-mgmt-ap "адрес $AP_IP не закрепился, запасной вход не работает"
        exit 1
    fi

    # DHCP only (port=0 disables DNS → no clash with the production resolver).
    # Started last: --bind-interfaces claims its socket once, so it has to see
    # the address already in place.
    dnsmasq --port=0 \
        --interface="$AP_IF" --bind-interfaces \
        --dhcp-range="$DHCP_START,$DHCP_END,255.255.255.0,12h" \
        --dhcp-option=3,"$AP_IP" \
        --dhcp-authoritative \
        --pid-file="$DNSMASQ_PID" \
        --log-facility=/opt/shunt/logs/mgmt-ap-dnsmasq.log \
        --conf-file=/dev/null \
        --dhcp-leasefile=/run/mgmt-ap.leases \
        --except-interface=lo

    echo "mgmt-AP up: SSID see $HOSTAPD_CONF, UI at http://$AP_IP"
}

case "$ACTION" in
    up)     ap_up ;;
    down)   ap_down ;;
    status) ap_status ;;
    detect) wait_ap_if && echo "$AP_IF" ;;
    *)      echo "usage: $0 up|down|status|detect"; exit 1 ;;
esac
