#!/usr/bin/env bash
# iptables TProxy setup for xray-core transparent proxy
# Called by shunt.service ExecStartPost / ExecStopPost
set -euo pipefail

ACTION="${1:-up}"
TPROXY_PORT=12345
TPROXY_MARK=1
XRAY_MARK=255   # mark on xray's own outbound sockets (set in xray config)
# Whichever NTP client the box has (chrony on Ubuntu 26.04, timesyncd before).
NTP_UIDS=$(for u in _chrony systemd-timesync; do id -u "$u" 2>/dev/null || true; done | tr '\n' ' ')

# ── Resolve topology + interfaces ─────────────────────────────────────────────
# Priority 1: network.conf written by install.sh / switch scripts
NET_CONF=/opt/shunt/config/network.conf
if [[ -f "$NET_CONF" ]] && grep -q '^LAN_IF=' "$NET_CONF"; then
    # shellcheck source=/dev/null
    source "$NET_CONF"
fi

# TOPOLOGY=loop   : single NIC, gateway sits inside the router's LAN (hairpin).
#                   The router does the final NAT to the internet.
# TOPOLOGY=inline : gateway sits between ISP and router. LAN_IF faces the router
#                   (forwarded traffic enters here), WAN_IF faces the ISP and is
#                   where the gateway MASQUERADEs everything to the internet.
TOPOLOGY="${TOPOLOGY:-loop}"

# Priority 2: environment variable.  Priority 3: auto-detect from default route.
if [[ -z "${LAN_IF:-}" ]]; then
    LAN_IF=$(ip route show default 2>/dev/null \
             | awk 'NR==1{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); break}}')
fi

[[ -z "${LAN_IF:-}" || "$LAN_IF" == "lo" ]] && \
    { echo "ERROR: cannot resolve LAN interface (set LAN_IF in $NET_CONF)"; exit 1; }

if [[ "$TOPOLOGY" == "inline" ]]; then
    [[ -z "${WAN_IF:-}" ]] && \
        { echo "ERROR: inline topology needs WAN_IF in $NET_CONF"; exit 1; }
    EGRESS_IF="$WAN_IF"   # internet-facing interface to MASQUERADE on
else
    EGRESS_IF="$LAN_IF"   # loop: same NIC carries egress (router NATs upstream)
fi

# Detect gateway IP dynamically so rules work on any device. Only used by the
# legacy LAN_IP-specific DNS-redirect cleanup; the active rules don't need it.
# In inline the LAN may have no IP until its carrier is up, so this is NOT fatal.
LAN_IP=$(ip -4 addr show "$LAN_IF" 2>/dev/null | grep -oP '(?<=inet )\d+\.\d+\.\d+\.\d+' | head -1 || true)
[ -n "$LAN_IP" ] || LAN_IP="0.0.0.0"

AGVPN_SOCKS_PORT=${AGVPN_SOCKS_PORT:-1081}

# Resolvers that must be reached directly, never through the tunnel: the
# provider's, from the DHCP lease, and the ones the user set for direct names
# (dns.upstream_ru). dnsmasq asks the latter for every direct name; without a
# rule here its queries are TPROXYed into xray, and when the provider's own
# resolvers stop answering (2026-12-08) a fallback added in settings would
# not help.
direct_dns() {
    {
        grep -hs '^DNS=' /run/systemd/netif/leases/* 2>/dev/null | cut -d= -f2 | tr ' ' '\n' | head -4
        python3 -I -c 'import json,sys
try:
    print("\n".join(json.load(open(sys.argv[1])).get("dns", {}).get("upstream_ru", [])[:8]))
except Exception:
    pass' /opt/shunt/config/settings.json 2>/dev/null
    } | cut -d'#' -f1 | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | sort -u
}

flush_rules() {
    iptables -t mangle -D PREROUTING -j XRAY_PREROUTING 2>/dev/null || true
    iptables -t mangle -D OUTPUT     -j XRAY_OUTPUT     2>/dev/null || true
    iptables -t mangle -F XRAY_PREROUTING 2>/dev/null || true
    iptables -t mangle -F XRAY_OUTPUT     2>/dev/null || true
    iptables -t mangle -X XRAY_PREROUTING 2>/dev/null || true
    iptables -t mangle -X XRAY_OUTPUT     2>/dev/null || true
    iptables -t mangle -D OUTPUT -j XRAY_ACCT 2>/dev/null || true
    iptables -t mangle -D INPUT  -j XRAY_ACCT 2>/dev/null || true
    iptables -t mangle -F XRAY_ACCT 2>/dev/null || true
    iptables -t mangle -X XRAY_ACCT 2>/dev/null || true
    ip rule  del fwmark $TPROXY_MARK table 100 2>/dev/null || true
    ip rule  del to 1.1.1.1/32 priority 50 lookup main 2>/dev/null || true
    for _dns in $(direct_dns); do
        ip rule del to "$_dns/32" priority 50 lookup main 2>/dev/null || true
    done
    ip rule  del to 1.0.0.1/32 priority 50 lookup main 2>/dev/null || true
    ip rule  del uidrange 994-994 priority 50 lookup main 2>/dev/null || true
    for _u in $NTP_UIDS; do ip rule del uidrange "$_u-$_u" priority 50 lookup main 2>/dev/null || true; done
    ip rule  del fwmark 0xff priority 40 lookup main 2>/dev/null || true
    ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null || true
    # DNS redirect cleanup — both old (LAN_IP-specific) and new (any dst) forms
    iptables -t mangle -D XRAY_PREROUTING -p udp --dport 53 -j RETURN 2>/dev/null || true
    iptables -t mangle -D XRAY_PREROUTING -p tcp --dport 53 -j RETURN 2>/dev/null || true
    iptables -t nat -D PREROUTING -p udp --dport 53 -d "$LAN_IP" -j REDIRECT --to-port 5335 2>/dev/null || true
    iptables -t nat -D PREROUTING -p tcp --dport 53 -d "$LAN_IP" -j REDIRECT --to-port 5335 2>/dev/null || true
    iptables -t nat -D PREROUTING -p udp --dport 53 -j REDIRECT --to-port 5335 2>/dev/null || true
    iptables -t nat -D PREROUTING -p tcp --dport 53 -j REDIRECT --to-port 5335 2>/dev/null || true
    # Inbound forwards: found by their comment, so they go away whatever
    # interface they were installed on -- the same reason the MASQUERADE and
    # edge-firewall cleanup below scans instead of trusting the current WAN_IF.
    for _tbl in nat filter; do
        _chain=PREROUTING; [[ "$_tbl" == filter ]] && _chain=FORWARD
        while IFS= read -r _spec; do
            [[ -z "$_spec" ]] && continue
            # shellcheck disable=SC2086
            iptables -t "$_tbl" ${_spec/-A/-D} 2>/dev/null || true
        done < <(iptables -t "$_tbl" -S "$_chain" 2>/dev/null \
                 | grep -- '--comment shunt-inbound' || true)
    done
    # FCM bypass cleanup (try both possible egress interfaces)
    iptables -t nat -D POSTROUTING -o "$LAN_IF" -p tcp --dport 5228 -j MASQUERADE 2>/dev/null || true
    [[ -n "${WAN_IF:-}" ]] && iptables -t nat -D POSTROUTING -o "$WAN_IF" -p tcp --dport 5228 -j MASQUERADE 2>/dev/null || true
    # inline general MASQUERADE + WAN edge-firewall cleanup — UNCONDITIONAL:
    # scan the live ruleset and remove these on WHATEVER interface they sit on, instead of
    # relying on the current WAN_IF. In loop WAN_IF is empty, so a left-over inline rule on
    # the old WAN (e.g. enx) would otherwise persist — that DROP answered ICMP but blocked
    # new TCP:22 and locked out SSH after a rollback (the 2026-06-20 rollback bug).
    for _if in $(iptables -t nat -S POSTROUTING 2>/dev/null | grep -oP '(?<=-o )\S+(?= -j MASQUERADE)' | sort -u || true); do
        iptables -t nat -D POSTROUTING -o "$_if" -j MASQUERADE 2>/dev/null || true
    done
    for _if in $(iptables -S INPUT 2>/dev/null | grep -oP '(?<=-i )\S+(?= -j DROP)' | sort -u || true); do
        iptables -D INPUT -i "$_if" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
        iptables -D INPUT -i "$_if" -p icmp --icmp-type echo-request -j ACCEPT 2>/dev/null || true
        iptables -D INPUT -i "$_if" -j DROP 2>/dev/null || true
    done
    for _if in $(iptables -S FORWARD 2>/dev/null | grep -oP '(?<=-i )\S+(?= -j DROP)' | sort -u || true); do
        iptables -D FORWARD -i "$_if" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
        iptables -D FORWARD -i "$_if" -j DROP 2>/dev/null || true
    done
}

if [ "$ACTION" = "down" ]; then
    flush_rules
    echo "iptables TProxy rules removed"
    exit 0
fi

# ── UP ──────────────────────────────────────────────────────────────────────

# Anything below can fail -- a missing account for an owner match, an interface
# that went away -- and set -e would then stop half way, leaving the PREROUTING
# jump in place with nothing listening on the tproxy port. That is not a
# degraded gateway, it is one that silently drops every forwarded packet. So a
# failed setup withdraws whatever it managed to install.
trap 'rc=$?; if [ $rc -ne 0 ]; then
          flush_rules
          echo "iptables: setup failed (exit $rc) -- rules withdrawn" >&2
      fi
      exit $rc' EXIT

# Kernel requirements
sysctl -qw net.ipv4.ip_forward=1
sysctl -qw net.ipv4.conf.all.route_localnet=1
sysctl -qw net.ipv4.conf.$LAN_IF.route_localnet=1

# Clean up any stale rules
flush_rules

# IP rule: packets marked with TPROXY_MARK go to local loopback (table 100)
ip rule  add fwmark $TPROXY_MARK table 100 priority 100
# DoH resolvers reached DIRECT (RU-ISP vantage) so Cloudflare returns Russian
# CDN IPs for .ru services (avito/banks). Via the VPN it returned foreign nodes
# that silently drop RU-ISP clients -> broken avito photos (fixed 2026-07-09).
# xray marks its own outbound sockets with $XRAY_MARK so they can leave the box
# directly. Without a rule sending that mark to the main table they fall through
# to sing-box's auto_route rule 9003 ("from 0.0.0.0 iif lo lookup 2022"), get a
# source address of 172.19.0.1 and re-enter tun0 — a loop that surfaces as a
# storm of "no route to host" on outbound/direct[bypass] and kills all direct
# (i.e. Russian) traffic while the tunnelled path keeps working.
ip rule  add fwmark 0xff priority 40 lookup main 2>/dev/null || true
ip rule  add to 1.1.1.1/32 priority 50 lookup main 2>/dev/null || true
# The provider's own resolvers, straight from the DHCP lease. On a provider that
# blocks or resets public DoH these are the only names the box can resolve, and
# without a rule of their own the queries disappear into the tunnel -- which
# cannot come up, because bringing it up needs a name resolved first.
for _dns in $(direct_dns); do
    ip rule add to "$_dns/32" priority 50 lookup main 2>/dev/null || true
done
ip rule  add to 1.0.0.1/32 priority 50 lookup main 2>/dev/null || true
ip rule  add uidrange 994-994 priority 50 lookup main 2>/dev/null || true   # AdGuard CLI (agvpn) egress -> direct
# The clock's own way out: direct, like the AdGuard client's. NTP through a
# tunnel is a circle -- the tunnels need the right time to come up (a TLS
# certificate "not yet valid", WireGuard's handshake timestamps) and the time
# needs a tunnel. After a power cut on 2026-10-22 the board's clock came back
# 35 days behind and chrony needed 9.5 min to get through; TrustTunnel waited
# for it. NTS authenticates the answer, so going direct costs nothing.
for _u in $NTP_UIDS; do ip rule add uidrange "$_u-$_u" priority 50 lookup main 2>/dev/null || true; done
ip route add local 0.0.0.0/0 dev lo table 100

# ── PREROUTING: intercept forwarded LAN traffic ────────────────────────────
iptables -t mangle -N XRAY_PREROUTING
iptables -t mangle -A PREROUTING -j XRAY_PREROUTING

# Skip already-marked (xray's own) traffic
# The isolated egresses live in netns on 192.168.244.0/24, one /30 each: FPTN
# on .0/30, the cascade's AmneziaWG on .4/30, TrustTunnel on .8/30, drivers
# (egress_run.py) from .12/30 on. Their exclusion
# belongs here, not in their scripts: this chain is flushed and rebuilt on
# every shunt restart, so a rule added elsewhere silently disappears and the
# egress starts being TPROXY-ed into the primary one — a second exit must never
# be able to disturb the first.
iptables -t mangle -A XRAY_PREROUTING -s 192.168.244.0/24 -j RETURN
iptables -t mangle -A XRAY_PREROUTING -m mark --mark $XRAY_MARK -j RETURN
# Skip multicast / broadcast
iptables -t mangle -A XRAY_PREROUTING -d 224.0.0.0/4   -j RETURN
iptables -t mangle -A XRAY_PREROUTING -d 240.0.0.0/4   -j RETURN
# Skip private/local destinations (private ranges handled by xray routing)
#
# 100.64.0.0/10 is RFC 6598, the space carriers use for their own side of a
# CGNAT. On such a provider it is the gateway's OWN WAN address -- so without
# this line every packet arriving for the box itself is TPROXY'd into xray
# instead of being delivered: DNS answers, TLS server-hellos, everything. The
# box then behaves as if the internet were unreachable while tcpdump shows the
# replies arriving, which is as confusing as it sounds. Providers on RFC1918
# WAN addresses never showed it, because 10.0.0.0/8 below already covered them.
#
# These use decline_dest, not a bare RETURN, for a reason worth stating plainly:
# there are TWO transparent proxies on this box. xray intercepts here, in
# netfilter, before the routing decision; sing-box runs a tun with auto_route
# whose ip rules take whatever survives that decision. So "xray declines this"
# and "this is not proxied" were never the same sentence -- a bare RETURN hands
# the packet to the other proxy instead of to the kernel.
#
# Measured, not assumed: in one day sing-box's tun took 1124 connections that
# xray had declined and sent 1201 of them into the tunnel, including ~324 to
# port 5228 -- the Google FCM traffic excepted a few lines below precisely so
# that it would NOT be proxied. The exception was being undone by the other
# proxy the whole time. The same ambiguity is what let ICMP fall into a SOCKS
# outbound that cannot carry it.
#
# The bypass mark closes it: ip rule 40 sends marked packets to the main table,
# past both interception paths, so a decline is a decline.
decline_dest() {
    iptables -t mangle -A XRAY_PREROUTING -d "$1" -j MARK --set-mark $XRAY_MARK
    iptables -t mangle -A XRAY_PREROUTING -d "$1" -j RETURN
}
decline_dest 100.64.0.0/10
decline_dest 127.0.0.0/8
decline_dest 10.0.0.0/8
decline_dest 172.16.0.0/12
decline_dest 192.168.0.0/16
# Skip DHCP
iptables -t mangle -A XRAY_PREROUTING -d 255.255.255.255 -j RETURN
# Skip DNS port 53 — handled separately by nat PREROUTING REDIRECT to dnsmasq.
# This intercepts hardcoded resolvers (8.8.8.8, 8.8.4.4, etc.) before TProxy sees them.
iptables -t mangle -A XRAY_PREROUTING -p udp --dport 53 -j RETURN
iptables -t mangle -A XRAY_PREROUTING -p tcp --dport 53 -j RETURN
# ── ICMP leaves without the tunnel ────────────────────────────────────────────
# A SOCKS tunnel cannot carry ICMP, and sing-box says so plainly before dropping
# it: "icmp is not supported by default outbound: proxy" -- 5562 times in one
# day on this gateway. That is the downstream router asking every fifteen
# seconds whether it has internet and being told, in effect, that it does not.
# Two consequences, both bad: `ping` from anything behind the box is a lie, and
# so is `ping` on the box itself, where the tun answers for every address --
# including 192.0.2.1, which nobody on earth replies to. The first diagnostic
# anyone reaches for was broken in both directions.
#
# Marking it sends it out of the WAN the way an ordinary host's would. Echo
# requests carry nothing worth tunnelling; being able to tell whether the
# network works is worth more.
iptables -t mangle -A XRAY_PREROUTING -p icmp -j MARK --set-mark $XRAY_MARK
iptables -t mangle -A XRAY_PREROUTING -p icmp -j RETURN
# Skip Google FCM (Firebase Cloud Messaging) port 5228 — bypass xray entirely.
# FCM is Google Home's persistent backend connection; routing it through xray caused
# the tunnel to act as a middleman and drop the connection every ~2 minutes, causing
# "Connecting to Home" flashes on Google displays. Direct kernel forwarding + NAT is
# much more stable. MASQUERADE below ensures the reply path is symmetric.
iptables -t mangle -A XRAY_PREROUTING -p tcp --dport 5228 -j MARK --set-mark $XRAY_MARK
iptables -t mangle -A XRAY_PREROUTING -p tcp --dport 5228 -j RETURN
# TPROXY TCP and UDP to xray
iptables -t mangle -A XRAY_PREROUTING -p tcp -j TPROXY \
    --on-port $TPROXY_PORT --tproxy-mark $TPROXY_MARK
iptables -t mangle -A XRAY_PREROUTING -p udp -j TPROXY \
    --on-port $TPROXY_PORT --tproxy-mark $TPROXY_MARK

# ── OUTPUT: intercept locally-generated traffic (from mini PC itself) ──────
iptables -t mangle -N XRAY_OUTPUT
iptables -t mangle -A OUTPUT -j XRAY_OUTPUT

iptables -t mangle -A XRAY_OUTPUT -m mark --mark $XRAY_MARK -j RETURN
# AdGuard VPN CLI (user agvpn) egress must bypass this tunnel -> DIRECT to reach AdGuard servers (else loop)
if getent passwd agvpn >/dev/null 2>&1; then
    iptables -t mangle -A XRAY_OUTPUT -m owner --uid-owner agvpn -j RETURN
else
    echo "iptables: no agvpn account (adguardvpn-cli not installed) --" \
         "skipping its direct-egress exemption" >&2
fi
for _u in $NTP_UIDS; do   # the clock goes direct: see its ip rule above
    iptables -t mangle -A XRAY_OUTPUT -m owner --uid-owner "$_u" -j RETURN
done
iptables -t mangle -A XRAY_OUTPUT -d 224.0.0.0/4   -j RETURN
iptables -t mangle -A XRAY_OUTPUT -d 240.0.0.0/4   -j RETURN
iptables -t mangle -A XRAY_OUTPUT -d 100.64.0.0/10 -j RETURN
iptables -t mangle -A XRAY_OUTPUT -d 127.0.0.0/8   -j RETURN
iptables -t mangle -A XRAY_OUTPUT -d 10.0.0.0/8    -j RETURN
iptables -t mangle -A XRAY_OUTPUT -d 172.16.0.0/12 -j RETURN
iptables -t mangle -A XRAY_OUTPUT -d 192.168.0.0/16 -j RETURN
# The box's own ICMP, for the same reason as above -- and this half is the one
# that fooled our own monitoring: the WAN health check was `ping 1.1.1.1`, which
# the tun answered locally, so it could not fail in either direction.
iptables -t mangle -A XRAY_OUTPUT -p icmp -j MARK --set-mark $XRAY_MARK
iptables -t mangle -A XRAY_OUTPUT -p icmp -j RETURN
# Mark locally-generated traffic → route via loopback → xray
iptables -t mangle -A XRAY_OUTPUT -p tcp -j MARK --set-mark $TPROXY_MARK
iptables -t mangle -A XRAY_OUTPUT -p udp -j MARK --set-mark $TPROXY_MARK


# ── Traffic accounting: bytes entering the tunnel ───────────────────────────
# Counting-only rules (no target), read by the web UI sampler. The VPN/direct
# split cannot be taken from interface counters: proxied and direct traffic
# both leave via the WAN, and tun0 carries only sing-box's own SOCKS inbound.
# xray's "proxy" outbound talks to the AdGuard SOCKS port on loopback, so this
# is the exact payload going through the tunnel, before encryption.
# Xray's own stats API is deliberately NOT used: it leaked file descriptors and
# took the gateway down on Jun-04 (see the note in the config generator).
iptables -t mangle -N XRAY_ACCT
iptables -t mangle -I OUTPUT 1 -j XRAY_ACCT
iptables -t mangle -I INPUT  1 -j XRAY_ACCT
iptables -t mangle -A XRAY_ACCT -o lo -p tcp --dport $AGVPN_SOCKS_PORT -m comment --comment vpn_up
iptables -t mangle -A XRAY_ACCT -i lo -p tcp --sport $AGVPN_SOCKS_PORT -m comment --comment vpn_down


# ── DNS redirect: перехватываем DNS на ЛЮБОЙ адрес → dnsmasq (порт 5335) ───
# Покрывает: $LAN_IP:53 (из DHCP), 8.8.8.8:53, 8.8.4.4:53 и любые хардкод-резолверы.
# DNS-пакеты пропущены через mangle (RETURN выше), поэтому nat PREROUTING их видит.
iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-port 5335
iptables -t nat -A PREROUTING -p tcp --dport 53 -j REDIRECT --to-port 5335

# ── inline: MASQUERADE all internet-bound traffic on the WAN interface ──────
# In inline topology the gateway is the edge router: traffic it forwards or
# proxies out to the ISP must be source-NATed to the WAN address. In loop mode
# this is skipped — the downstream router performs the final NAT instead.
if [[ "$TOPOLOGY" == "inline" ]]; then
    iptables -t nat -A POSTROUTING -o "$WAN_IF" -j MASQUERADE

    # ── inline WAN edge firewall: default-deny inbound from the internet ──────
    # In inline the WAN port faces the ISP directly, so the admin UI (:80),
    # SSH (:22) and other local services would otherwise be exposed. Allow only
    # replies to traffic we initiated (+ optional ping); drop everything new.
    # Management stays reachable via LAN and the out-of-band Wi-Fi AP, which are
    # different interfaces and untouched by these WAN-scoped rules.
    iptables -A INPUT   -i "$WAN_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A INPUT   -i "$WAN_IF" -p icmp --icmp-type echo-request -j ACCEPT
    iptables -A INPUT   -i "$WAN_IF" -j DROP
    # Forwarded path: let return traffic back to the LAN, block new inbound.
    iptables -A FORWARD -i "$WAN_IF" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

    # ── Inbound forwards, if the operator listed any ────────────────────────
    # Written from settings.json by the interface; a plain four-column file so
    # this script needs no JSON parser in the datapath. Nothing here opens by
    # default: an absent or empty file means the WAN stays shut, which is the
    # state every gateway should be in until somebody decides otherwise.
    #
    # Placed between the ESTABLISHED accept and the DROP on purpose -- after
    # the DROP these would never be reached, which is the kind of ordering
    # mistake that makes a feature look broken instead of closed.
    INBOUND_CONF=/opt/shunt/config/inbound.conf
    if [[ -r "$INBOUND_CONF" ]]; then
        while read -r _proto _wport _dip _dport _rest || [[ -n "${_proto:-}" ]]; do
            [[ -z "${_proto:-}" || "${_proto:0:1}" == "#" ]] && continue
            [[ "$_proto" == tcp || "$_proto" == udp ]] || continue
            [[ "$_wport" =~ ^[0-9]+$ && "$_dport" =~ ^[0-9]+$ ]] || continue
            [[ "$_dip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
            iptables -t nat -A PREROUTING -i "$WAN_IF" -p "$_proto" \
                --dport "$_wport" -m comment --comment shunt-inbound \
                -j DNAT --to-destination "$_dip:$_dport"
            iptables -A FORWARD -i "$WAN_IF" -p "$_proto" -d "$_dip" \
                --dport "$_dport" -m comment --comment shunt-inbound -j ACCEPT
            echo "iptables: inbound $_proto/$_wport -> $_dip:$_dport"
        done < "$INBOUND_CONF"
    fi

    iptables -A FORWARD -i "$WAN_IF" -j DROP
fi

# ── FCM bypass NAT: MASQUERADE port 5228 forwarded traffic ──────────────────
# Since port 5228 is skipped by TProxy (RETURN above), packets from LAN devices
# to FCM:5228 are forwarded by the kernel. MASQUERADE rewrites the source IP to
# the gateway's own IP so that return traffic comes back through the gateway,
# allowing conntrack to forward replies back to the originating device.
# (Redundant under the inline blanket MASQUERADE above, but harmless and keeps
# loop mode covered.)
iptables -t nat -A POSTROUTING -o "$EGRESS_IF" -p tcp --dport 5228 -j MASQUERADE

echo "iptables TProxy rules installed (topology=$TOPOLOGY, egress=$EGRESS_IF, port=$TPROXY_PORT)"
