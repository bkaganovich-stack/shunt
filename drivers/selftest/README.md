# selftest

The runner's own test, not an egress anyone should use. Its "client" is xray
with a SOCKS inbound on the namespace's loopback and a direct outbound, so the
egress it makes leaves through the namespace's NAT straight to the provider —
the same path as no egress at all. It exists to exercise everything the runner
does (namespace, veth, NAT, fail-closed rules, the sandboxed client and bridge
units, credentials, supervision) on a real gateway without touching the
egresses that carry the house.

It resolves names itself, over DoH (1.1.1.1, 8.8.8.8). Neither the
system resolver nor plain DNS works from a namespace: the host's resolv.conf
points at 127.0.0.1, which there is the namespace's own loopback, and port 53
leaving through the veth is caught by the house's DNS interception (PREROUTING
redirects every port-53 packet to the gateway's resolver on :5335, which does
not listen on the veth addresses) and refused. FPTN's `dns.client: host-doh`
is the runner's answer for clients that cannot be given a resolver of their own.

`internal: true` keeps it out of the egress list and the fallback order.
Start it by hand, check it, stop it:

    systemctl start shunt-driver@selftest
    curl --socks5-hostname 192.168.244.14:1093 https://ifconfig.co
    /opt/shunt/scripts/egress_run.py selftest status
    systemctl stop shunt-driver@selftest
