# selftest

The runner's own test, not an egress anyone should use. Its "client" is xray
with a SOCKS inbound on the namespace's loopback and a direct outbound, so the
egress it makes leaves through the namespace's NAT straight to the provider —
the same path as no egress at all. It exists to exercise everything the runner
does (namespace, veth, NAT, fail-closed rules, the sandboxed client and bridge
units, credentials, supervision) on a real gateway without touching the
egresses that carry the house.

`internal: true` keeps it out of the egress list and the fallback order.
Start it by hand, check it, stop it:

    systemctl start shunt-driver@selftest
    curl --socks5-hostname 192.168.244.14:1093 https://ifconfig.co
    /opt/shunt/scripts/egress_run.py selftest status
    systemctl stop shunt-driver@selftest
