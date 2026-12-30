#!/usr/bin/env bash
# channel.sh — move a gateway between the release and a beta of Shunt, and back.
#
#   SHUNT_GW=user@gateway tools/channel.sh status
#   SHUNT_GW=user@gateway tools/channel.sh beta dist/shunt_2.34.0~beta1_all.deb
#   SHUNT_GW=user@gateway tools/channel.sh release
#
# Optional: SHUNT_GW_KEY=~/.ssh/key. The account needs passwordless sudo.
#
# beta     keeps the release that is installed now, so "release" works with
#          no network: its package goes to /opt/shunt/logs/rollback/release/
#          (self-update prunes only the files directly in rollback/), next to
#          a snapshot of /opt/shunt/config. Then it probes every egress,
#          installs the beta, and probes again. An egress that answered
#          before and does not answer within two minutes after puts the
#          release back by itself.
# release  installs the kept release package (a downgrade) and probes. First it
#          stops what only the beta has, or every driver if the release is
#          from before drivers (2.33 and older). The config snapshot is not
#          restored by itself: a beta that changed a setting the user wants
#          kept would lose it. The path is printed for a manual restore.
# status   installed version, the kept release, snapshots, egress probes.
set -euo pipefail

GW=${SHUNT_GW:?set SHUNT_GW=user@host}
SSH=(ssh -o ConnectTimeout=10)
SCP=(scp -q -o ConnectTimeout=10)
if [ -n "${SHUNT_GW_KEY:-}" ]; then SSH+=(-i "$SHUNT_GW_KEY"); SCP+=(-i "$SHUNT_GW_KEY"); fi
REPO=bkaganovich-stack/shunt

# The part that runs on the gateway, as root. Same text for every action.
IFS= read -r -d '' GW_SIDE <<'GWEOF' || true
set -uo pipefail
KEEP=/opt/shunt/logs/rollback/release
ACTION=$1; shift
EGRESSES="adguard=127.0.0.1:1081 amnezia=192.168.244.6:1083 trusttunnel=192.168.244.10:1084
          warp=192.168.244.6:1086 fptn=192.168.244.2:1082"

# The egresses switched off in the settings, by the installed Shunt's own
# rule (egresses.enabled). Empty if it cannot be read: then every egress is
# probed, as before.
switched_off() {
    python3 - 2>/dev/null <<'PY' || true
import json, sys
sys.path.insert(0, "/opt/shunt/web")
import egresses as eg
s = json.load(open("/opt/shunt/config/settings.json"))
print(" ".join(e for e in eg.order(s) if not eg.enabled(s, e)))
PY
}

probe() {   # prints "name=ok|down|off" for every egress; off = switched off
    local off; off=" $(switched_off) "
    for e in $EGRESSES; do
        n=${e%%=*}; a=${e#*=}
        case "$off" in *" $n "*) echo "$n=off"; continue ;; esac
        c=$(curl -s -o /dev/null -w '%{http_code}' -m 10 --socks5-hostname "$a" \
            https://www.google.com/generate_204 2>/dev/null || true)
        [ "$c" = 204 ] && echo "$n=ok" || echo "$n=down"
    done
}

kept() { ls "$KEEP"/shunt_*_all.deb 2>/dev/null | head -1; }

# For a release from before drivers (2.33 and older): the egresses a beta runs
# as drivers, so the release's own units can take them back: "<id>" for each shunt-driver@<id> that was enabled or running.
stop_drivers() {
    MOVED=""
    for u in $(systemctl list-units --all --plain --no-legend 'shunt-driver@*' 2>/dev/null | awk '{print $1}') \
             $(systemctl list-unit-files --plain --no-legend 'shunt-driver@*' 2>/dev/null | awk '$2=="enabled"{print $1}'); do
        id=${u#shunt-driver@}; id=${id%.service}
        if systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl is-active --quiet "$u" 2>/dev/null; then
            [ "$id" = selftest ] || case " $MOVED " in *" $id "*) ;; *) MOVED="$MOVED $id" ;; esac
        fi
        systemctl disable --now "$u" >/dev/null 2>&1 || true
    done
    for u in $(systemctl list-units --all --plain --no-legend 'shunt-driver*' 2>/dev/null | awk '{print $1}'); do
        systemctl stop "$u" >/dev/null 2>&1 || true
    done
    rm -rf /run/systemd/system/shunt-driver*.d
    systemctl daemon-reload
}

# Going back to a release that runs its egresses as drivers itself (2.34.0 on):
# they are left alone, and its postinst restarts them. Only what the beta's
# package has and the release's has not is stopped, while its files are still
# there. A driver from the signed store belongs to neither and is not touched.
# $1: the release's files, one path per line.
retire_beta_only() {
    local f u id
    for f in $(dpkg -L shunt 2>/dev/null | sed 's|^/usr/lib/|/lib/|'); do
        grep -qxF "$f" <<<"$1" && continue
        case "$f" in
        /opt/shunt/drivers/*/*) ;;
        /opt/shunt/drivers/*)
            id=${f##*/}
            systemctl disable --now "shunt-driver@$id.service" >/dev/null 2>&1 || true
            rm -rf /run/systemd/system/shunt-driver*@"$id".service.d
            echo "stopped the driver only the beta has: $id" ;;
        /lib/systemd/system/*@.*) ;;
        /lib/systemd/system/*.service|/lib/systemd/system/*.timer)
            u=${f##*/}
            systemctl disable --now "$u" >/dev/null 2>&1 || true
            echo "stopped the unit only the beta has: $u" ;;
        esac
    done
    systemctl daemon-reload
}

to_release() {
    local deb files; deb=$(kept)
    [ -n "$deb" ] || { echo "no kept release in $KEEP -- nothing to go back to" >&2; return 1; }
    # Read before anything is stopped: a package that cannot be read must not
    # cost the tunnels that run.
    files=$(dpkg-deb -c "$deb" | awk '{print $6}' | sed 's|^\.||; s|/$||; s|^/usr/lib/|/lib/|') && [ -n "$files" ] || {
        echo "cannot read $deb -- nothing was changed" >&2; return 1; }
    echo "== back to $(basename "$deb")"
    MOVED=""
    if grep -qxF /lib/systemd/system/shunt-driver@.service <<<"$files"; then
        retire_beta_only "$files"
    else
        stop_drivers
    fi
    DEBIAN_FRONTEND=noninteractive apt-get -y -q install --allow-downgrades "$deb" >/dev/null || return 1
    # A release from before drivers: its postinst restarts only what runs, and
    # its unit for a moved egress does not run yet: bring each back under its
    # old unit.
    for id in $MOVED; do
        # FPTN's release unit is its own; the others are shunt-egress@ instances.
        case "$id" in
            fptn) u=shunt-fptn-egress.service ;;
            *)    u="shunt-egress@$id.service" ;;
        esac
        case "$u" in shunt-egress@*) f=/lib/systemd/system/shunt-egress@.service ;; *) f="/lib/systemd/system/$u" ;; esac
        if [ -f "$f" ]; then
            systemctl enable --now "$u" >/dev/null 2>&1 || true
            echo "back on $u"
        fi
    done
    echo "installed: $(dpkg-query -W -f '${Version}' shunt)"
    echo "config snapshots (not restored): $(ls -t "$KEEP"/config-*.tgz 2>/dev/null | head -1)"
}

case "$ACTION" in
status)
    echo "installed: $(dpkg-query -W -f '${Version}' shunt)"
    echo "kept release: $(kept || true)"
    ls -t "$KEEP"/config-*.tgz 2>/dev/null | head -3 | sed 's/^/snapshot: /'
    systemctl list-units --all --plain --no-legend 'shunt-driver*' 2>/dev/null | sed 's/^/driver unit: /'
    probe
    ;;
keep)   # $1: the release package, copied here by the caller
    ver=$(dpkg-query -W -f '${Version}' shunt)
    case "$ver" in *~*) echo "a beta ($ver) is installed; the kept release stays as it is"; rm -f "$1"; exit 0 ;; esac
    [ "$(dpkg-deb -f "$1" Version)" = "$ver" ] || { echo "package is not the installed $ver" >&2; exit 1; }
    install -d -m 700 "$KEEP"
    rm -f "$KEEP"/shunt_*_all.deb
    mv "$1" "$KEEP/"
    tar czf "$KEEP/config-$ver-$(date +%Y%m%dT%H%M%S).tgz" -C /opt/shunt config
    chmod 600 "$KEEP"/config-*.tgz
    ls -t "$KEEP"/config-*.tgz | tail -n +6 | xargs -r rm -f
    echo "kept: $(kept), config snapshot taken"
    ;;
beta)   # $1: the beta package
    [ -n "$(kept)" ] || { echo "no kept release -- refusing to install a beta without a way back" >&2; exit 1; }
    before=$(probe); echo "before:"; echo "$before" | sed 's/^/  /'
    echo "== installing $(dpkg-deb -f "$1" Version)"
    # --reinstall: a rebuilt beta keeps its version number, and without it apt
    # reports "already the newest version" and installs nothing (2026-12-08).
    if ! DEBIAN_FRONTEND=noninteractive apt-get -y -q install --reinstall --allow-downgrades "$1" >/dev/null; then
        echo "install failed"; to_release; exit 1
    fi
    rm -f "$1"
    for i in $(seq 12); do
        sleep 10
        after=$(probe); lost=""
        for l in $before; do
            [ "${l#*=}" = ok ] || continue
            echo "$after" | grep -qx "${l%%=*}=ok" || lost="$lost ${l%%=*}"
        done
        [ -z "$lost" ] && break
    done
    echo "after:"; echo "$after" | sed 's/^/  /'
    if [ -n "$lost" ]; then
        echo "lost after two minutes:$lost -- putting the release back"
        to_release; probe; exit 1
    fi
    echo "beta $(dpkg-query -W -f '${Version}' shunt) is in; every egress that answered before answers"
    ;;
release)
    to_release || exit 1
    sleep 20; probe
    ;;
esac
GWEOF

run_gw() { "${SSH[@]}" "$GW" "sudo -n bash -s -- $*" <<<"$GW_SIDE"; }

case "${1:-}" in
status)
    run_gw status ;;
beta)
    deb=${2:?usage: $0 beta <shunt_X~betaN_all.deb>}
    case "$(basename "$deb")" in *~beta*) ;; *) echo "$deb is not a beta package" >&2; exit 1 ;; esac
    cur=$("${SSH[@]}" "$GW" "dpkg-query -W -f '\${Version}' shunt")
    case "$cur" in
    *~*) echo "on beta $cur already; the kept release stays" ;;
    *)   tmp=$(mktemp -d)
         gh release download "v$cur" -R "$REPO" -p "shunt_${cur}_all.deb" -D "$tmp"
         (cd "$tmp" && gh release download "v$cur" -R "$REPO" -p SHA256SUMS && \
              grep " shunt_${cur}_all.deb\$" SHA256SUMS | shasum -a 256 -c -)
         "${SCP[@]}" "$tmp/shunt_${cur}_all.deb" "$GW:/tmp/"
         rm -rf "$tmp"
         run_gw keep "/tmp/shunt_${cur}_all.deb" ;;
    esac
    "${SCP[@]}" "$deb" "$GW:/tmp/"
    run_gw beta "/tmp/$(basename "$deb")" ;;
release)
    run_gw release ;;
*)
    sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
