#!/usr/bin/env bash
# Build shunt-egress-bin: the third-party clients for the cascade egresses.
#
#   ./packaging/build-egress.sh <dir>
#
# <dir> holds amneziawg-go, awg and trusttunnel_client, already verified (see
# docs/EGRESS.md for how each was obtained). TrustTunnel clients before 1.3.0
# came with a separate setup_wizard, which then has to be there too; since
# 1.3.0 the wizard is `trusttunnel_client --setup-wizard`. Kept out of the
# main package for the same reason xray is: they are per-architecture binaries
# with their own release cycles, and repackaged unmodified.
set -euo pipefail
# The build host's umask must not leak into the package: on the gateway it is
# 002, which made every directory group-writable.
umask 022
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=${1:?usage: build-egress.sh <dir-with-binaries>}
OUT="$ROOT/dist"; mkdir -p "$OUT"
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT
for b in amneziawg-go awg trusttunnel_client; do
    [ -x "$SRC/$b" ] || { echo "$SRC/$b missing or not executable" >&2; exit 1; }
done
TT=$("$SRC/trusttunnel_client" --version 2>/dev/null | awk '{print $NF; exit}')
TT=${TT#v}
BINS=(amneziawg-go awg trusttunnel_client)
BREAKS=""
case "$TT" in
    0.*|1.[0-2].*)
        [ -x "$SRC/setup_wizard" ] || { echo "TrustTunnel $TT needs $SRC/setup_wizard" >&2; exit 1; }
        BINS+=(setup_wizard) ;;
    *)
        "$SRC/trusttunnel_client" --setup-wizard --help >/dev/null 2>&1 \
            || { echo "trusttunnel_client $TT has no --setup-wizard" >&2; exit 1; }
        # Without setup_wizard, an older Shunt's TrustTunnel adapter fails at
        # the driver's next start.
        BREAKS="Breaks: shunt (<< 2.34.0~beta12)" ;;
esac
AWG=$("$SRC/awg" --version 2>/dev/null | awk '{print $2; exit}' | sed 's/^v//')
VER="${TT}+awg${AWG}"
ARCH=$(dpkg --print-architecture)
C="$STAGE/pkg"
install -d "$C/DEBIAN" "$C/opt/shunt/egress/bin" "$C/usr/share/doc/shunt-egress-bin"
for b in "${BINS[@]}"; do install -m 755 "$SRC/$b" "$C/opt/shunt/egress/bin/"; done
install -m 755 "$ROOT/packaging/egress-bin.postinst" "$C/DEBIAN/postinst"
install -m 644 "$ROOT/packaging/copyright.egress" "$C/usr/share/doc/shunt-egress-bin/copyright"
printf 'shunt-egress-bin (%s) stable; urgency=medium\n\n  * TrustTunnel client %s (AdGuard release, signature verified),\n    amneziawg-go and amneziawg-tools %s built from upstream tags,\n    repackaged unmodified.\n\n -- Boris Kaganovich <bkaganovich@gmail.com>  %s\n' \
    "$VER" "$TT" "$AWG" "$(LC_ALL=C date -R)" | gzip -9nc > "$C/usr/share/doc/shunt-egress-bin/changelog.gz"
( cd "$C" && find . -type f ! -path './DEBIAN/*' -printf '%P\0' | sort -z | xargs -0 md5sum > DEBIAN/md5sums )
chmod 644 "$C/DEBIAN/md5sums"
cat > "$C/DEBIAN/control" <<CTRL
Package: shunt-egress-bin
Version: $VER
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: Boris Kaganovich <bkaganovich@gmail.com>
Installed-Size: $(du -sk "$C" | cut -f1)
Enhances: shunt
${BREAKS:+$BREAKS
}Description: Clients for Shunt's own-cascade egresses
 amneziawg-go and awg (AmneziaWG 2.0, userspace) and the TrustTunnel client,
 run by shunt-egress@.service inside isolated network namespaces.
CTRL
dpkg-deb --root-owner-group -b "$C" "$OUT/shunt-egress-bin_${VER}_${ARCH}.deb" >/dev/null
echo "built $OUT/shunt-egress-bin_${VER}_${ARCH}.deb"
