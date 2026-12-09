#!/usr/bin/env bash
# Build the shunt Debian packages.
#
#   ./packaging/build.sh            build shunt
#   ./packaging/build.sh --with-core /path/to/xray   also build shunt-xray
#
# Plain dpkg-deb is used rather than debhelper so that the build needs nothing
# beyond dpkg-dev and runs on the gateway itself.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/dist"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

# One source of truth for the version: VERSION in the application itself.
VER=$(sed -n 's/^VERSION *= *"\([^"]*\)".*/\1/p' "$ROOT/src/web/main.py" | head -1)
[ -n "$VER" ] || { echo "cannot read VERSION from src/web/main.py" >&2; exit 1; }
ARCH=$(dpkg --print-architecture)
mkdir -p "$OUT"

# ── shunt ─────────────────────────────────────────────────────────────
P="$STAGE/shunt"
install -d "$P/DEBIAN" "$P/opt/shunt/web/static" "$P/opt/shunt/scripts" \
           "$P/lib/systemd/system" "$P/usr/sbin" "$P/usr/share/doc/shunt" \
           "$P/etc/sysctl.d" "$P/etc/systemd/journald.conf.d" "$P/etc/logrotate.d" "$P/etc/needrestart/conf.d"

install -m 644 "$ROOT"/src/web/*.py            "$P/opt/shunt/web/"
# main.py carries a shebang, so it gets the matching exec bit. The alternative
# -- stripping the shebang -- would alter the file, and keeping the packaged
# copy byte-identical to what is deployed is worth more than one dead line.
chmod 755 "$P/opt/shunt/web/main.py"
cp -r "$ROOT"/src/web/static/.                 "$P/opt/shunt/web/static/"
# These carry a shebang and are meant to be runnable, so they get exec bits.
install -m 755 "$ROOT"/src/doh_proxy.py "$P/opt/shunt/"
for f in "$ROOT"/src/scripts/*; do
    # Test runs may leave __pycache__; only source files belong in this step.
    [ -f "$f" ] || continue
    install -m 755 "$f" "$P/opt/shunt/scripts/"
done
# The driver runner builds network namespaces and writes units; it is
# root-only on the live system and stays that way in the package.
chmod 750 "$P/opt/shunt/scripts/egress_run.py" "$P/opt/shunt/scripts/driver_store.py"
# The key a signed component manifest must verify against (driver_store.py).
# A build without one would ship a gateway that can never install a signed
# driver, so it is not a build.
grep -qv '^[[:space:]]*\(#\|$\)' "$ROOT/packaging/allowed_signers" \
    || { echo "packaging/allowed_signers has no key" >&2; exit 1; }
install -D -m 644 "$ROOT/packaging/allowed_signers" "$P/usr/share/shunt/allowed_signers"
# Egress drivers (egress_run.py): manifests and READMEs are data; an adapter
# and a client wrapper (FPTN's, which hands the client its token) are the
# executable files a driver may carry.
for d in "$ROOT"/drivers/*/; do
    id=$(basename "$d")
    install -d -m 755 "$P/opt/shunt/drivers/$id"
    for f in "$d"*; do
        [ -f "$f" ] || continue
        case "$(basename "$f")" in
            adapter|client) install -m 755 "$f" "$P/opt/shunt/drivers/$id/" ;;
            *)       install -m 644 "$f" "$P/opt/shunt/drivers/$id/" ;;
        esac
    done
done
install -m 644 "$ROOT"/systemd/*.service "$ROOT"/systemd/*.timer "$P/lib/systemd/system/"
install -m 755 "$ROOT/packaging/shunt-setup" "$P/usr/sbin/"
# Three scripts that ran for months out of /usr/local/sbin and /usr/sbin, placed
# by hand after the incidents that motivated them and owned by no package. A
# reinstall did not have them, which made a fresh gateway quietly different from
# the running one: no segmentation offload on the WAN port, and no repair for
# the resolv.conf FPTN leaves behind when a session is cut. /usr/local is the
# administrator's to fill, not a package's, so they move to /usr/sbin and the
# units move with them.
install -m 755 "$ROOT/packaging/shunt-nic-offload" "$ROOT/packaging/shunt-offload-watch" \
               "$ROOT/packaging/fptn-resolv-heal" "$P/usr/sbin/"
install -m 644 "$ROOT/packaging/sysctl/90-shunt.conf" "$P/etc/sysctl.d/"
install -m 644 "$ROOT/packaging/journald/90-shunt.conf" "$P/etc/systemd/journald.conf.d/"
install -m 644 "$ROOT/packaging/logrotate/shunt" "$P/etc/logrotate.d/"
install -m 644 "$ROOT/packaging/needrestart/shunt.conf" "$P/etc/needrestart/conf.d/"
install -d "$P/usr/share/man/man8"
gzip -9nc "$ROOT/packaging/shunt-setup.8" > "$P/usr/share/man/man8/shunt-setup.8.gz"
install -m 644 "$ROOT/README.md"            "$P/usr/share/doc/shunt/"
install -m 644 "$ROOT/packaging/copyright"   "$P/usr/share/doc/shunt/copyright"
# A native package (no Debian revision in the version) names it changelog.gz.
gzip -9nc "$ROOT/debian-changelog" > "$P/usr/share/doc/shunt/changelog.gz"
# Strip build-host litter: byte-compiled caches, editor backups, and the
# AppleDouble sidecars macOS leaves behind when files are copied through it.
find "$P/opt" -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
find "$P/opt" \( -name '*.bak*' -o -name '._*' -o -name '.DS_Store' \) -delete 2>/dev/null || true

# Files under /etc are the administrator's to edit; dpkg keeps local changes
# across upgrades only for those declared here. One list, used both to declare
# them and to keep them out of md5sums -- when those two drifted apart, an
# edited conffile would have been reported as a corrupted file.
CONFFILES="/etc/sysctl.d/90-shunt.conf
/etc/systemd/journald.conf.d/90-shunt.conf
/etc/logrotate.d/shunt
/etc/needrestart/conf.d/shunt.conf"
printf '%s\n' "$CONFFILES" > "$P/DEBIAN/conffiles"
chmod 644 "$P/DEBIAN/conffiles"

# md5sums lets dpkg --verify and debsums detect files altered after install.
# Conffiles are excluded: dpkg tracks those separately, and an intentional edit
# to one is not corruption.
( cd "$P" && find . -type f ! -path './DEBIAN/*' -printf '%P\0' \
  | grep -zvxF "$(printf '%s\n' "$CONFFILES" | sed 's|^/||')" \
  | sort -z | xargs -0 md5sum > DEBIAN/md5sums )
chmod 644 "$P/DEBIAN/md5sums"

SIZE=$(du -sk "$P" | cut -f1)
sed -e "s/@VER@/$VER/" -e "s/@SIZE@/$SIZE/" \
    "$ROOT/packaging/templates/control.main" > "$P/DEBIAN/control"
for s in postinst prerm postrm; do
    install -m 755 "$ROOT/packaging/templates/$s" "$P/DEBIAN/$s"
done
dpkg-deb --root-owner-group -b "$P" "$OUT/shunt_${VER}_all.deb" >/dev/null
echo "built $OUT/shunt_${VER}_all.deb"

# ── shunt-xray (optional) ─────────────────────────────────────────────
if [ "${1:-}" = --with-core ]; then
    XRAY="${2:?usage: build.sh --with-core /path/to/xray}"
    [ -x "$XRAY" ] || { echo "$XRAY is not an executable" >&2; exit 1; }
    COREVER=$("$XRAY" version 2>/dev/null | awk 'NR==1{print $2}')
    [ -n "$COREVER" ] || COREVER=0
    C="$STAGE/core"
    install -d "$C/DEBIAN" "$C/opt/shunt/bin" "$C/usr/share/doc/shunt-xray"
    install -m 755 "$XRAY" "$C/opt/shunt/bin/xray"
    install -m 644 "$ROOT/packaging/copyright.core" \
                   "$C/usr/share/doc/shunt-xray/copyright"
    printf 'shunt-xray (%s) stable; urgency=medium\n\n  * Upstream Xray-core release %s, repackaged unmodified.\n\n -- Boris Kaganovich <bkaganovich@gmail.com>  %s\n' \
        "$COREVER" "$COREVER" "$(LC_ALL=C date -R)" |
        gzip -9nc > "$C/usr/share/doc/shunt-xray/changelog.gz"
    ( cd "$C" && find . -type f ! -path './DEBIAN/*' -printf '%P\0' \
      | sort -z | xargs -0 md5sum > DEBIAN/md5sums )
    chmod 644 "$C/DEBIAN/md5sums"
    CSIZE=$(du -sk "$C" | cut -f1)
    sed -e "s/@COREVER@/$COREVER/" -e "s/@ARCH@/$ARCH/" -e "s/@SIZE@/$CSIZE/" \
        "$ROOT/packaging/templates/control.core" > "$C/DEBIAN/control"
    dpkg-deb --root-owner-group -b "$C" "$OUT/shunt-xray_${COREVER}_${ARCH}.deb" >/dev/null
    echo "built $OUT/shunt-xray_${COREVER}_${ARCH}.deb"
fi
