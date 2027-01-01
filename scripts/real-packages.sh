#!/bin/sh
# Fetch one small real .rpm and one small real .deb for the network test
# (tests/test_real_packages.py, SPEC 7). Nothing is installed; no root needed.
#
#   scripts/real-packages.sh DEST_DIR
#
# Settings (environment):
#   RPM_PACKAGE  package fetched with `dnf download` from this host's repos  (default: tree)
#   RPM_ARCH     architecture for dnf                                         (default: x86_64)
#   DNF_REPOS    space-separated repo ids to limit dnf to, e.g. "fedora updates"
#                (default: every repo enabled on this host)
#   DEB_PACKAGE  package fetched from the Debian archive pool                 (default: tree)
#   DEB_SUITE    Debian suite whose current version is fetched                (default: stable)
#   DEB_ARCH     Debian architecture                                          (default: amd64)
#   DEB_MIRROR   Debian mirror                              (default: https://deb.debian.org/debian)
#   MADISON_URL  ftp-master version API   (default: https://api.ftp-master.debian.org/madison)
#
# Prints the two downloaded paths, one per line. A missing dnf skips the rpm
# with a message on stderr (exit 0 if the deb was fetched); any download
# failure exits non-zero.
set -eu

dest=${1:?usage: real-packages.sh DEST_DIR}
rpm_pkg=${RPM_PACKAGE:-tree}
rpm_arch=${RPM_ARCH:-x86_64}
deb_pkg=${DEB_PACKAGE:-tree}
deb_suite=${DEB_SUITE:-stable}
deb_arch=${DEB_ARCH:-amd64}
mirror=${DEB_MIRROR:-https://deb.debian.org/debian}
madison=${MADISON_URL:-https://api.ftp-master.debian.org/madison}

mkdir -p "$dest/rpm" "$dest/deb"

# ── rpm: the host's own repositories ──────────────────────────────────────────
if command -v dnf >/dev/null 2>&1; then
    repos=""
    for r in ${DNF_REPOS:-}; do repos="$repos --repo=$r"; done
    # stdin closed: dnf never waits on a key-import question
    # shellcheck disable=SC2086 # $repos is a list of options
    dnf -q download $repos --arch "$rpm_arch" --destdir "$dest/rpm" "$rpm_pkg" >&2 </dev/null
    find "$dest/rpm" -name "$rpm_pkg-*.rpm" -type f | head -n 1
else
    echo "real-packages: dnf not found; no .rpm fetched" >&2
fi

# ── deb: ask ftp-master for the suite's version, then fetch from the pool ─────
info=$(curl -fsS --max-time 60 "$madison?package=$deb_pkg&f=json&s=$deb_suite")
# version, source package and component; python3 only parses the JSON reply.
facts=$(printf '%s' "$info" | python3 -I -c '
import json, sys
pkg, suite = sys.argv[1], sys.argv[2]
versions = json.load(sys.stdin)[0][pkg][suite]
version, facts = next(iter(versions.items()))
print(version.split(":", 1)[-1], facts["source"], facts["component"])
' "$deb_pkg" "$deb_suite")
read -r version source component <<EOF_FACTS
$facts
EOF_FACTS
case $source in
    lib?*) prefix=$(printf '%s' "$source" | cut -c1-4) ;;
    *) prefix=$(printf '%s' "$source" | cut -c1) ;;
esac
deb_file="${deb_pkg}_${version}_${deb_arch}.deb"
curl -fsS --max-time 300 -o "$dest/deb/$deb_file" \
    "$mirror/pool/$component/$prefix/$source/$deb_file"
echo "$dest/deb/$deb_file"
