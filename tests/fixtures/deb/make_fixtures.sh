#!/bin/sh
# Rebuild the .deb fixtures with the real dpkg-deb, one per member compression.
# Run from anywhere; needs dpkg-deb (dpkg >= 1.21.18 for zstd). No root needed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1700000000

tree="$work/tree"
mkdir -p "$tree/DEBIAN" "$tree/usr/bin" "$tree/etc/hello" "$tree/usr/share/doc/hello"
printf '#!/bin/sh\necho hello\n' > "$tree/usr/bin/hello"
chmod 0755 "$tree/usr/bin/hello"
ln -s hello "$tree/usr/bin/hi"
printf 'greeting=hi\n' > "$tree/etc/hello/hello.conf"
printf 'hello docs\n' > "$tree/usr/share/doc/hello/README"

cat > "$tree/DEBIAN/control" <<'CTL'
Package: hello-fixture
Version: 1:2.10-3ubuntu1
Architecture: amd64
Maintainer: Fixture Maker <fixtures@example.org>
Installed-Size: 20
Pre-Depends: dpkg (>= 1.19.0)
Depends: libc6 (>= 2.34), bash | dash, python3:any (<< 3.14)
Recommends: less
Suggests: hello-doc (= 1:2.10-3ubuntu1)
Enhances: greeter-plugins
Provides: greeter (= 2.10)
Conflicts: hello-legacy (<< 2.0)
Breaks: hello-old (<= 1.9)
Replaces: hello-legacy (>> 0.1)
Section: utils
Priority: optional
Homepage: https://example.org/hello
Description: Say hello (fixture)
 A tiny test package built with dpkg-deb.
 .
 Second paragraph.
CTL
printf '/etc/hello/hello.conf\nremove-on-upgrade /etc/hello/old.conf\n' > "$tree/DEBIAN/conffiles"
printf '#!/bin/sh\nset -e\necho preinst "$@"\n' > "$tree/DEBIAN/preinst"
printf '#!/bin/sh\nset -e\necho postinst "$@"\n' > "$tree/DEBIAN/postinst"
printf '#!/bin/sh\nset -e\necho prerm "$@"\n' > "$tree/DEBIAN/prerm"
printf '#!/bin/sh\nset -e\necho postrm "$@"\n' > "$tree/DEBIAN/postrm"
printf 'interest-noawait /usr/share/hello\n' > "$tree/DEBIAN/triggers"
chmod 0755 "$tree/DEBIAN/preinst" "$tree/DEBIAN/postinst" "$tree/DEBIAN/prerm" "$tree/DEBIAN/postrm"
(cd "$tree" && find usr etc -type f -exec md5sum {} + | sort -k2) > "$tree/DEBIAN/md5sums"

for z in gzip xz zstd; do
  dpkg-deb --root-owner-group -Z"$z" --build "$tree" "$here/hello-fixture_$z.deb" >/dev/null
done
