#!/bin/sh
# Rebuild the Arch fixtures with the real makepkg (pacman's own build tool).
# Needs makepkg, fakeroot, bsdtar, zstd and xz. Runs unprivileged; nothing is installed.
# The .pkg.tar.* files are committed so the tests run without makepkg.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# fakeroot-tcp loses its faked connection mid-build on some hosts; prefer the
# SysV IPC variant when it is installed.
if command -v fakeroot-sysv >/dev/null 2>&1; then
  mkdir "$work/bin"
  ln -s "$(command -v fakeroot-sysv)" "$work/bin/fakeroot"
  PATH="$work/bin:$PATH"
  export PATH
fi

cat > "$work/PKGBUILD" <<'EOF'
pkgname=hello-fixture
pkgver=2.10
pkgrel=3
epoch=1
pkgdesc="Say hello (fixture)"
arch=('x86_64')
url="https://example.org/hello"
license=('MIT' 'GPL-2.0-or-later')
depends=('glibc>=2.34' 'bash')
optdepends=('less: paging' 'hello-doc=2.10: manual')
provides=('greeter=2.10')
conflicts=('hello-legacy<2.0')
replaces=('hello-old')
backup=('etc/hello/hello.conf')
install=hello.install
options=(!strip !debug !purge !zipman)

package() {
  install -Dm755 /dev/stdin "$pkgdir/usr/bin/hello" <<'SH'
#!/bin/sh
echo hello
SH
  ln -s hello "$pkgdir/usr/bin/hi"
  install -Dm644 /dev/stdin "$pkgdir/etc/hello/hello.conf" <<'CONF'
greeting=hi
CONF
  install -Dm644 /dev/stdin "$pkgdir/usr/share/doc/hello/read me.txt" <<'DOC'
a file name with a space, to exercise mtree escaping
DOC
  install -dm750 "$pkgdir/var/lib/hello"
}
EOF

cat > "$work/hello.install" <<'EOF'
# helper shared by the functions below
note() {
  echo "hello-fixture: $*"
}

post_install() {
  note "installed $1"
}

pre_upgrade() {
  note "upgrading $2 -> $1"
}

post_remove() {
  note "removed $1"
  rm -rf /var/lib/hello
}
EOF

for ext in zst xz; do
  (
    cd "$work"
    SOURCE_DATE_EPOCH=1700000000 PACKAGER="Fixture Maker <fixtures@example.org>" \
      PKGEXT=".pkg.tar.$ext" PKGDEST="$here" BUILDDIR="$work/build" SRCDEST="$work" \
      makepkg --nodeps --force --noconfirm --holdver
  )
  # makepkg names it name-epoch:ver-rel-arch; drop the colon so the repo checks out anywhere
  mv "$here/hello-fixture-1:2.10-3-x86_64.pkg.tar.$ext" "$here/hello-fixture-2.10-3-x86_64.pkg.tar.$ext"
done
ls -l "$here"/*.pkg.tar.*
