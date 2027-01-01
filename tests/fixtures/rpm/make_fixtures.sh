#!/bin/sh
# Rebuilds the committed rpm fixtures from fixture.spec with the host's rpmbuild.
# Everything happens in a private temporary _topdir; ~/rpmbuild is never touched.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() { # out-name payload-io rpmformat
  HOME="$work/home" rpmbuild -bb --quiet \
    --define "_topdir $work/top" \
    --define "_build_name_fmt %%{NAME}.rpm" \
    --define "_binary_payload $2" \
    --define "_rpmformat $3" \
    --define "_buildhost localhost" \
    --define "debug_package %{nil}" \
    --define "__os_install_post %{nil}" \
    --define "source_date_epoch_from_changelog 0" \
    "$here/fixture.spec"
  mv "$work/top/RPMS/fixture.rpm" "$here/$1"
}
mkdir -p "$work/home"
build fixture-gzip.rpm w9.gzdio 4
build fixture-xz.rpm w6.xzdio 4
build fixture-zstd.rpm w19.zstdio 4
build fixture-none.rpm w.ufdio 4
build fixture-v6.rpm w19.zstdio 6
