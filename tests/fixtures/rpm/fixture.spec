# Source for the committed rpm fixtures; rebuild with ./make_fixtures.sh.
Name:           fixture
Version:        2.5.1
Release:        3.fc43
Epoch:          1
Summary:        Fixture package for transpose rpm reader tests
License:        MIT AND Apache-2.0
URL:            https://example.org/fixture
Vendor:         Example Vendor
Packager:       Fixture Packager <pkg@example.org>
Group:          Applications/System
BuildArch:      x86_64
AutoReqProv:    no
Requires:       glibc >= 2.34
Requires:       (bash or dash)
Requires(pre):  /bin/sh
Requires:       libfoo.so.1()(64bit)
Provides:       fixture-tool = 2.5
Conflicts:      oldfixture < 2.0
Obsoletes:      fixture-legacy <= 1.9
Recommends:     fixture-docs
Suggests:       fixture-extras > 1
Enhances:       someshell

%description
Fixture package used by the transpose test suite.
Second line of description.

%install
mkdir -p %{buildroot}/usr/bin %{buildroot}/etc/fixture %{buildroot}/usr/share/fixture/empty %{buildroot}/usr/libexec/fixture
printf '#!/bin/sh\necho fixture\n' > %{buildroot}/usr/bin/fixture
chmod 0755 %{buildroot}/usr/bin/fixture
ln -s fixture %{buildroot}/usr/bin/fx
printf 'key=value\n' > %{buildroot}/etc/fixture/fixture.conf
printf 'plain config\n' > %{buildroot}/etc/fixture/plain.conf
printf 'shared data\n' > %{buildroot}/usr/share/fixture/data-a
ln %{buildroot}/usr/share/fixture/data-a %{buildroot}/usr/share/fixture/data-b
printf 'helper\n' > %{buildroot}/usr/libexec/fixture/helper
touch %{buildroot}/usr/share/fixture/ghost.log

%pre
echo pre "$1"

%post
echo post "$1"

%preun
echo preun "$1"

%postun -p /sbin/ldconfig

%pretrans -p <lua>
print("pretrans")

%triggerin -- bash
echo trigger

%files
%dir /etc/fixture
%config(noreplace) /etc/fixture/fixture.conf
%config /etc/fixture/plain.conf
/usr/bin/fixture
/usr/bin/fx
%dir /usr/share/fixture
%dir /usr/share/fixture/empty
/usr/share/fixture/data-a
/usr/share/fixture/data-b
%ghost /usr/share/fixture/ghost.log
%attr(4750,root,wheel) /usr/libexec/fixture/helper
%dir %attr(0750,nobody,nobody) /usr/libexec/fixture
