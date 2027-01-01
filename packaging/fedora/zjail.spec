Name:           zjail
Version:        1.3.0
Release:        1%{?dist}
Summary:        Multi-layer sandbox for native code execution on Linux
License:        MIT
URL:            https://github.com/Division-36/Z-Jail
Source0:        https://github.com/Division-36/Z-Jail/archive/refs/tags/v%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make

%description
Z-Jail applies seven ordered isolation layers (rlimits, namespaces,
pivot_root, NO_NEW_PRIVS, capability drop, seccomp-BPF, audit) before
exec'ing an untrusted native binary. Zero external dependencies.

%prep
%autosetup -n Z-Jail-%{version}

%build
%make_build

%install
%make_install PREFIX=%{_prefix}
install -Dm644 LICENSE %{buildroot}%{_licensedir}/%{name}/LICENSE

%files
%license LICENSE
%doc README.md
%{_bindir}/z_jail
%{_mandir}/man1/z_jail.1*

%changelog
* Sat Jan 02 2027 Ziad Salah <zs.01117875692@gmail.com> - 1.3.0-1
- Release 1.3.0: profile generator, apt repository, package channels, formal docs

* Mon Dec 21 2026 Ziad Salah <zs.01117875692@gmail.com> - 1.2.0-1
- Initial package
