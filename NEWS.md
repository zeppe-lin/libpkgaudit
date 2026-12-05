# libpkgaudit (legacy)

## 2.0.0

- Rebuild against libpkgcore 8.x and require that API at configuration.
- Bump the SONAME to `libpkgaudit.so.2`: the public interfaces accepting
  `pkgutil` references cross an incompatible libpkgcore object layout.
  Mixing clients built against the former layout with this library is
  not supported, even though the audit entry point names are unchanged.
- Export libpkgcore as a public pkg-config requirement because audit
  headers expose its types; use the include root for public headers.
- Run the legacy branch's shared and static CI configurations with the
  required Linux headers and static dependency packages.

Audit policy and the installed package database format are unchanged.
This is the legacy line; the next-generation implementation on master
is a separate development line.
