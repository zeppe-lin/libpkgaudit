public_inc = include_directories('../include')

libpkgaudit = library(
  'pkgaudit',
  [
    'ownership_index.cpp',
    'auditor.cpp',
    'serial_probe_engine.cpp',
  ],
  include_directories: [public_inc],
  dependencies: [libpkgcore_dep],
  install: true,
  version: meson.project_version(),
  soversion: '2',
)

libpkgaudit_dep = declare_dependency(
  version: meson.project_version(),
  link_with: libpkgaudit,
  include_directories: public_inc,
  dependencies: [libpkgcore_dep],
)

meson.override_dependency('libpkgaudit', libpkgaudit_dep)

install_headers(
  '../include/libpkgaudit/types.h',
  '../include/libpkgaudit/probe.h',
  '../include/libpkgaudit/ownership_index.h',
  '../include/libpkgaudit/auditor.h',
  subdir: 'libpkgaudit',
)

pkgconf.generate(
  libpkgaudit,
  name: 'libpkgaudit',
  filebase: 'libpkgaudit',
  description: 'Package integrity audit library',
  requires: ['libpkgcore >= 8.0.0', 'libpkgcore < 9.0.0'],
)
