project(
  'libpkgaudit',
  'cpp',
  version: '2.0.0',
  license: 'GPL-3.0-or-later',
  meson_version: '>=1.2.0',
  default_options: [
    'cpp_std=c++17',
    'warning_level=3',
    'default_library=shared',
    'b_ndebug=if-release',
  ],
)

want_static = get_option('link_mode') == 'static'

if want_static and get_option('default_library') == 'both'
  error('''
Invalid configuration: link_mode=static requires default_library=static.
See project README: Link Mode.
''')
endif

libpkgcore_dep = dependency(
  'libpkgcore',
  version: ['>=8.0.0', '<9.0.0'],
  required: true,
  fallback: ['libpkgcore', 'libpkgcore_dep'],
  static: want_static,
)

pkgconf = import('pkgconfig')

subdir('src')
subdir('man')
