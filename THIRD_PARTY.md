# HarborWing third-party components

The private Windows bundle includes the local CPython 3.12 runtime, Tcl/Tk, PyYAML,
the Python runtime DLL dependencies and a separately executed Mihomo core.
Python and PyYAML license notices are included in the extracted runtime.
The application sources do not vendor the core.

- CPython and bundled libraries: https://www.python.org/downloads/
- Tcl/Tk: https://www.tcl-lang.org/
- PyYAML: https://github.com/yaml/pyyaml
- Mihomo: https://github.com/MetaCubeX/mihomo

This build is for local testing. Do not publish the bundled executable until the
exact binary provenance, applicable notices, redistribution terms and corresponding
source for the bundled build have been verified. Keep subscription data private.
