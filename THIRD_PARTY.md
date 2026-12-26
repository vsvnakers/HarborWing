# HarborWing third-party components

The private Windows bundle includes the local CPython 3.12 runtime, Tcl/Tk, PyYAML,
the Python runtime DLL dependencies and a separately executed Mihomo core.
Python and PyYAML license notices are included in the extracted runtime.
The application sources do not vendor the core.

- Microsoft WebView2 SDK 1.0.3537.50, managed assemblies and x64 loader (WebView2-LICENSE.txt), https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.3537.50
- Microsoft Edge WebView2 Runtime is provided by Windows when available.
- CPython and bundled libraries: https://www.python.org/downloads/
- Tcl/Tk: https://www.tcl-lang.org/
- PyYAML: https://github.com/yaml/pyyaml
- Mihomo: https://github.com/MetaCubeX/mihomo

This build is for local testing. Do not publish the bundled executable until the
exact binary provenance, applicable notices, redistribution terms and corresponding
source for the bundled build have been verified. Keep subscription data private.
