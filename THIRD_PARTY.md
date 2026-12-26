# HarborWing third-party components

The Windows bundle includes the CPython 3.12 runtime, Tcl/Tk, PyYAML,
the Python runtime DLL dependencies and a separately executed Mihomo core.
Python and PyYAML license notices are included in the extracted runtime.
The application sources do not vendor the core.

- Microsoft WebView2 SDK 1.0.3537.50, managed assemblies and x64 loader (WebView2-LICENSE.txt), https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.3537.50
- Microsoft Edge WebView2 Runtime is provided by Windows when available.
- CPython and bundled libraries: https://www.python.org/downloads/
- Tcl/Tk: https://www.tcl-lang.org/
- PyYAML: https://github.com/yaml/pyyaml
- Mihomo: https://github.com/MetaCubeX/mihomo

The Windows release uses the official Mihomo v1.19.20 compatible amd64 binary
verified by the build workflow. The release includes the matching upstream source
archive and Mihomo-LICENSE.txt (GPL-3.0). WebView2 SDK notices are included in
the extracted runtime. The Edge WebView2 runtime is not redistributed.
