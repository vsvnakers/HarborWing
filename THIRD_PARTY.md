# HarborWing third-party components

The Windows bundle includes the CPython 3.12 runtime, Tcl/Tk, PyYAML,
the Python runtime DLL dependencies and a separately executed Mihomo core.
Python and PyYAML license notices are included in the extracted runtime.
The application sources include HarborWing Core. Its Rust dependency notices are bundled in Rust-NOTICES.txt. Mihomo is a separate executable.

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

The experimental Rust engine uses Tokio, rustls, simple-dns, shadowsocks-rust,
marmo-proto, marmo-net, h2 and smoltcp among other dependencies. Exact versions
are pinned in native/core/Cargo.lock. The Windows payload includes Rust-NOTICES.txt
generated from dependency metadata and available license files. Wintun is optional
and is not included in this payload.

## Rust-only preview

The optional Rust-only Windows bundles omit the Mihomo executable. They still ship the embedded Python runtime, WebView2 components and Rust dependencies. See Rust-NOTICES.txt in the payload for dependency notices.
