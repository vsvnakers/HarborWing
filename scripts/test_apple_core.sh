#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --locked --lib --profile embedded --manifest-path native/core/Cargo.toml --target-dir build/rust
mkdir -p build/ios
xcrun swiftc -import-objc-header native/core/include/HarborWingCore.h \
  native/ios/Shared/Profile.swift native/ios/Shared/Catalog.swift native/ios/App/Traffic.swift native/ios/App/Subscription.swift native/ios/App/FlatProxyList.swift native/ios/Tests/*.swift \
  build/rust/embedded/libharborwing_core.a -framework Security -lresolv -o build/ios/BridgeSmoke
build/ios/BridgeSmoke
