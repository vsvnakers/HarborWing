#!/bin/bash
# Device and Apple Silicon simulator. No codesigning or system VPN changes.
set -euo pipefail
cd "$(dirname "$0")/.."
export IPHONEOS_DEPLOYMENT_TARGET=17.0
targets=(aarch64-apple-ios aarch64-apple-ios-sim)
args=()
for target in "${targets[@]}"; do
  args+=(--target "$target")
done
cargo build --lib --locked --profile embedded --manifest-path native/core/Cargo.toml --target-dir build/rust "${args[@]}"
mkdir -p build/ios
staging=$(mktemp -d "$PWD/build/ios/tmp.XXXXXX")
trap 'rm -rf "$staging"' EXIT
args=()
for target in "${targets[@]}"; do
  archive="$PWD/build/rust/$target/embedded/libharborwing_core.a"
  args+=(-library "$archive" -headers "$PWD/native/core/include")
done
xcodebuild -create-xcframework "${args[@]}" -output "$staging/HarborWingCore.xcframework"
rm -rf build/ios/HarborWingCore.xcframework
mv "$staging/HarborWingCore.xcframework" build/ios/
