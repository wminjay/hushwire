#!/bin/bash
set -euo pipefail
script_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_directory/../.." && pwd)"
cd "$repository_root"
output_directory="$repository_root/dist/client-policy-tests"
mkdir -p "$output_directory"
xctest_frameworks="$(xcrun --sdk macosx --show-sdk-platform-path)/Developer/Library/Frameworks"
xctest_libraries="$(xcrun --sdk macosx --show-sdk-platform-path)/Developer/usr/lib"
core_slice="$repository_root/dist/HushWireCore.xcframework/macos-arm64_x86_64"
if [[ ! -f "$core_slice/libhushwire.a" ]]; then
  bash macos/scripts/build-core-xcframework.sh
fi
xcrun swiftc -parse-as-library \
  -F "$xctest_frameworks" -Xlinker -rpath -Xlinker "$xctest_frameworks" \
  -I "$xctest_libraries" -L "$xctest_libraries" -Xlinker -rpath -Xlinker "$xctest_libraries" \
  -Xlinker -rpath -Xlinker "$xctest_frameworks/../PrivateFrameworks" \
  -I "$core_slice/Headers" -L "$core_slice" -lhushwire -framework Network \
  macos/SystemExtension/Shared/HushWireCoreRuntime.swift \
  macos/SystemExtension/Shared/HushWireSecretRedactor.swift \
  macos/SystemExtension/Shared/HushWireConfigurationPolicy.swift \
  macos/SystemExtension/App/HushWireClientPolicy.swift \
  macos/Tests/HushWireClientPolicyTests.swift \
  -o "$output_directory/HushWireClientPolicyTests"
"$output_directory/HushWireClientPolicyTests"
