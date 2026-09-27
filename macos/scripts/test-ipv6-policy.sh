#!/bin/bash
set -euo pipefail
script_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_directory/../.." && pwd)"
cd "$repository_root"
output_directory="$repository_root/dist/ipv6-policy-tests"
mkdir -p "$output_directory"
xctest_frameworks="$(xcrun --sdk macosx --show-sdk-platform-path)/Developer/Library/Frameworks"
xctest_libraries="$(xcrun --sdk macosx --show-sdk-platform-path)/Developer/usr/lib"
core_slice="$repository_root/dist/HushWireCore.xcframework/macos-arm64_x86_64"
if [[ ! -f "$core_slice/libhushwire.a" ]]; then
  bash macos/scripts/build-core-xcframework.sh
fi

# In-memory route objects and packet filter only: no network settings are applied.
xcrun swiftc -parse-as-library \
  -F "$xctest_frameworks" -Xlinker -rpath -Xlinker "$xctest_frameworks" \
  -I "$xctest_libraries" -L "$xctest_libraries" -Xlinker -rpath -Xlinker "$xctest_libraries" \
  -Xlinker -rpath -Xlinker "$xctest_frameworks/../PrivateFrameworks" \
  -I "$core_slice/Headers" -L "$core_slice" -lhushwire -framework Network \
  macos/SystemExtension/Shared/HushWireCoreRuntime.swift \
  macos/SystemExtension/Shared/HushWireSecretRedactor.swift \
  macos/SystemExtension/Shared/HushWireConfigurationPolicy.swift \
  macos/SystemExtension/Shared/HushWireIPv6Policy.swift \
  macos/SystemExtension/App/HushWireIPv6Status.swift \
  macos/Tests/HushWireIPv6PolicyTests.swift \
  -o "$output_directory/HushWireIPv6PolicyTests"
"$output_directory/HushWireIPv6PolicyTests"
