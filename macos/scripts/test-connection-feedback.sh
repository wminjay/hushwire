#!/bin/bash
set -euo pipefail
script_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_directory/../.." && pwd)"
cd "$repository_root"
output_directory="$repository_root/dist/connection-feedback-tests"
mkdir -p "$output_directory"
xctest_frameworks="$(xcrun --sdk macosx --show-sdk-platform-path)/Developer/Library/Frameworks"
xctest_libraries="$(xcrun --sdk macosx --show-sdk-platform-path)/Developer/usr/lib"

# Foundation-only presentation tests: no live controller, VPN, DNS, or routes.
xcrun swiftc -parse-as-library \
  -F "$xctest_frameworks" -Xlinker -rpath -Xlinker "$xctest_frameworks" \
  -I "$xctest_libraries" -L "$xctest_libraries" -Xlinker -rpath -Xlinker "$xctest_libraries" \
  -Xlinker -rpath -Xlinker "$xctest_frameworks/../PrivateFrameworks" \
  macos/SystemExtension/Shared/HushWireSecretRedactor.swift \
  macos/SystemExtension/App/HushWireConnectionFeedback.swift \
  macos/Tests/ConnectionFeedbackTests.swift \
  -o "$output_directory/ConnectionFeedbackTests"
"$output_directory/ConnectionFeedbackTests"
