#!/bin/bash
set -euo pipefail
script_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_directory/../.." && pwd)"
cd "$repository_root"
output_directory="$repository_root/dist/ui-snapshots"
mkdir -p "$output_directory"

# Build the real views against an offline fixture: no VPN, credentials or live controller.
xcrun swiftc -parse-as-library \
  -I macos/Core/include -L target/aarch64-apple-darwin/release -lhushwire -framework Network \
  -o "$output_directory/preview" \
  macos/Tests/Visual/MacClientSnapshot.swift \
  macos/SystemExtension/App/SystemExtensionContentView.swift \
  macos/SystemExtension/App/MacClientStyle.swift \
  macos/SystemExtension/App/SystemExtensionConstants.swift \
  macos/SystemExtension/Shared/HushWireCoreRuntime.swift \
  macos/SystemExtension/Shared/HushWireConfigurationPolicy.swift \
  macos/SystemExtension/Shared/HushWireSecretRedactor.swift

"$output_directory/preview" 连接 1020 780 "$output_directory/connection.png" light
"$output_directory/preview" 配置 1020 780 "$output_directory/configuration.png" light
"$output_directory/preview" 诊断 1020 780 "$output_directory/diagnostics.png" light
"$output_directory/preview" 连接 1020 780 "$output_directory/empty.png" light --empty
"$output_directory/preview" 连接 800 600 "$output_directory/connection-small.png" light
"$output_directory/preview" 诊断 800 600 "$output_directory/diagnostics-dark-small.png" dark
echo "Offline UI snapshots: $output_directory"
