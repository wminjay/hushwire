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
  macos/SystemExtension/App/HushWireMacProfileStore.swift \
  macos/SystemExtension/App/HushWireKeyGenerator.swift \
  macos/SystemExtension/App/HushWireConnectionFeedback.swift \
  macos/SystemExtension/App/HushWireIPv6Status.swift \
  macos/SystemExtension/App/MacClientStyle.swift \
  macos/SystemExtension/App/SystemExtensionConstants.swift \
  macos/SystemExtension/Shared/HushWireConfigurationStore.swift \
  macos/SystemExtension/Shared/HushWireCoreRuntime.swift \
  macos/SystemExtension/Shared/HushWireConfigurationPolicy.swift \
  macos/SystemExtension/Shared/HushWireIPv6Policy.swift \
  macos/SystemExtension/Shared/HushWireSecretRedactor.swift

"$output_directory/preview" 连接 900 640 "$output_directory/connection.png" light
"$output_directory/preview" 配置 900 640 "$output_directory/configuration.png" light
"$output_directory/preview" 配置 900 640 "$output_directory/configuration-dark.png" dark
"$output_directory/preview" 诊断 900 640 "$output_directory/diagnostics.png" light
"$output_directory/preview" 连接 900 640 "$output_directory/empty.png" light --empty
"$output_directory/preview" 连接 760 540 "$output_directory/connection-small.png" light
"$output_directory/preview" 诊断 760 540 "$output_directory/diagnostics-dark-small.png" dark
"$output_directory/preview" 连接 900 640 "$output_directory/connection-failed.png" light --failed
"$output_directory/preview" 连接 760 540 "$output_directory/connection-failed-small.png" dark --failed
"$output_directory/preview" 连接 760 540 "$output_directory/connection-starting.png" light --connecting
"$output_directory/preview" 连接 900 640 "$output_directory/connection-unconfirmed.png" light --unconfirmed
"$output_directory/preview" 连接 760 540 "$output_directory/ipv6-blocked.png" light --ipv6-blocked
"$output_directory/preview" 连接 760 540 "$output_directory/ipv6-old-extension.png" dark --ipv6-old-extension
"$output_directory/preview" 连接 760 540 "$output_directory/extension-update.png" light --extension-update
"$output_directory/preview" 连接 900 640 "$output_directory/nav-hit-configuration.png" light --click-tab=配置
"$output_directory/preview" 连接 900 640 "$output_directory/nav-hit-diagnostics.png" light --click-tab=诊断
"$output_directory/preview" 诊断 900 640 "$output_directory/nav-hit-connection.png" light --click-tab=连接
echo "Offline UI snapshots: $output_directory"
