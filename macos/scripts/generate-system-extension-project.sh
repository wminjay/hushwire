#!/bin/bash

set -euo pipefail

script_directory="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_directory/../.." && pwd)"

xcrun swift "$script_directory/generate-app-icon.swift" \
  "$repository_root/ios/App/Assets.xcassets/AppIcon.appiconset/HushWire-AppIcon.png" \
  "$repository_root/macos/SystemExtension/App/Resources/AppIcon.icns"

"$script_directory/build-core-xcframework.sh"
xcodegen --spec "$repository_root/macos/project.yml" --project "$repository_root/macos"

echo "Generated $repository_root/macos/HushWireSystem.xcodeproj"
