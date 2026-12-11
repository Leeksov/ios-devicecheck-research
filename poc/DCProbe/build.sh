#!/bin/zsh
# Build and install DCProbe on a connected device.
#   DC_TEAM=<TeamID> ./build.sh <device-udid>
# Requires Xcode, xcodegen, and an Apple developer team signed into Xcode.
set -e
cd "$(dirname "$0")"
: ${DC_TEAM:?set DC_TEAM to your Team ID}
export DC_BUILD=${DC_BUILD:-1}
xcodegen generate -q
xcodebuild -project DCProbe.xcodeproj -scheme DCProbe -configuration Debug \
  -destination "generic/platform=iOS" -allowProvisioningUpdates -derivedDataPath build \
  DEVELOPMENT_TEAM=$DC_TEAM build | tail -2
xcrun devicectl device install app --device "$1" build/Build/Products/Debug-iphoneos/DCProbe.app
