#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/share/pnpm:$HOME/.cargo/bin:$PATH"

: "${IOS_BUNDLE_IDENTIFIER:?Set a unique iOS Bundle ID}"
node scripts/ci/prepare-ios-sideload.mjs --bundle-id "$IOS_BUNDLE_IDENTIFIER"

case "${ENABLE_IOS_HTTP:-0}" in
  1) ./scripts/ci/configure-mobile-http.sh enable ios ;;
  0) ./scripts/ci/configure-mobile-http.sh disable ios ;;
  *)
    echo "error: ENABLE_IOS_HTTP must be '1' or '0', got '${ENABLE_IOS_HTTP}'" >&2
    exit 1
    ;;
esac

plutil -lint src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements
plutil -lint src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/Info.plist
plutil -lint src-tauri/crates/tauritavern/Info.ios.plist

export TAURITAVERN_BUILD_BRANCH="${CM_BRANCH:-${GITHUB_REF_NAME:-main}}"
export TAURITAVERN_BUILD_REVISION="$(git rev-parse HEAD)"
export TAURITAVERN_IOS_POLICY_PROFILE="${TAURITAVERN_IOS_POLICY_PROFILE:-full}"

# Do NOT run xcodegen or `tauri ios init`; preserve committed Apple project customizations
node scripts/tauri-app.mjs --prepare-frontend ios build --no-sign --verbose
