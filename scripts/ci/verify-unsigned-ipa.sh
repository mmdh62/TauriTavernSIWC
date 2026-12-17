#!/usr/bin/env bash
set -euo pipefail

SOURCE_IPA="src-tauri/crates/tauritavern/gen/apple/build/arm64/TauriTavernSIWC.ipa"
OUT_DIR="build/ios"
OUT_IPA="$OUT_DIR/TauriTavernSIWC-ios-arm64-unsigned.ipa"

if [ ! -f "$SOURCE_IPA" ]; then
  echo "error: expected device unsigned IPA at $SOURCE_IPA" >&2
  exit 1
fi

verify_dir="$(mktemp -d)"
trap 'rm -rf "$verify_dir"' EXIT
unzip -q "$SOURCE_IPA" -d "$verify_dir"

plist_candidates=()
while IFS= read -r line; do
  plist_candidates+=("$line")
done < <(find "$verify_dir/Payload" -mindepth 2 -maxdepth 2 -name Info.plist)
test "${#plist_candidates[@]}" -eq 1

info_plist="${plist_candidates[0]}"
app_dir="$(dirname "$info_plist")"
exec_name="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$info_plist")"
main_bin="$app_dir/$exec_name"
bundle_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$info_plist")"
min_os="$(/usr/libexec/PlistBuddy -c 'Print :MinimumOSVersion' "$info_plist")"
multi_scene="$(/usr/libexec/PlistBuddy -c 'Print :UIApplicationSceneManifest:UIApplicationSupportsMultipleScenes' "$info_plist")"
bg_id="$(/usr/libexec/PlistBuddy -c 'Print :BGTaskSchedulerPermittedIdentifiers:0' "$info_plist")"

echo "Verified IPA Info.plist:"
echo "  CFBundleIdentifier=$bundle_id"
echo "  MinimumOSVersion=$min_os"
echo "  UIApplicationSupportsMultipleScenes=$multi_scene"
echo "  BGTaskSchedulerPermittedIdentifiers[0]=$bg_id"

test -f "$main_bin"
test "$bundle_id" = "$IOS_BUNDLE_IDENTIFIER"
test "$bundle_id" != "com.tauritavern.client"
test "$min_os" = "15.0"
test "$multi_scene" = "false"
test "$bg_id" = "${IOS_BUNDLE_IDENTIFIER}.ai-generation.*"

# Verify ATS matches ENABLE_IOS_HTTP in BOTH enabled (1) and disabled (0) states
if [ "${ENABLE_IOS_HTTP:-0}" = "1" ]; then
  ats_web="$(/usr/libexec/PlistBuddy -c 'Print :NSAppTransportSecurity:NSAllowsArbitraryLoadsInWebContent' "$info_plist")"
  test "$ats_web" = "true"
else
  if /usr/libexec/PlistBuddy -c 'Print :NSAppTransportSecurity:NSAllowsArbitraryLoadsInWebContent' "$info_plist" >/dev/null 2>&1; then
    echo "error: unexpected NSAllowsArbitraryLoadsInWebContent when ENABLE_IOS_HTTP=0" >&2
    exit 1
  fi
fi

# Verify CPU architecture AND Mach-O target platform = real iOS device (not simulator)
archs="$(lipo -archs "$main_bin")"
echo "  Executable archs=$archs"
test "$archs" = "arm64"

vtool_out="$(vtool -show-build "$main_bin")"
echo "$vtool_out"
grep -Eq 'platform[[:space:]]+IOS$' <<< "$vtool_out"

# Fail-closed verification via dedicated script:
# - exact compiled-in NUL-terminated factory policy marker == $TAURITAVERN_IOS_POLICY_PROFILE
# - zero embedded.mobileprovision and zero _CodeSignature anywhere in the .app bundle
# - every regular file opened fail-closed; every Mach-O slice checked via `otool -arch all -l`
#   for absence of LC_CODE_SIGNATURE (no `file -b` exit-0 trap, no shell pipe SIGPIPE)
expected_policy="${TAURITAVERN_IOS_POLICY_PROFILE:-full}"
verify_json="$(node scripts/ci/verify-unsigned-ios-app.mjs \
  --app-dir "$app_dir" \
  --main-bin "$main_bin" \
  --expected-policy "$expected_policy")"
echo "  Unsigned app verification=$verify_json"
compiled_policy="$(node -e 'process.stdout.write(JSON.parse(process.argv[1]).compiledPolicy)' "$verify_json")"
test "$compiled_policy" = "$expected_policy"

# Publish artifact ONLY after every verification check passed
mkdir -p "$OUT_DIR"
cp "$SOURCE_IPA" "$OUT_IPA"

ipa_sha256="$(shasum -a 256 "$OUT_IPA" | awk '{print $1}')"
xcode_ver="$(xcodebuild -version | sed -n '1p')"
node -e '
  const fs = require("node:fs");
  const manifest = {
    commit: process.argv[1],
    branch: process.argv[2],
    bundle_identifier: process.argv[3],
    compiled_ios_policy_profile: process.argv[4],
    enable_ios_http: process.argv[5] === "1",
    minimum_os_version: process.argv[6],
    bg_task_permitted_identifier: process.argv[7],
    archs: process.argv[8],
    macho_platform: "IOS",
    xcode: process.argv[9],
    ipa_file: "TauriTavernSIWC-ios-arm64-unsigned.ipa",
    ipa_sha256: process.argv[10],
  };
  fs.writeFileSync("build/ios/build-manifest.json", JSON.stringify(manifest, null, 2) + "\n");
' \
  "$(git rev-parse HEAD)" \
  "${CM_BRANCH:-${GITHUB_REF_NAME:-main}}" \
  "$bundle_id" \
  "$compiled_policy" \
  "${ENABLE_IOS_HTTP:-0}" \
  "$min_os" \
  "$bg_id" \
  "$archs" \
  "$xcode_ver" \
  "$ipa_sha256"

cat build/ios/build-manifest.json
