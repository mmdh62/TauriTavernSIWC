# Building TauriTavernSIWC

2026-12-16 · TauriTavernSIWC Maintainers

This independent fork of [TauriTavern](https://github.com/Darkatse/TauriTavern/tree/9e19cdfa) retains the [AGPL-3.0 license](../LICENSE) and third-party notices. Distribute complete corresponding source, lockfiles and build instructions alongside binaries. Offer corresponding source to remote users of modified network services.

See [changes](../README.md) and [privacy](../PRIVACY.md). The default application ID is org.tauritavernsiwc.client. Android preserves the Kotlin bridge namespace and sets the installation ID in Gradle. Back up your data and sign in again when changing IDs.

## Checks

Install Node.js 22.14, pnpm 11.22.0, stable Rust and the platform dependencies for Tauri. On Windows include Git for Windows sh in PATH. For IPv4-only local test servers set NODE_OPTIONS=--dns-result-order=ipv4first.

```sh
pnpm install --frozen-lockfile
node scripts/check-rust-crate-boundaries.mjs
node --test tests/ios-sideload-prep.test.mjs
cargo test --manifest-path src-tauri/Cargo.toml -p tt-application -p tauritavern -p tt-adapter-storage-core --no-default-features --lib
pnpm run check
```

## GitHub Actions

For a test build, open **Actions → iOS unsigned IPA → Run workflow**, select the desired branch and download **ios-unsigned** from the completed run. Extract the archive before signing the IPA. The archive includes the commit and SHA-256 digest in build-manifest.json. Test artifacts expire after 14 days. Manual runs never create or update a release.

Publishing a release or prerelease from a tag containing this workflow starts a new build of that tag. The release page is visible while the build runs. Only the release job can attach the verified IPA and manifest. Existing files are never overwritten. Immutable releases cannot accept new assets after publication. Keep signing credentials out of this workflow.

## iOS and distribution

Follow [codemagic.yaml](../codemagic.yaml) in an isolated macOS checkout with Xcode and the iOS Rust target. Supply a stable unique IOS_BUNDLE_IDENTIFIER. Preparation modifies the checkout. Sign the unsigned IPA separately. Keep signing credentials and provisioning profiles out of Git.

ENABLE_IOS_HTTP defaults to 0. Plain HTTP resources may fail to load. TAURITAVERN_IOS_POLICY_PROFILE defaults to full for sideloading trusted content. Review extensions, remote code, background use and privacy before distribution. Store approval has not been verified.

Update checks are off unless TAURITAVERNSIWC_RELEASE_REPOSITORY is set to a compatible GitHub owner/repository at compile time. The PR quality gate and unsigned iOS workflow are enabled. Review disabled workflows, permissions, destinations and signing before enabling automation.

Before shipping, rebuild from a clean checkout and inspect logs, paths, signatures, symbols and asset licenses. Verify login cancellation, restart, account and workspace changes, revocation, background use, extensions and updates on devices.
