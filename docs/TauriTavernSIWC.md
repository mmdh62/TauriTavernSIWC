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

## iOS and distribution

Follow [codemagic.yaml](../codemagic.yaml) in an isolated macOS checkout with Xcode and the iOS Rust target. Supply a stable unique IOS_BUNDLE_IDENTIFIER. Preparation modifies the checkout. Sign the unsigned IPA separately. Keep signing credentials and provisioning profiles out of Git.

ENABLE_IOS_HTTP defaults to 0. Plain HTTP resources may fail to load. TAURITAVERN_IOS_POLICY_PROFILE defaults to full for sideloading trusted content. Review extensions, remote code, background use and privacy before distribution. Store approval has not been verified.

Update checks are off unless TAURITAVERNSIWC_RELEASE_REPOSITORY is set to a compatible GitHub owner/repository at compile time. Only the PR quality gate is enabled. Review disabled workflows, permissions, destinations and signing before enabling automation.

Before shipping, rebuild from a clean checkout and inspect logs, paths, signatures, symbols and asset licenses. Verify login cancellation, restart, account and workspace changes, revocation, background use, extensions and updates on devices.
