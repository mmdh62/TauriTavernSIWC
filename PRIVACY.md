# TauriTavernSIWC privacy and consent

Updated 2026-12-16

## ChatGPT subscription

Sign-in opens OpenAI's authorization page. The client manages an installation identifier, registration details, account subject, permissions and tokens. Model listing and generation requests go directly to OpenAI. Depending on your settings, requests may include conversations, character cards, World Info, attachments and tool results. Only send data you have permission to share. See [OpenAI's privacy policy](https://openai.com/policies/privacy-policy/) for provider-side handling.

The native confirmation asks whether requests may continue in the background and trusted extensions may use your subscription. Declining cancels this login attempt. An existing session can remain active. Running requests can consume quota in the background. Extensions sharing the frontend can initiate requests. Only load trusted cards and scripts. Other providers, extensions, remote resources and sync services may receive data according to their configuration. Do not expose a signed-in instance as a shared proxy.

## Storage and revocation

iOS stores subscription credentials in the device-only Keychain across restarts. Other platforms keep them in process memory until exit. Stop generation and select **Sign out & Revoke** before changing accounts or workspaces. Reauthorization is for the same account. Sign-out clears the local session and registration binding and attempts remote revocation. If revocation is unconfirmed, check access in your provider account. An installation ID may remain. Requests already sent cannot be recalled.

Delete chats, imports, logs, exports, backups and synchronized copies separately. Logs may include prompts, paths and provider errors. Review diagnostic exports locally and never post raw bundles or credentials.

Application update checks are disabled by default. If a distributor configures a GitHub release repository, update checks contact GitHub.
