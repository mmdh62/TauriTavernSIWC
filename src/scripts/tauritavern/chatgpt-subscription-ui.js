// @ts-check
import { invoke } from '../../tauri-bridge.js';
import { extractErrorText } from '../util/command-error-utils.js';
import { getCurrentLocale, t, translate } from '../i18n.js';

const REVOCATION_POLL_INTERVAL_MS = 500;

/**
 * Matches `tt_contracts::siwc::SiwcSessionStatusDto` (`#[serde(rename_all = "camelCase")]`).
 * @typedef {object} SiwcSessionStatus
 * @property {boolean} authenticated
 * @property {boolean} hasDirectPlanPermission
 * @property {boolean} needsConsentPrompt
 * @property {boolean} revocationInProgress
 * @property {string | null} [lastRevocationNote]
 * @property {number | null} [expiresAtUnix]
 * @property {boolean} hasRefreshToken
 * @property {string} storageBackend
 */

/**
 * Matches `tt_contracts::siwc::SiwcClearResultDto` (`#[serde(rename_all = "camelCase")]`).
 * @typedef {object} SiwcClearResult
 * @property {boolean} cleared
 * @property {boolean} revoked
 * @property {string | null} [revocationNote]
 */

let initialized = false;
let busy = false;
/** @type {SiwcSessionStatus | null} */
let lastStatus = null;
/** @type {ReturnType<typeof setTimeout> | null} */
let revocationPollTimer = null;
/** @type {{ onConnected?: () => Promise<void> | void; onSignedOut?: () => void }} */
let callbacks = {};

/**
 * @returns {Promise<SiwcSessionStatus>}
 */
export async function fetchChatGptSubscriptionStatus() {
    return /** @type {Promise<SiwcSessionStatus>} */ (invoke('siwc_get_status'));
}

/**
 * Single typed predicate used across UI, manual Connect, and auto-connect.
 * @param {SiwcSessionStatus | null | undefined} status
 * @returns {boolean}
 */
export function isChatGptSubscriptionReady(status) {
    return Boolean(
        status?.authenticated
        && status?.hasDirectPlanPermission
        && !status?.revocationInProgress,
    );
}

/**
 * Returns true if there is an active ChatGPT Subscription session with direct plan permission.
 * @returns {Promise<boolean>}
 */
export async function hasActiveChatGptSubscriptionSession() {
    try {
        const status = await fetchChatGptSubscriptionStatus();
        lastStatus = status;
        return isChatGptSubscriptionReady(status);
    } catch (error) {
        console.warn('Failed to inspect ChatGPT Subscription status for auto-connect:', error);
        return false;
    }
}

function stopRevocationPolling() {
    if (revocationPollTimer !== null) {
        clearTimeout(revocationPollTimer);
        revocationPollTimer = null;
    }
}

function scheduleRevocationPolling() {
    if (revocationPollTimer !== null) {
        return;
    }
    revocationPollTimer = setTimeout(async () => {
        revocationPollTimer = null;
        await refreshChatGptSubscriptionUi();
    }, REVOCATION_POLL_INTERVAL_MS);
}

/**
 * @param {string} backend
 * @returns {string}
 */
function formatStorageBackend(backend) {
    if (backend === 'ios_keychain') {
        return translate('iOS Keychain');
    }
    return translate('In-memory (non-iOS)');
}

/**
 * @param {number | null | undefined} unixSeconds
 * @returns {string | null}
 */
function formatExpiry(unixSeconds) {
    if (typeof unixSeconds !== 'number' || !Number.isFinite(unixSeconds) || unixSeconds <= 0) {
        return null;
    }
    try {
        return new Date(unixSeconds * 1000).toLocaleString();
    } catch {
        return null;
    }
}

/**
 * Renders current cached session status into the hydrated form controls (no-op when parked).
 * Owns `#chatgpt_subscription_status_badge` and `#chatgpt_subscription_status_detail` directly
 * (no static `data-i18n` on those nodes) so PanelRuntime rehydration never resets live status text.
 * @param {string | null} [errorBanner]
 */
export function renderChatGptSubscriptionUiSync(errorBanner = null) {
    const form = document.getElementById('chatgpt_subscription_form');
    if (!form) {
        return;
    }

    const badge = form.querySelector('#chatgpt_subscription_status_badge');
    const detail = form.querySelector('#chatgpt_subscription_status_detail');
    const signInBtn = form.querySelector('#chatgpt_subscription_sign_in_btn');
    const reauthBtn = form.querySelector('#chatgpt_subscription_reauth_btn');
    const signOutBtn = form.querySelector('#chatgpt_subscription_sign_out_btn');
    if (!badge || !detail || !signInBtn || !reauthBtn || !signOutBtn) {
        return;
    }

    const status = lastStatus;
    const revoking = Boolean(status?.revocationInProgress);
    const authenticated = Boolean(status?.authenticated);
    const hasDirectPlan = Boolean(status?.hasDirectPlanPermission);
    const needsConsent = Boolean(status?.needsConsentPrompt) || (authenticated && !hasDirectPlan);

    if (busy) {
        badge.textContent = translate('Signing in...');
    } else if (revoking) {
        badge.textContent = translate('Revoking session...');
    } else if (authenticated && hasDirectPlan) {
        badge.textContent = translate('Signed in');
    } else if (authenticated) {
        badge.textContent = translate('Plan permission missing');
    } else {
        badge.textContent = translate('Not signed in');
    }

    badge.classList.toggle('chatgpt_sub_status_ok', !busy && !revoking && authenticated && hasDirectPlan);
    badge.classList.toggle('chatgpt_sub_status_warn', !busy && !revoking && authenticated && !hasDirectPlan);

    const lines = [];
    if (errorBanner) {
        lines.push(errorBanner);
    } else if (authenticated && status) {
        if (status.storageBackend) {
            lines.push(t`Storage: ${formatStorageBackend(status.storageBackend)}`);
        }
        const expiry = formatExpiry(status.expiresAtUnix);
        if (expiry) {
            lines.push(t`Token expires: ${expiry}`);
        }
        if (status.hasRefreshToken) {
            lines.push(translate('Auto-refresh enabled'));
        }
        if (!hasDirectPlan) {
            lines.push(translate('Your ChatGPT account is signed in, but direct subscription plan permission was not granted. Click Re-authorize to grant permission.'));
        }
    } else {
        lines.push(translate('Sign in with ChatGPT to load available models and start chatting.'));
    }
    detail.textContent = lines.join('\n');

    const disabled = busy || revoking;
    const signInDisabled = disabled || (authenticated && hasDirectPlan);
    const signOutDisabled = disabled || !authenticated;
    signInBtn.toggleAttribute('disabled', signInDisabled);
    signInBtn.classList.toggle('disabled', signInDisabled);
    reauthBtn.toggleAttribute('disabled', disabled);
    reauthBtn.classList.toggle('disabled', disabled);
    reauthBtn.classList.toggle('displayNone', !needsConsent);
    signOutBtn.toggleAttribute('disabled', signOutDisabled);
    signOutBtn.classList.toggle('disabled', signOutDisabled);
}

/**
 * Refreshes ChatGPT Subscription session status from the Rust backend.
 * @returns {Promise<SiwcSessionStatus | null>}
 */
export async function refreshChatGptSubscriptionUi() {
    try {
        const status = await fetchChatGptSubscriptionStatus();
        lastStatus = status;
        if (status.revocationInProgress) {
            scheduleRevocationPolling();
        } else {
            stopRevocationPolling();
        }
        renderChatGptSubscriptionUiSync();
        return status;
    } catch (error) {
        stopRevocationPolling();
        const message = extractErrorText(error);
        renderChatGptSubscriptionUiSync(t`Failed to load ChatGPT Subscription status: ${message}`);
        return null;
    }
}

/**
 * @param {boolean} forceConsent
 */
async function handleSignIn(forceConsent) {
    if (busy) {
        return;
    }
    busy = true;
    renderChatGptSubscriptionUiSync();
    try {
        const status = /** @type {SiwcSessionStatus} */ (
            await invoke('siwc_start_sign_in', { forceConsent, locale: getCurrentLocale() })
        );
        lastStatus = status;
        busy = false;
        renderChatGptSubscriptionUiSync();

        if (isChatGptSubscriptionReady(status)) {
            /** @type {any} */ (globalThis).toastr?.success(translate('Signed in to ChatGPT Subscription.'));
            if (typeof callbacks.onConnected === 'function') {
                await callbacks.onConnected();
            }
        } else if (status.authenticated) {
            /** @type {any} */ (globalThis).toastr?.warning(
                translate('Your ChatGPT account is signed in, but direct subscription plan permission was not granted. Click Re-authorize to grant permission.'),
            );
        }
    } catch (error) {
        busy = false;
        const message = extractErrorText(error);
        /** @type {any} */ (globalThis).toastr?.error(t`ChatGPT Subscription sign-in failed: ${message}`);
        await refreshChatGptSubscriptionUi();
    }
}

async function handleSignOut() {
    if (busy) {
        return;
    }
    busy = true;
    renderChatGptSubscriptionUiSync();
    try {
        const result = /** @type {SiwcClearResult} */ (
            await invoke('siwc_sign_out')
        );
        busy = false;
        await refreshChatGptSubscriptionUi();

        if (result.cleared && result.revoked) {
            /** @type {any} */ (globalThis).toastr?.info(translate('Signed out of ChatGPT Subscription.'));
        } else if (result.cleared) {
            const note = result.revocationNote || '';
            /** @type {any} */ (globalThis).toastr?.warning(
                t`Signed out locally, but remote token revocation could not be confirmed: ${note}`,
            );
        } else {
            const note = result.revocationNote || '';
            /** @type {any} */ (globalThis).toastr?.error(
                t`ChatGPT Subscription sign-out failed: ${note}`,
            );
        }
        if (result.cleared && typeof callbacks.onSignedOut === 'function') {
            callbacks.onSignedOut();
        }
    } catch (error) {
        busy = false;
        const message = extractErrorText(error);
        /** @type {any} */ (globalThis).toastr?.error(t`ChatGPT Subscription sign-out failed: ${message}`);
        await refreshChatGptSubscriptionUi();
    }
}

/**
 * Initializes delegated button handlers on `#chatgpt_subscription_form`.
 * Safe across PanelRuntime child parking/rehydration cycles.
 * @param {{ onConnected?: () => Promise<void> | void; onSignedOut?: () => void }} [options]
 */
export function initChatGptSubscriptionUi(options = {}) {
    callbacks = options;
    if (initialized) {
        return;
    }
    initialized = true;

    const $ = /** @type {any} */ (globalThis).$;
    if (typeof $ !== 'function') {
        return;
    }

    // Bind on both the OpenAI API panel host (restored on main_api switch) and the persistent
    // <form> host (restored on chat_completion_source switch) so cached status always re-renders.
    $('#openai_api, #chatgpt_subscription_form').on('tt:subtree-restored', () => {
        renderChatGptSubscriptionUiSync();
    });

    // Bind button clicks on the persistent <form> host so handlers survive PanelRuntime parking.
    $('#chatgpt_subscription_form')
        .on('click', '#chatgpt_subscription_sign_in_btn', () => {
            void handleSignIn(Boolean(lastStatus?.needsConsentPrompt));
        })
        .on('click', '#chatgpt_subscription_reauth_btn', () => {
            void handleSignIn(true);
        })
        .on('click', '#chatgpt_subscription_sign_out_btn', () => {
            void handleSignOut();
        });
}
