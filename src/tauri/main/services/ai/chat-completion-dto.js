// @ts-check

import { mustGetSillyTavernContext } from '../../adapters/st/active-chat-ref.js';
import { createAbortError } from '../../kernel/abort-error.js';
import { createRandomId } from '../../kernel/random-id.js';

const STABLE_CHAT_ID_FIELD = '_tauritavern_stable_chat_id';

/** @param {Record<string, unknown>} payload */
export function getChatCompletionSource(payload) {
    return String(payload.chat_completion_source || '').trim().toLowerCase();
}

/**
 * @param {Record<string, unknown>} payload
 * @returns {Promise<Record<string, unknown>>}
 */
export async function createChatCompletionDto(payload) {
    const stableChatId = await getSessionChatId(payload);
    if (getChatCompletionSource(payload) === 'chatgpt_subscription' && STABLE_CHAT_ID_FIELD in payload
        && payload[STABLE_CHAT_ID_FIELD] !== stableChatId) {
        throw createAbortError('Chat changed before subscription request dispatch');
    }
    return stableChatId === null ? payload : { ...payload, [STABLE_CHAT_ID_FIELD]: stableChatId };
}

/** @param {Record<string, unknown>} payload */
function isQuietPayload(payload) {
    return typeof payload.type === 'string' && payload.type.trim().toLowerCase() === 'quiet';
}

/**
 * @param {Record<string, unknown>} payload
 * @returns {Promise<string | null>}
 */
async function getSessionChatId(payload) {
    switch (getChatCompletionSource(payload)) {
        case 'opencode':
            return await getCurrentStableChatId() ?? createRandomId();
        case 'fireworks':
        case 'chatgpt_subscription':
            return isQuietPayload(payload) ? null : getCurrentStableChatId({ optional: true });
        default:
            return null;
    }
}

/**
 * @param {{ optional?: boolean }} [options]
 * @returns {Promise<string | null>}
 */
async function getCurrentStableChatId({ optional = false } = {}) {
    const context = mustGetSillyTavernContext();
    if (!context.getCurrentChatId()) {
        return null;
    }

    if (!context.groupId && context.chatMetadata && typeof context.chatMetadata === 'object') {
        const inMemoryIntegrity = context.chatMetadata.integrity;
        if (typeof inMemoryIntegrity === 'string' && inMemoryIntegrity.trim().length > 0) {
            return inMemoryIntegrity;
        }
        if (optional) {
            return null;
        }
    }

    const chatApi = (/** @type {Window} */ (/** @type {unknown} */ (globalThis))).__TAURITAVERN__?.api?.chat;
    if (!chatApi) {
        throw new Error('TauriTavern host ABI is not initialized');
    }
    return chatApi.current.handle().stableId();
}
