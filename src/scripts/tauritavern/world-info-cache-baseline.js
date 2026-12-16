// @ts-check

/**
 * @typedef {object} OrderedWorldInfoEntry
 * @property {string} text
 * @property {boolean} [isStatic]
 * @property {boolean} [isPerTurnVolatile]
 */

/**
 * @typedef {object} WorldInfoBaselineState
 * @property {string[]} baselineTexts
 * @property {string[]} tailTexts
 * @property {number} tailStreak
 * @property {string[]} observedTexts
 */

/**
 * @typedef {object} WorldInfoBaselinePlan
 * @property {OrderedWorldInfoEntry[]} frontEntries
 * @property {OrderedWorldInfoEntry[]} tailEntries
 * @property {WorldInfoBaselineState} nextState
 * @property {boolean} rebaselined
 */

/**
 * Minimum tail delta length (in characters) before a stable multi-turn tail is
 * absorbed into an existing front baseline. Later small scenes stay in the tail so their
 * arrival and departure never invalidate the cached chat history prefix.
 */
export const AUTO_REBASELINE_MIN_TAIL_CHARS = 4000;

/**
 * Number of consecutive forward turns with an identical large tail before
 * re-baselining it into the front prefix.
 */
export const AUTO_REBASELINE_MIN_STREAK = 2;

const MAX_TRACKED_BASELINE_KEYS = 32;

/** @type {Map<string, { state: WorldInfoBaselineState | null, sequence: number }>} */
const baselineByScopeKey = new Map();
let generation = 0;
let nextSequence = 0;

/**
 * Only the final assembly of a successful request is published. Resetting
 * splitting invalidates any outstanding turns, even if re-enabled immediately.
 * @param {string} scope
 * @param {boolean} advanceTailStreak
 */
export function createWorldInfoBaselineTurn(scope, advanceTailStreak) {
    const started = generation;
    const sequence = ++nextSequence;
    return {
        scope,
        advanceTailStreak,
        /** @type {Array<{ scopeKey: string, state: WorldInfoBaselineState | null }>} */
        pending: [],
        commit() {
            if (generation !== started) return;
            for (const { scopeKey, state } of this.pending) {
                commitWorldInfoBaselineState(scopeKey, state, sequence);
            }
            this.pending = [];
        },
    };
}

/**
 * Finds whether every text in `baselineTexts` appears in `entries` in the same
 * relative order (excluding per-turn volatile entries from matching the front).
 * @param {string[]} baselineTexts
 * @param {OrderedWorldInfoEntry[]} entries
 * @returns {Set<number> | null}
 */
function matchBaselineSubsequence(baselineTexts, entries) {
    /** @type {Set<number>} */
    const matchedIndices = new Set();
    let searchFrom = 0;

    for (const expectedText of baselineTexts) {
        let foundIndex = -1;
        for (let i = searchFrom; i < entries.length; i++) {
            const entry = entries[i];
            if (entry && !entry.isPerTurnVolatile && entry.text === expectedText) {
                foundIndex = i;
                break;
            }
        }
        if (foundIndex === -1) {
            return null;
        }
        matchedIndices.add(foundIndex);
        searchFrom = foundIndex + 1;
    }

    return matchedIndices;
}

/**
 * Splits a single marker's ordered, already-expanded World Info entries using a
 * baseline-locked prefix + tail-delta policy:
 *
 * 1. Per-turn volatile entries (turn-dependent macros, random probability, etc.)
 *    always stay in the tail so they never poison the cached prefix baseline.
 * 2. Rebuild a broken prefix in activation order, retaining known scene deltas.
 * 3. Promote a large unchanged delta only after consecutive successful forward turns.
 *
 * @param {WorldInfoBaselineState | null | undefined} previousState
 * @param {OrderedWorldInfoEntry[]} expandedEntries
 * @param {{ advanceTailStreak?: boolean, lockAll?: boolean }} [options]
 * @returns {WorldInfoBaselinePlan}
 */
export function planWorldInfoBaselineSplit(previousState, expandedEntries, { advanceTailStreak = true, lockAll = false } = {}) {
    const matched = previousState && matchBaselineSubsequence(previousState.baselineTexts, expandedEntries);
    // Count occurrences so a duplicate scene cannot displace an established card.
    const survivors = new Map();
    if (!matched && previousState) {
        for (const text of previousState.baselineTexts) {
            survivors.set(text, (survivors.get(text) ?? 0) + 1);
        }
    }
    const knownTail = new Set(previousState?.tailTexts);
    const observing = new Map();
    for (const text of previousState?.observedTexts ?? []) {
        observing.set(text, (observing.get(text) ?? 0) + 1);
    }
    const frontEntries = [];
    const tailEntries = [];
    const observedTexts = [];
    for (const [index, entry] of expandedEntries.entries()) {
        const { text } = entry;
        if (entry.isPerTurnVolatile) {
            tailEntries.push(entry);
            continue;
        }
        const count = survivors.get(text) ?? 0;
        const established = matched ? matched.has(index) : count > 0;
        if (count) survivors.set(text, count - 1);
        const observed = !established && (observing.get(text) ?? 0) > 0;
        if (observed) observing.set(text, observing.get(text) - 1);
        // On first assembly or a volume switch, give short triggered cards a
        // forward turn to prove stable. Ordinary later scene deltas stay at the end.
        const rebuilding = !matched && !knownTail.has(text);
        if (lockAll || established || (observed && advanceTailStreak)
            || (rebuilding && (entry.isStatic || text.length >= AUTO_REBASELINE_MIN_TAIL_CHARS))) {
            frontEntries.push(entry);
        } else {
            tailEntries.push(entry);
            if (observed || (rebuilding && advanceTailStreak)) observedTexts.push(text);
        }
    }

    const tailTexts = tailEntries.filter(entry => !entry.isPerTurnVolatile).map(entry => entry.text);
    const large = tailTexts.reduce((size, text) => size + text.length, 0) >= AUTO_REBASELINE_MIN_TAIL_CHARS;
    const same = previousState && tailTexts.length === previousState.tailTexts.length
        && tailTexts.every((text, i) => text === previousState.tailTexts[i]);
    const tailStreak = large ? (same ? previousState.tailStreak : 0) + Number(advanceTailStreak) : 0;
    if (tailStreak >= AUTO_REBASELINE_MIN_STREAK) {
        return planWorldInfoBaselineSplit(null, expandedEntries, { lockAll: true });
    }

    return {
        frontEntries,
        tailEntries,
        nextState: { baselineTexts: frontEntries.map(entry => entry.text), tailTexts, tailStreak, observedTexts },
        rebaselined: !matched,
    };
}

/**
 * @param {string} scopeKey
 * @returns {WorldInfoBaselineState | null}
 */
export function getWorldInfoBaselineState(scopeKey) {
    // Only committed sends refresh recency. Previews cannot affect eviction.
    return baselineByScopeKey.get(scopeKey)?.state ?? null;
}

/**
 * A null state invalidates an unsplittable marker on a successful request.
 * @param {string} scopeKey
 * @param {WorldInfoBaselineState | null} state
 * @param {number} sequence
 */
function commitWorldInfoBaselineState(scopeKey, state, sequence) {
    // Keep invalidations in the same bounded history so late requests cannot undo them.
    if ((baselineByScopeKey.get(scopeKey)?.sequence ?? 0) >= sequence) return;
    baselineByScopeKey.delete(scopeKey);
    baselineByScopeKey.set(scopeKey, { state, sequence });
    while (baselineByScopeKey.size > MAX_TRACKED_BASELINE_KEYS) {
        const oldestKey = baselineByScopeKey.keys().next().value;
        if (oldestKey === undefined) {
            break;
        }
        baselineByScopeKey.delete(oldestKey);
    }
}

/** Clears all stored World Info baselines (used when toggling off or in tests). */
export function resetWorldInfoBaselines() {
    generation++;
    baselineByScopeKey.clear();
}
