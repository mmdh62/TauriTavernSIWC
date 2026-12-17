import { beforeEach, expect, test } from '@rstest/core';
import { createFrontend } from '../helpers/frontend.mjs';

const { window, load, startHost } = await createFrontend();
await startHost();

const script = await load('script.js');
const openai = await load('scripts/openai.js');
const worldInfo = await load('scripts/world-info.js');
const { power_user } = await load('scripts/power-user.js');
const { projectAgentPromptInputs } = await load('scripts/tauritavern/agent/agent-context-policy.js');

const { resetWorldInfoBaselines } = await load('scripts/tauritavern/world-info-cache-baseline.js');
beforeEach(() => {
    resetWorldInfoBaselines();
    script.chat_metadata.integrity = 'alice-stable';
});

openai.initOpenAI();
script.changeMainAPI('openai');
openai.setupChatCompletionPromptManager(openai.oai_settings);

const ajax = window.jQuery.ajax;
window.jQuery.ajax = options => options.url?.startsWith('/api/tokenizers/openai/count-batch')
    ? Promise.resolve({ token_counts: JSON.parse(options.data).map(item => String(item.content).length) })
    : ajax(options);

script.characters.push({
    name: 'Alice',
    avatar: 'Alice.png',
    chat: 'alice-chat',
    shallow: false,
    description: 'Character description.',
    personality: '',
    scenario: '',
    mes_example: '',
    first_mes: '',
    data: { extensions: {} },
});
script.setCharacterId(script.characters.length - 1);
script.setCharacterName('Alice');

const basePrompts = [
    { identifier: 'main', name: 'Main Prompt', system_prompt: true, role: 'system', content: 'Main system instructions.' },
    { identifier: 'worldInfoBefore', name: 'World Info (↑Char)', system_prompt: true, marker: true, role: 'system', content: '' },
    { identifier: 'charDescription', name: 'Char Description', system_prompt: true, marker: true, role: 'system', content: '' },
    { identifier: 'worldInfoAfter', name: 'World Info (↓Char)', system_prompt: true, marker: true, role: 'system', content: '' },
    { identifier: 'chatHistory', name: 'Chat History', system_prompt: true, marker: true, role: 'system', content: '' },
    { identifier: 'jailbreak', name: 'Post-History Instructions', system_prompt: true, role: 'system', content: 'Post-history rules.' },
];

function configurePromptAssembly({
    source = 'chatgpt_subscription',
    splitWorldInfo = true,
    prompts = basePrompts,
    order = ['main', 'worldInfoBefore', 'charDescription', 'worldInfoAfter', 'chatHistory', 'jailbreak'],
    disabled = [],
    maxContext = 4096,
    maxTokens = 64,
    newChatPrompt = '',
    examplePrompt = '',
    wiFormat = '[WI]\n{0}',
    squashSystemMessages = false,
    continuePrefill = false,
} = {}) {
    const disabledSet = new Set(disabled);
    Object.assign(openai.oai_settings, openai.normalizeChatCompletionSettingsForPromptAssembly({
        chat_completion_source: source,
        chatgpt_subscription_model: 'gpt-6.2-sol',
        chatgpt_subscription_split_world_info: splitWorldInfo,
        openai_max_context: maxContext,
        openai_max_tokens: maxTokens,
        new_chat_prompt: newChatPrompt,
        new_example_chat_prompt: examplePrompt,
        wi_format: wiFormat,
        squash_system_messages: squashSystemMessages,
        continue_prefill: continuePrefill,
        stream_openai: true,
    }));
    openai.oai_settings.prompts = structuredClone(prompts);
    openai.oai_settings.prompt_order = [{
        character_id: 100001,
        order: order.map(identifier => ({ identifier, enabled: !disabledSet.has(identifier) })),
    }];
}

function makeBaseInputs() {
    return {
        name2: 'Alice',
        charDescription: 'Character description.',
        charPersonality: '',
        scenario: '',
        worldInfoBefore: 'Blue Before\nGreen Before',
        worldInfoAfter: 'Blue After\nGreen After',
        worldInfoSplit: {
            beforeEntries: [
                { text: 'Blue Before', isStatic: true },
                { text: 'Green Before', isStatic: false, isPerTurnVolatile: true },
            ],
            afterEntries: [
                { text: 'Blue After', isStatic: true },
                { text: 'Green After', isStatic: false, isPerTurnVolatile: true },
            ],
        },
        bias: '',
        type: 'normal',
        quietPrompt: '',
        quietImage: null,
        extensionPrompts: {},
        cyclePrompt: '',
        systemPromptOverride: '',
        jailbreakPromptOverride: '',
        // Raw chat history passed to prepareOpenAIMessages is latest-first.
        messages: [
            { role: 'user', content: 'Turn 2 user' },
            { role: 'assistant', content: 'Turn 1 assistant' },
            { role: 'user', content: 'Turn 1 user' },
        ],
        messageExamples: [],
    };
}

function turn(entries, type = 'normal') {
    const beforeEntries = entries.map(entry => typeof entry === 'string' ? { text: entry, isStatic: true } : entry);
    return {
        ...makeBaseInputs(),
        type,
        worldInfoBefore: beforeEntries.map(entry => entry.text).join('\n'),
        worldInfoAfter: '',
        worldInfoSplit: { beforeEntries, afterEntries: [] },
    };
}

async function prepareTurn(inputs, dryRun = false, depth = 0) {
    const baselineTurn = openai.beginWorldInfoBaselineTurn(inputs.type, depth);
    const result = await openai.prepareOpenAIMessages({ ...inputs, baselineTurn }, dryRun);
    if (!dryRun) baselineTurn?.commit();
    return result;
}

async function assemble(entries, type = 'normal', dryRun = false) {
    const [chat, , , assembly] = await prepareTurn(turn(entries, type), dryRun);
    expect(assembly.error).toBeNull();
    return chat.map(message => message.content);
}

test('volatility follows raw macros, referenced templates, timers and speaker-dependent filters', () => {
    const volatile = worldInfo.isPerTurnVolatileWorldInfoEntry;
    expect(volatile({ content: '{{char}} {{user}} {{model}} {{newline}} {{trim}}' })).toBe(false);
    expect(volatile({ useProbability: true, probability: 99 })).toBe(true);
    expect(volatile({ cooldown: 1 })).toBe(true);
    expect(volatile({ delay: 1 })).toBe(true);
    expect(volatile({ characterFilter: { tags: ['a'] } }, { isGroupChat: true })).toBe(true);
    for (const [macro, field] of Object.entries({
        persona: 'persona', description: 'description', personality: 'personality', scenario: 'scenario',
        charPrompt: 'system', charJailbreak: 'jailbreak', charInstruction: 'jailbreak',
    })) {
        const entry = { constant: true, content: 'expanded' };
        const options = { rawContent: '{{' + macro + '}}', fieldTemplates: { [field]: '{{lastMessage}}' } };
        expect(volatile(entry, options)).toBe(true);
        expect(worldInfo.isStaticWorldInfoEntry(entry, options)).toBe(false);
    }
});

test('live turns lock long-lived green lore, isolate scene changes and rebuild on deactivation or reorder', async () => {
    configurePromptAssembly();
    const base = ['Blue', { text: 'Volume', isStatic: false }];
    const first = await assemble([...base, { text: 'Timer', isPerTurnVolatile: true }]);
    const stable = await assemble(base);
    expect(stable[1]).toBe('[WI]\nBlue\nVolume');
    expect(stable.at(-2)).toBe('Turn 2 user');
    expect(first[1]).toBe('[WI]\nBlue');
    expect(first.at(-2)).toBe('[WI]\nVolume\nTimer');
    expect(await assemble(['Scene', ...base])).toEqual([...stable.slice(0, -1), '[WI]\nScene', 'Post-history rules.']);
    expect(await assemble(base)).toEqual(stable);
    const changed = await assemble([base[0], 'Next']);
    expect(changed[1]).toBe('[WI]\nBlue\nNext');
    expect(changed.slice(2)).toEqual(stable.slice(2));
    expect((await assemble(['Next', base[0]]))[1]).toBe('[WI]\nNext\nBlue');
});

test('a short trigger is observed on cold start and simultaneous volume changes', async () => {
    configurePromptAssembly({ maxContext: 16000 });
    const scene = { text: 'Short', isStatic: false };
    const volume = { text: 'V'.repeat(4100), isStatic: false };
    const cold = await assemble([volume, scene]);
    expect(cold[1]).toBe('[WI]\n' + volume.text);
    expect(cold.at(-2)).toBe('[WI]\nShort');
    expect((await assemble([volume])).slice(0, -1)).toEqual(cold.slice(0, -2));
    const changed = await assemble(['New', scene]);
    expect(changed.at(-2)).toBe('[WI]\nShort');
    expect(await assemble(['New', scene], 'swipe')).toEqual(changed);
    expect((await assemble(['New', scene]))[1]).toBe('[WI]\nNew\nShort');
});

test('late completion cannot replace a newer successful baseline', async () => {
    configurePromptAssembly();
    const older = openai.beginWorldInfoBaselineTurn('normal');
    await openai.prepareOpenAIMessages({ ...turn(['Old']), baselineTurn: older }, false);
    await assemble(['New']);
    older.commit();
    expect((await assemble(['New', 'Scene'])).at(-2)).toBe('[WI]\nScene');
});

test('historical user messages can be trimmed for auxiliary generation', async () => {
    configurePromptAssembly({ maxContext: 512, maxTokens: 0 });
    for (const type of ['quiet', 'continue', 'impersonate']) {
        const inputs = turn([], type);
        inputs.messages = [{ role: 'assistant', content: 'Recent' }, { role: 'user', content: 'old '.repeat(2000) }];
        const [messages] = await prepareTurn(inputs);
        expect(messages.some(message => message.content.includes('old old'))).toBe(false);
    }
});

test('a scene stays in the tail across a volume change and its exit', async () => {
    configurePromptAssembly();
    await assemble(['Book one']);
    await assemble(['Book one', 'Scene']);
    const changed = await assemble(['Book two', 'Scene']);
    expect(changed.at(-2)).toBe('[WI]\nScene');
    expect((await assemble(['Book two'])).slice(0, -1)).toEqual(changed.slice(0, -2));
});

test('failed attempts and follow-up tool requests do not promote a large scene', async () => {
    configurePromptAssembly({ maxContext: 16000 });
    await assemble(['Base']);
    const entries = ['Base', 'X'.repeat(4500)];
    const failed = openai.beginWorldInfoBaselineTurn('normal');
    const [attempt] = await openai.prepareOpenAIMessages({ ...turn(entries), baselineTurn: failed }, false);
    const [retry] = await prepareTurn(turn(entries));
    expect(retry).toEqual(attempt);
    const [tool] = await prepareTurn(turn(entries), false, 1);
    expect(tool).toEqual(retry);
    expect((await assemble(entries))[1]).toBe('[WI]\n' + entries.join('\n'));
});

test('frozen reassembly uses the initiating chat baseline after a chat switch', async () => {
    configurePromptAssembly();
    await assemble(['Base']);
    const { macros } = await load('scripts/macros/macro-system.js');
    const baselineTurn = openai.beginWorldInfoBaselineTurn('normal');
    const macroContext = macros.captureContext();
    script.chat_metadata.integrity = 'another-chat';
    const { messages } = await openai.assembleOpenAIChatCompletionPrompt({
        settings: openai.oai_settings, model: 'gpt-6.2-sol', macroContext, agentMode: false,
        promptInputs: turn(['Base', 'Scene']), baselineTurn,
    });
    expect(messages.at(-2).content).toBe('[WI]\nScene');
    expect(messages[1].content).toBe('[WI]\nBase');
});

test('latest user input takes priority over split framing and cannot silently disappear', async () => {
    const inputs = turn(['Base', { text: 'Timer', isPerTurnVolatile: true }]);
    inputs.messages = [{ role: 'user', content: 'Current question that must never be dropped' }];
    const config = { wiFormat: '[Long wrapper] {0}', maxTokens: 0 };
    configurePromptAssembly({ ...config, splitWorldInfo: false });
    const [unsplit, , , reference] = await prepareTurn(structuredClone(inputs), true);
    const budget = reference.sources.reduce((sum, source) => sum + source.tokens, 3);
    configurePromptAssembly({ ...config, maxContext: budget });
    const [fitted] = await prepareTurn(structuredClone(inputs));
    expect(fitted).toEqual(unsplit);
    expect(fitted.at(-2).content).toBe(inputs.messages[0].content);
    configurePromptAssembly({ ...config, maxContext: budget - 1 });
    await expect(prepareTurn(structuredClone(inputs))).rejects.toThrow('latest user input');
    configurePromptAssembly({ ...config, splitWorldInfo: false, maxContext: budget - 1 });
    await expect(prepareTurn(structuredClone(inputs))).rejects.toThrow('latest user input');
    configurePromptAssembly({ ...config, maxContext: 5 });
    const [, , , preview] = await prepareTurn(structuredClone(inputs), true);
    expect(preview.error).toBeTruthy();
    await expect(prepareTurn(structuredClone(inputs))).rejects.toThrow('Token budget exceeded');
});

test('empty baseline absorbs a large delta only on the second forward send, with read-only previews', async () => {
    configurePromptAssembly({ maxContext: 16000 });
    const volume = 'V'.repeat(4500);
    await assemble([]);
    const tail = await assemble([volume]);
    expect(tail.at(-2)).toBe('[WI]\n' + volume);
    for (const type of ['regenerate', 'swipe', 'impersonate']) {
        expect(await assemble([volume], type)).toContain('[WI]\n' + volume);
        expect((await assemble([volume], 'regenerate')).at(-2)).toBe('[WI]\n' + volume);
    }
    const preview = await assemble([volume], 'normal', true);
    expect(preview[1]).toBe('[WI]\n' + volume);
    expect(await assemble([volume], 'regenerate')).toEqual(tail);
    expect(await assemble([volume])).toEqual(preview);
    expect(await assemble([volume])).toEqual(preview);
});

test('quiet and preview preserve live state while cross-entry macros invalidate it on send', async () => {
    configurePromptAssembly();
    const broken = ['{{reverse:abc', 'def}}'];
    await assemble(['Base']);
    await assemble(['Other'], 'quiet');
    const preview = await assemble(broken, 'normal', true);
    expect(preview.join('')).not.toContain('TT_WI_SPLIT');
    expect((await assemble(['Base', 'Scene'])).at(-2)).toBe('[WI]\nScene');
    expect(await assemble(broken)).toEqual(preview);
    expect((await assemble(['Base', 'Scene']))[1]).toBe('[WI]\nBase\nScene');
    configurePromptAssembly({ splitWorldInfo: false });
    expect(await assemble(broken)).toEqual(preview);
});

test('chat and provider switches isolate baselines and disabling splitting clears them', async () => {
    configurePromptAssembly();
    await assemble(['Base']);
    const character = script.characters.at(-1);
    const original = character.chat;
    try {
        character.chat = 'renamed-chat';
        expect((await assemble(['Base', 'Scene'])).at(-2)).toBe('[WI]\nScene');
        character.chat = original;
        script.chat_metadata.integrity = 'other-chat';
        expect((await assemble(['Base', 'Scene']))[1]).toBe('[WI]\nBase\nScene');
    } finally {
        script.chat_metadata.integrity = 'alice-stable';
        character.chat = original;
    }
    configurePromptAssembly({ source: 'openai' });
    await assemble(['Other']);
    configurePromptAssembly();
    expect((await assemble(['Base', 'Scene'])).at(-2)).toBe('[WI]\nScene');
    const pending = openai.beginWorldInfoBaselineTurn('normal');
    await openai.prepareOpenAIMessages({ ...turn(['Base']), baselineTurn: pending }, false);
    window.jQuery('#chatgpt_subscription_split_world_info').prop('checked', false).trigger('input');
    configurePromptAssembly();
    pending.commit();
    expect((await assemble(['Base', 'Scene']))[1]).toBe('[WI]\nBase\nScene');
});

test('macro wrappers expand the entire marker once even for raw inputs', async () => {
    const { getLocalVariable, setLocalVariable } = await load('scripts/variables.js');
    setLocalVariable('wrapper_hits', '0');
    configurePromptAssembly({ wiFormat: '[{{char}}{{addvar::wrapper_hits::1}}{{getvar::wrapper_hits}}] {0}' });
    const chat = await assemble(['{{char}}', 'Green']);
    expect(chat.at(-2)).toBe('[Alice1] Alice\nGreen');
    expect(String(getLocalVariable('wrapper_hits'))).toBe('1');
    const next = await assemble(['{{char}}', 'Green']);
    expect(next.slice(0, -2)).toEqual(chat.slice(0, -2));
    expect(next.at(-2)).toBe('[Alice2] Alice\nGreen');
    expect(String(getLocalVariable('wrapper_hits'))).toBe('2');
});

test('frozen assembly classifies the wrapper against the captured card, independent of live fields', async () => {
    const { macros } = await load('scripts/macros/macro-system.js');
    configurePromptAssembly({ wiFormat: '[{{description}}] {0}' });
    const macroContext = macros.captureContext();
    macroContext.character.description = 'Frozen {{lastMessage}}';
    const { messages } = await openai.assembleOpenAIChatCompletionPrompt({
        settings: openai.oai_settings, model: 'gpt-6.2-sol', macroContext, agentMode: false,
        promptInputs: turn(['Volume']),
    });
    expect(messages.at(-2).content).toContain('] Volume');
    expect(messages.at(-1).content).toBe('Post-history rules.');
});

test('isStaticWorldInfoEntry classifies only unconditional, turn-stable constant entries as static', () => {
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, content: '{{char}} meets {{user}}.' })).toBe(true);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, useProbability: true, probability: 100 })).toBe(true);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, useProbability: false, probability: 25 })).toBe(true);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, characterFilter: { names: ['Alice.png'] } }, { isGroupChat: false })).toBe(true);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, ignoreBudget: true }, { budgetOverflowed: true })).toBe(true);

    expect(worldInfo.isStaticWorldInfoEntry({ constant: false })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, vectorized: true })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, useProbability: true, probability: 99 })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, sticky: 2 })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, cooldown: 1 })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, delay: 1 })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, delayUntilRecursion: true })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, group: 'scene' })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, triggers: ['normal'] })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, characterFilter: { names: ['Alice.png'] } }, { isGroupChat: true })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true, ignoreBudget: false }, { budgetOverflowed: true })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Last: {{lastMessage}}' })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Expanded text', rawContent: 'Last: {{lastMessage}}' })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Range: {{allChatRange}}' })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Idle: {{idleDuration}}' })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Speaker: {{char}}', isGroupChat: true })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Place: {{scenario}}', isGroupChat: false })).toBe(true);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Place: {{scenario}}', isGroupChat: true })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Bio: {{persona}}', isGroupChat: false })).toBe(true);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Bio: {{persona}}', isGroupChat: true })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Legacy <CHAR>', isGroupChat: true })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Now: {{time}}' })).toBe(false);
    expect(worldInfo.isStaticWorldInfoEntry({ constant: true }, { content: 'Count: {{addvar::hits::1}}' })).toBe(false);
});

test('chatgpt_subscription keeps stable WI in place and moves volatile WI after chatHistory before Post-History', async () => {
    const prompts = structuredClone(basePrompts);
    prompts.find(p => p.identifier === 'worldInfoAfter').role = 'user';
    configurePromptAssembly({ source: 'chatgpt_subscription', splitWorldInfo: true, prompts });

    const [chat] = await openai.prepareOpenAIMessages(makeBaseInputs(), true);
    expect(chat).toEqual([
        { role: 'system', content: 'Main system instructions.' },
        { role: 'system', content: '[WI]\nBlue Before' },
        { role: 'system', content: 'Character description.' },
        { role: 'user', content: '[WI]\nBlue After' },
        { role: 'user', content: 'Turn 1 user' },
        { role: 'assistant', content: 'Turn 1 assistant' },
        { role: 'user', content: 'Turn 2 user' },
        { role: 'system', content: '[WI]\nGreen Before' },
        { role: 'user', content: '[WI]\nGreen After' },
        { role: 'system', content: 'Post-history rules.' },
    ]);
});

test('split toggle OFF and non-subscription providers keep full World Info in original positions', async () => {
    for (const config of [
        { source: 'chatgpt_subscription', splitWorldInfo: false },
        { source: 'openai', splitWorldInfo: true },
    ]) {
        configurePromptAssembly(config);
        const [chat] = await openai.prepareOpenAIMessages(makeBaseInputs(), true);
        expect(chat).toEqual([
            { role: 'system', content: 'Main system instructions.' },
            { role: 'system', content: '[WI]\nBlue Before\nGreen Before' },
            { role: 'system', content: 'Character description.' },
            { role: 'system', content: '[WI]\nBlue After\nGreen After' },
            { role: 'user', content: 'Turn 1 user' },
            { role: 'assistant', content: 'Turn 1 assistant' },
            { role: 'user', content: 'Turn 2 user' },
            { role: 'system', content: 'Post-history rules.' },
        ]);
    }
});

test('disabled, post-history-ordered, or in-chat WI markers are not relocated or leaked', async () => {
    // 1. Disabled worldInfoBefore marker must not leak beforeDynamic.
    configurePromptAssembly({ disabled: ['worldInfoBefore'] });
    const [disabledChat] = await openai.prepareOpenAIMessages(makeBaseInputs(), true);
    expect(disabledChat.some(msg => msg.content.includes('Green Before'))).toBe(false);
    expect(disabledChat.some(msg => msg.content.includes('Blue Before'))).toBe(false);
    expect(disabledChat.at(-2)).toEqual({ role: 'system', content: '[WI]\nGreen After' });

    // 2. worldInfoBefore already ordered after chatHistory stays intact and is not duplicated.
    configurePromptAssembly({
        order: ['main', 'charDescription', 'chatHistory', 'worldInfoBefore', 'jailbreak'],
    });
    const [afterChat] = await openai.prepareOpenAIMessages(makeBaseInputs(), true);
    expect(afterChat.filter(msg => msg.content.includes('Green Before'))).toEqual([
        { role: 'system', content: '[WI]\nBlue Before\nGreen Before' },
    ]);

    // 3. worldInfoBefore configured as IN_CHAT (depth 1) is not split.
    const inChatPrompts = structuredClone(basePrompts);
    Object.assign(inChatPrompts.find(p => p.identifier === 'worldInfoBefore'), {
        injection_position: 1,
        injection_depth: 1,
        injection_order: 100,
    });
    configurePromptAssembly({ prompts: inChatPrompts });
    const [inChat] = await openai.prepareOpenAIMessages(makeBaseInputs(), true);
    const inChatIdx = inChat.findIndex(msg => msg.content === '[WI]\nBlue Before\nGreen Before');
    const latestUserIdx = inChat.findIndex(msg => msg.content === 'Turn 2 user');
    expect(inChatIdx).toBeGreaterThan(-1);
    expect(inChatIdx).toBeLessThan(latestUserIdx);
});

test('projectAgentPromptInputs clears worldInfoSplit when activated World Info is excluded', () => {
    const projected = projectAgentPromptInputs({
        worldInfoBefore: 'Blue Before\nGreen Before',
        worldInfoAfter: 'Blue After\nGreen After',
        worldInfoSplit: {
            beforeEntries: [
                { text: 'Blue Before', isStatic: true },
                { text: 'Green Before', isStatic: false, isPerTurnVolatile: true },
            ],
            afterEntries: [
                { text: 'Blue After', isStatic: true },
                { text: 'Green After', isStatic: false, isPerTurnVolatile: true },
            ],
        },
        messages: [{ role: 'user', content: 'Hi' }],
        messageExamples: [],
        worldInfoExamples: { before: [], after: [] },
        extensionPrompts: {},
    }, { includeActivatedWorldInfo: false });

    expect(projected.worldInfoBefore).toBe('');
    expect(projected.worldInfoAfter).toBe('');
    expect(projected.worldInfoSplit).toBeNull();
});

test('tight context budget collapses in-place with original order across newChat, continuePrefill, and pinned examples without re-running macros', async () => {
    const { getLocalVariable, setLocalVariable } = await load('scripts/variables.js');
    const promptsWithCounter = structuredClone(basePrompts);
    promptsWithCounter.find(p => p.identifier === 'main').content = 'Main {{addvar::tight_budget_hits::1}}';
    promptsWithCounter.splice(4, 0, {
        identifier: 'dialogueExamples',
        name: 'Chat Examples',
        system_prompt: true,
        marker: true,
        role: 'system',
        content: '',
    });

    // Dynamic entry ordered BEFORE static entry verifies collapse preserves original insertion order.
    const inputs = {
        ...makeBaseInputs(),
        messages: [],
        worldInfoBefore: 'Green First\nBlue Second',
        worldInfoAfter: '',
        worldInfoSplit: {
            beforeEntries: [
                { text: 'Green First', isStatic: false, isPerTurnVolatile: true },
                { text: 'Blue Second', isStatic: true },
            ],
            afterEntries: [],
        },
    };
    const commonConfig = {
        source: 'chatgpt_subscription',
        prompts: promptsWithCounter,
        order: ['main', 'worldInfoBefore', 'charDescription', 'dialogueExamples', 'chatHistory', 'jailbreak'],
        // Long enough that newChat itself exceeds split overhead and requires complete mandatory accounting.
        newChatPrompt: '[Start of Chat - mandatory framing header] {{getvar::example_hits}}',
        examplePrompt: 'Example {{addvar::example_hits::1}}',
        wiFormat: '[WRAPPER-HEADER]\n{0}',
    };

    // 1. newChat + pinned dialogue example fit under unsplit budget; split must collapse BEFORE packing examples.
    const prevPinExamples = power_user.pin_examples;
    power_user.pin_examples = true;
    try {
        configurePromptAssembly(commonConfig);
        await assemble(['Blue Second']);
        const pinnedInputs = {
            ...inputs,
            worldInfoSplit: turn(['Green First', 'Blue Second']).worldInfoSplit,
            messageExamples: [[
                { role: 'user', content: 'Example user line long enough to exceed split framing overhead' },
                { role: 'assistant', content: 'Example assistant reply' },
            ]],
        };
        configurePromptAssembly({ ...commonConfig, splitWorldInfo: false });
        setLocalVariable('example_hits', '0');
        const [unsplitChat, , , unsplitAssembly] = await prepareTurn(pinnedInputs, true);
        const unsplitTokens = unsplitAssembly.sources.reduce((sum, src) => sum + src.tokens, 0) + 3;

        configurePromptAssembly({ ...commonConfig, splitWorldInfo: true });
        const [, , , splitAssembly] = await prepareTurn(pinnedInputs, true);
        const splitTokens = splitAssembly.sources.reduce((sum, src) => sum + src.tokens, 0) + 3;
        expect(splitTokens).toBeGreaterThan(unsplitTokens);

        setLocalVariable('tight_budget_hits', '0');
        configurePromptAssembly({
            ...commonConfig,
            splitWorldInfo: true,
            maxContext: unsplitTokens,
            maxTokens: 0,
        });
        setLocalVariable('example_hits', '0');
        const [tightChat, , , tightAssembly] = await prepareTurn(pinnedInputs);
        expect(String(getLocalVariable('example_hits'))).toBe('1');
        expect(tightAssembly.error).toBeNull();
        expect(tightChat).toEqual(unsplitChat);
        expect(tightChat[1]).toEqual({ role: 'system', content: '[WRAPPER-HEADER]\nGreen First\nBlue Second' });
        expect(tightChat.some(msg => msg.content.startsWith('Example user line'))).toBe(true);
        expect(String(getLocalVariable('tight_budget_hits'))).toBe('1');

        // Collapse promotes the stable delta. A later volatile entry must remain outside it.
        configurePromptAssembly(commonConfig);
        const next = await assemble(['Green First', 'Blue Second', { text: 'Timer', isPerTurnVolatile: true }]);
        expect(next[1]).toBe('[WRAPPER-HEADER]\nGreen First\nBlue Second');
        expect(next.at(-2)).toBe('[WRAPPER-HEADER]\nTimer');
    } finally {
        power_user.pin_examples = prevPinExamples;
    }

    // 2. continue_prefill fits under unsplit budget; split must collapse cleanly without dropping prefill or newChat.
    resetWorldInfoBaselines();
    const continueInputs = {
        ...inputs,
        type: 'continue',
        messages: [{ role: 'assistant', content: 'Partial reply to continue...' }],
    };
    configurePromptAssembly({ ...commonConfig, splitWorldInfo: false, continuePrefill: true });
    const [unsplitContinueChat, , , unsplitContinueAssembly] = await openai.prepareOpenAIMessages(structuredClone(continueInputs), true);
    const unsplitContinueTokens = unsplitContinueAssembly.sources.reduce((sum, src) => sum + src.tokens, 0) + 3;

    configurePromptAssembly({
        ...commonConfig,
        splitWorldInfo: true,
        continuePrefill: true,
        maxContext: unsplitContinueTokens,
        maxTokens: 0,
    });
    const [tightContinueChat, , , tightContinueAssembly] = await prepareTurn(structuredClone(continueInputs));
    expect(tightContinueAssembly.error).toBeNull();
    expect(tightContinueChat).toEqual(unsplitContinueChat);
    configurePromptAssembly(commonConfig);
    expect((await assemble(['Blue Second', 'Scene'])).at(-2)).toBe('[WRAPPER-HEADER]\nScene');

    // 3. Single preparePrompt per marker keeps legacy character-field macro evaluations identical to unsplit.
    const prevDescription = script.characters[script.characters.length - 1].description;
    script.characters[script.characters.length - 1].description = 'Desc {{addvar::desc_field_hits::1}}';
    try {
        setLocalVariable('desc_field_hits', '0');
        configurePromptAssembly({ ...commonConfig, splitWorldInfo: false });
        await openai.prepareOpenAIMessages({ ...inputs, charDescription: 'Desc {{addvar::desc_field_hits::1}}' }, true);
        const unsplitDescHits = String(getLocalVariable('desc_field_hits'));

        setLocalVariable('desc_field_hits', '0');
        configurePromptAssembly({ ...commonConfig, splitWorldInfo: true });
        await openai.prepareOpenAIMessages({ ...inputs, charDescription: 'Desc {{addvar::desc_field_hits::1}}' }, true);
        const splitDescHits = String(getLocalVariable('desc_field_hits'));
        expect(splitDescHits).toBe(unsplitDescHits);
    } finally {
        script.characters[script.characters.length - 1].description = prevDescription;
    }
});

test('mixed marker with macro wi_format stays intact, squash preserves cache boundary, and Prompt Manager order is preserved', async () => {
    // 1. Macro-bearing wi_format (including legacy <CHAR>) on a mixed marker stays intact and expands cleanly.
    configurePromptAssembly({
        source: 'chatgpt_subscription',
        splitWorldInfo: true,
        wiFormat: '[<CHAR>]\n{0}',
    });
    const [macroChat] = await openai.prepareOpenAIMessages(makeBaseInputs(), true);
    expect(macroChat.at(-3).content).toBe('[Alice]\nBlue Before\nGreen Before');

    // 2. squash_system_messages keeps relocated dynamic WI as a distinct boundary from Post-History.
    configurePromptAssembly({
        source: 'chatgpt_subscription',
        splitWorldInfo: true,
        squashSystemMessages: true,
    });
    const [squashedChat] = await openai.prepareOpenAIMessages(makeBaseInputs(), true);
    expect(squashedChat.slice(-3)).toEqual([
        { role: 'system', content: '[WI]\nGreen Before' },
        { role: 'system', content: '[WI]\nGreen After' },
        { role: 'system', content: 'Post-history rules.' },
    ]);

    // 3. Reversed Prompt Manager order (worldInfoAfter before worldInfoBefore) preserves dynamic suffix order.
    configurePromptAssembly({
        source: 'chatgpt_subscription',
        splitWorldInfo: true,
        order: ['main', 'worldInfoAfter', 'charDescription', 'worldInfoBefore', 'chatHistory', 'jailbreak'],
    });
    const [reversedChat] = await openai.prepareOpenAIMessages(makeBaseInputs(), true);
    expect(reversedChat.slice(-3)).toEqual([
        { role: 'system', content: '[WI]\nGreen After' },
        { role: 'system', content: '[WI]\nGreen Before' },
        { role: 'system', content: 'Post-history rules.' },
    ]);
});

test('chatgpt_subscription_split_world_info checkbox syncs across PanelRuntime child parking and input', () => {
    const form = window.document.getElementById('chatgpt_subscription_form');
    expect(form).not.toBeNull();

    // Simulate PanelRuntime parking children into a detached DocumentFragment while setting changes.
    const parked = window.document.createDocumentFragment();
    while (form.firstChild) {
        parked.appendChild(form.firstChild);
    }
    expect(window.document.getElementById('chatgpt_subscription_split_world_info')).toBeNull();

    openai.oai_settings.chatgpt_subscription_split_world_info = false;

    // Restore parked children and dispatch tt:subtree-restored just like api-connections-subtree-gates.js.
    form.appendChild(parked);
    form.dispatchEvent(new window.CustomEvent('tt:subtree-restored'));

    const checkbox = /** @type {HTMLInputElement | null} */ (
        window.document.getElementById('chatgpt_subscription_split_world_info')
    );
    expect(checkbox).not.toBeNull();
    expect(checkbox.checked).toBe(false);

    checkbox.checked = true;
    window.jQuery(checkbox).trigger('input');
    expect(openai.oai_settings.chatgpt_subscription_split_world_info).toBe(true);
});
