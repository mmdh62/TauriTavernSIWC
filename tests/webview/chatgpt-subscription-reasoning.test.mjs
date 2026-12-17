import { expect, test } from '@rstest/core';
import { createFrontend } from '../helpers/frontend.mjs';

test('subscription exposes the shared effort selector and forwards minimum while auto omits it', async () => {
    const { window, load, startHost } = await createFrontend();
    await startHost();
    await load('script.js');
    const openai = await load('scripts/openai.js');
    const { macros } = await load('scripts/macros/macro-system.js');
    openai.initOpenAI();
    const $ = window.jQuery;
    $('#chat_completion_source').val('chatgpt_subscription').trigger('change');
    expect($('#openai_reasoning_effort_block').css('display')).not.toBe('none');

    const ajax = $.ajax;
    $.ajax = options => options.url?.startsWith('/api/tokenizers/openai/count-batch')
        ? Promise.resolve({ token_counts: JSON.parse(options.data).map(() => 1) })
        : ajax(options);
    for (const effort of ['min', 'high', 'auto']) {
        $('#openai_reasoning_effort').val(effort).trigger('input');
        const { chatCompletionPayload } = await openai.assembleOpenAIChatCompletionPrompt({
            settings: openai.oai_settings, model: 'gpt-6.1-terra', macroContext: macros.captureContext(), agentMode: false,
            promptInputs: { messages: [], messageExamples: [], extensionPrompts: {} },
        });
        expect(chatCompletionPayload.reasoning_effort).toBe(effort === 'auto' ? undefined : effort);
    }
});
