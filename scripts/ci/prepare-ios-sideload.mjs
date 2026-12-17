#!/usr/bin/env node

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const UPSTREAM_BUNDLE_ID = 'com.tauritavern.client';
const PROJECT_BUNDLE_ID = 'org.tauritavernsiwc.client';
const EXPECTED_MIN_IOS_VERSION = '15.0';
const RESTRICTED_ENTITLEMENT_KEY = 'com.apple.developer.kernel.increased-memory-limit';
const BUNDLE_ID_PATTERN = /^[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*){2,}$/;
const PLIST_HEADER = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">`;

export function validateSideloadBundleId(rawBundleId) {
    const bundleId = String(rawBundleId ?? '').trim();
    if (!bundleId) {
        throw new Error('Missing required --bundle-id value.');
    }
    if (bundleId.length > 155) {
        throw new Error(`Bundle identifier exceeds maximum length (155): ${bundleId}`);
    }
    if (!BUNDLE_ID_PATTERN.test(bundleId)) {
        throw new Error(
            `Invalid iOS bundle identifier '${bundleId}'. Expected lowercase reverse-DNS with at least 3 segments (e.g. org.example.tauritavernsiwc).`,
        );
    }
    if (bundleId === UPSTREAM_BUNDLE_ID) {
        throw new Error(
            `Refusing to use upstream bundle identifier '${UPSTREAM_BUNDLE_ID}' for free Apple ID sideload builds. Choose a unique reverse-DNS identifier.`,
        );
    }
    return bundleId;
}

function replaceExactAll(content, target, replacement, minMatches, label) {
    const parts = content.split(target);
    const matches = parts.length - 1;
    if (matches < minMatches) {
        throw new Error(
            `Expected at least ${minMatches} occurrence(s) of ${label}, found ${matches}.`,
        );
    }
    return {
        content: parts.join(replacement),
        matches,
    };
}

function isValidXml10CodePoint(cp) {
    return (
        cp === 0x09
        || cp === 0x0a
        || cp === 0x0d
        || (cp >= 0x20 && cp <= 0xd7ff)
        || (cp >= 0xe000 && cp <= 0xfffd)
        || (cp >= 0x10000 && cp <= 0x10ffff)
    );
}

function assertValidXml10Chars(text, stageLabel) {
    for (let i = 0; i < text.length; i += 1) {
        const cp = text.codePointAt(i);
        if (!isValidXml10CodePoint(cp)) {
            throw new Error(
                `Malformed entitlements XML plist (${stageLabel}): illegal XML 1.0 character U+${cp.toString(16).toUpperCase()} at offset ${i}.`,
            );
        }
        if (cp > 0xffff) {
            i += 1;
        }
    }
}

function decodeXmlEntities(rawText, stageLabel) {
    return rawText.replace(/&([^;\s]+);|&/g, (match, entity) => {
        if (!entity) {
            throw new Error(`Malformed entitlements XML plist (${stageLabel}): unescaped '&' in text.`);
        }
        switch (entity) {
            case 'amp':
                return '&';
            case 'lt':
                return '<';
            case 'gt':
                return '>';
            case 'quot':
                return '"';
            case 'apos':
                return "'";
            default: {
                let cp = -1;
                if (/^#\d+$/.test(entity)) {
                    cp = Number.parseInt(entity.slice(1), 10);
                } else if (/^#x[0-9a-fA-F]+$/.test(entity)) {
                    cp = Number.parseInt(entity.slice(2), 16);
                } else {
                    throw new Error(
                        `Malformed entitlements XML plist (${stageLabel}): invalid XML entity '${match}'.`,
                    );
                }
                if (!Number.isSafeInteger(cp) || !isValidXml10CodePoint(cp)) {
                    throw new Error(
                        `Malformed entitlements XML plist (${stageLabel}): illegal XML 1.0 character reference '${match}'.`,
                    );
                }
                return String.fromCodePoint(cp);
            }
        }
    });
}

function encodeXmlText(text) {
    return text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/\r/g, '&#13;');
}

export function parseEntitlementsPlist(raw, stageLabel = 'input') {
    const withoutBom = raw.startsWith('\uFEFF') ? raw.slice(1) : raw;
    assertValidXml10Chars(withoutBom, stageLabel);
    // XML 1.0 §2.11 end-of-line handling: normalize raw CRLF and CR to LF before parsing;
    // explicit &#13; / &#xD; character references still decode to CR afterward.
    const src = withoutBom.replace(/\r\n?/g, '\n');
    let pos = 0;

    function fail(message) {
        throw new Error(`Malformed entitlements XML plist (${stageLabel}): ${message} (offset ${pos}).`);
    }

    function skipWsAndComments() {
        while (pos < src.length) {
            const ws = src.slice(pos).match(/^[\t\r\n ]+/);
            if (ws) {
                pos += ws[0].length;
                continue;
            }
            if (src.startsWith('<!--', pos)) {
                const end = src.indexOf('-->', pos + 4);
                if (end < 0) {
                    fail('unclosed XML comment');
                }
                const body = src.slice(pos + 4, end);
                if (body.includes('--') || body.endsWith('-')) {
                    fail('illegal "--" inside XML comment');
                }
                pos = end + 3;
                continue;
            }
            break;
        }
    }

    function readTag() {
        skipWsAndComments();
        if (src[pos] !== '<') {
            fail('expected XML tag');
        }
        if (src.startsWith('</', pos)) {
            const m = src.slice(pos).match(/^<\/([a-zA-Z_][\w.-]*)[\t\r\n ]*>/);
            if (!m) {
                fail('malformed closing tag');
            }
            pos += m[0].length;
            return { kind: 'close', name: m[1] };
        }
        const m = src.slice(pos).match(
            /^<([a-zA-Z_][\w.-]*)((?:[\t\r\n ]+[a-zA-Z_][\w.:-]*(?:="[^<"]*"|='[^<']*'))*)[\t\r\n ]*(\/?)>/,
        );
        if (!m) {
            fail('malformed opening tag');
        }
        pos += m[0].length;
        if (m[2]) {
            const seenAttrs = new Set();
            const attrPattern = /[\t\r\n ]+([a-zA-Z_][\w.:-]*)=(?:"([^<"]*)"|'([^<']*)')/g;
            for (const attrMatch of m[2].matchAll(attrPattern)) {
                const attrName = attrMatch[1];
                if (seenAttrs.has(attrName)) {
                    fail(`duplicate attribute '${attrName}' on <${m[1]}>`);
                }
                seenAttrs.add(attrName);
                const rawAttrVal = attrMatch[2] ?? attrMatch[3] ?? '';
                decodeXmlEntities(rawAttrVal, stageLabel);
            }
        }
        return {
            kind: m[3] === '/' ? 'self' : 'open',
            name: m[1],
            attrs: m[2],
        };
    }

    function readLeafText(tagName) {
        const endTag = `</${tagName}>`;
        const ltIdx = src.indexOf('<', pos);
        if (ltIdx < 0) {
            fail(`unclosed <${tagName}> element`);
        }
        if (!src.startsWith(endTag, ltIdx)) {
            fail(`expected ${endTag} to close <${tagName}>`);
        }
        const rawText = src.slice(pos, ltIdx);
        if (rawText.includes(']]>')) {
            fail(`illegal ']]>' sequence in <${tagName}> text`);
        }
        pos = ltIdx + endTag.length;
        return decodeXmlEntities(rawText, stageLabel);
    }

    function parseValue(openingTag) {
        const tag = openingTag ?? readTag();
        if (tag.kind === 'close') {
            fail(`unexpected closing tag </${tag.name}>`);
        }
        if (tag.attrs && tag.attrs.trim().length > 0) {
            fail(`unexpected attributes on <${tag.name}>`);
        }

        switch (tag.name) {
            case 'true':
            case 'false':
                if (tag.kind !== 'self') {
                    fail(`<${tag.name}> must be self-closing`);
                }
                return { type: 'boolean', value: tag.name === 'true' };

            case 'string':
                if (tag.kind === 'self') {
                    return { type: 'string', value: '' };
                }
                return { type: 'string', value: readLeafText('string') };

            case 'integer': {
                if (tag.kind === 'self') {
                    fail('<integer/> cannot be empty');
                }
                const text = readLeafText('integer').trim();
                if (!/^[+-]?\d+$/.test(text)) {
                    fail(`invalid <integer> value '${text}'`);
                }
                return { type: 'integer', value: text };
            }

            case 'real': {
                if (tag.kind === 'self') {
                    fail('<real/> cannot be empty');
                }
                const text = readLeafText('real').trim();
                if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(text)) {
                    fail(`invalid <real> value '${text}'`);
                }
                return { type: 'real', value: text };
            }

            case 'data': {
                if (tag.kind === 'self') {
                    return { type: 'data', value: '' };
                }
                const text = readLeafText('data').trim();
                if (text.length > 0 && !/^[A-Za-z0-9+/=\s]+$/.test(text)) {
                    fail('invalid base64 in <data>');
                }
                return { type: 'data', value: text };
            }

            case 'date': {
                if (tag.kind === 'self') {
                    fail('<date/> cannot be empty');
                }
                const text = readLeafText('date').trim();
                if (!text) {
                    fail('<date> cannot be empty');
                }
                return { type: 'date', value: text };
            }

            case 'array': {
                if (tag.kind === 'self') {
                    return { type: 'array', items: [] };
                }
                const items = [];
                while (true) {
                    const next = readTag();
                    if (next.kind === 'close') {
                        if (next.name !== 'array') {
                            fail(`expected </array>, got </${next.name}>`);
                        }
                        break;
                    }
                    items.push(parseValue(next));
                }
                return { type: 'array', items };
            }

            case 'dict': {
                if (tag.kind === 'self') {
                    return { type: 'dict', entries: [] };
                }
                const entries = [];
                const seenKeys = new Set();
                while (true) {
                    const next = readTag();
                    if (next.kind === 'close') {
                        if (next.name !== 'dict') {
                            fail(`expected </dict>, got </${next.name}>`);
                        }
                        break;
                    }
                    if (next.name !== 'key' || next.kind !== 'open' || next.attrs.trim().length > 0) {
                        fail(`expected <key> inside <dict>, got <${next.name}>`);
                    }
                    const key = readLeafText('key');
                    if (seenKeys.has(key)) {
                        fail(`duplicate <key> '${key}' in <dict>`);
                    }
                    seenKeys.add(key);
                    const value = parseValue();
                    entries.push({ key, value });
                }
                return { type: 'dict', entries };
            }

            default:
                fail(`unsupported plist element <${tag.name}>`);
        }
    }

    skipWsAndComments();
    const xmlDecl = src.slice(pos).match(/^<\?xml[\t\r\n ]+[^?]*\?>/);
    if (!xmlDecl) {
        fail('missing <?xml ...?> declaration');
    }
    pos += xmlDecl[0].length;

    skipWsAndComments();
    if (src.startsWith('<!DOCTYPE', pos)) {
        const doctype = src.slice(pos).match(/^<!DOCTYPE[\t\r\n ]+plist[^>]*>/);
        if (!doctype) {
            fail('malformed <!DOCTYPE plist ...> declaration');
        }
        pos += doctype[0].length;
    }

    const plistOpen = readTag();
    if (plistOpen.kind !== 'open' || plistOpen.name !== 'plist') {
        fail('expected <plist> root element');
    }

    const rootValue = parseValue();
    if (rootValue.type !== 'dict') {
        fail(`expected root <dict> in entitlements plist, got <${rootValue.type}>`);
    }

    const plistClose = readTag();
    if (plistClose.kind !== 'close' || plistClose.name !== 'plist') {
        fail(`expected </plist>, got <${plistClose.name}>`);
    }

    skipWsAndComments();
    if (pos !== src.length) {
        fail('unexpected trailing content after </plist>');
    }

    return rootValue;
}

function serializePlistValue(node, indent = '') {
    switch (node.type) {
        case 'boolean':
            return `${indent}<${node.value ? 'true' : 'false'}/>`;
        case 'string':
            return `${indent}<string>${encodeXmlText(node.value)}</string>`;
        case 'integer':
            return `${indent}<integer>${node.value}</integer>`;
        case 'real':
            return `${indent}<real>${node.value}</real>`;
        case 'data':
            return `${indent}<data>${encodeXmlText(node.value)}</data>`;
        case 'date':
            return `${indent}<date>${encodeXmlText(node.value)}</date>`;
        case 'array': {
            if (node.items.length === 0) {
                return `${indent}<array/>`;
            }
            const inner = node.items
                .map((item) => serializePlistValue(item, `${indent}\t`))
                .join('\n');
            return `${indent}<array>\n${inner}\n${indent}</array>`;
        }
        case 'dict': {
            if (node.entries.length === 0) {
                return `${indent}<dict/>`;
            }
            const inner = node.entries
                .map(
                    ({ key, value }) =>
                        `${indent}\t<key>${encodeXmlText(key)}</key>\n${serializePlistValue(value, `${indent}\t`)}`,
                )
                .join('\n');
            return `${indent}<dict>\n${inner}\n${indent}</dict>`;
        }
        default:
            throw new Error(`Unsupported plist AST node type: ${node.type}`);
    }
}

function stripIncreasedMemoryEntitlement(entitlementsRaw) {
    const rootDict = parseEntitlementsPlist(entitlementsRaw, 'input');
    const matching = rootDict.entries.filter((entry) => entry.key === RESTRICTED_ENTITLEMENT_KEY);
    if (matching.length !== 1 || matching[0].value.type !== 'boolean') {
        throw new Error(
            `Expected exactly 1 '${RESTRICTED_ENTITLEMENT_KEY}' boolean entry in tauritavern_iOS.entitlements, found ${matching.length}.`,
        );
    }

    const nextRoot = {
        type: 'dict',
        entries: rootDict.entries.filter((entry) => entry.key !== RESTRICTED_ENTITLEMENT_KEY),
    };
    const serialized = `${PLIST_HEADER}\n${serializePlistValue(nextRoot)}\n</plist>\n`;
    const reparsed = parseEntitlementsPlist(serialized, 'output');
    if (reparsed.entries.some((entry) => entry.key === RESTRICTED_ENTITLEMENT_KEY)) {
        throw new Error(
            `Failed to remove '${RESTRICTED_ENTITLEMENT_KEY}' cleanly from tauritavern_iOS.entitlements.`,
        );
    }
    if (!isDeepStrictEqual(reparsed, nextRoot)) {
        throw new Error(
            'Serialized entitlements plist did not preserve remaining entries identically after round-trip parse.',
        );
    }
    return serialized;
}

export function prepareIosSideload({ repoRoot, bundleId }) {
    const validatedBundleId = validateSideloadBundleId(bundleId);

    const tauriConfPath = path.join(
        repoRoot,
        'src-tauri',
        'crates',
        'tauritavern',
        'tauri.conf.json',
    );
    const pbxprojPath = path.join(
        repoRoot,
        'src-tauri',
        'crates',
        'tauritavern',
        'gen',
        'apple',
        'tauritavern.xcodeproj',
        'project.pbxproj',
    );
    const entitlementsPath = path.join(
        repoRoot,
        'src-tauri',
        'crates',
        'tauritavern',
        'gen',
        'apple',
        'tauritavern_iOS',
        'tauritavern_iOS.entitlements',
    );

    // Phase 1: Read and validate ALL inputs in memory before writing any file.
    const tauriConfRaw = fs.readFileSync(tauriConfPath, 'utf8');
    const tauriConf = JSON.parse(tauriConfRaw);
    const minSystemVersion = tauriConf?.bundle?.iOS?.minimumSystemVersion;
    if (minSystemVersion !== EXPECTED_MIN_IOS_VERSION) {
        throw new Error(
            `Unexpected bundle.iOS.minimumSystemVersion '${minSystemVersion}' in tauri.conf.json (expected '${EXPECTED_MIN_IOS_VERSION}').`,
        );
    }
    if (tauriConf.identifier !== PROJECT_BUNDLE_ID) {
        throw new Error(
            `Unexpected tauri.conf.json identifier '${tauriConf.identifier}' (expected '${PROJECT_BUNDLE_ID}').`,
        );
    }
    tauriConf.identifier = validatedBundleId;
    delete tauriConf.bundle.iOS.developmentTeam;
    const nextTauriConf = `${JSON.stringify(tauriConf, null, 2)}\n`;

    let nextPbxproj = fs.readFileSync(pbxprojPath, 'utf8');
    if (!nextPbxproj.includes(`IPHONEOS_DEPLOYMENT_TARGET = ${EXPECTED_MIN_IOS_VERSION};`)) {
        throw new Error(
            `Expected IPHONEOS_DEPLOYMENT_TARGET = ${EXPECTED_MIN_IOS_VERSION}; in project.pbxproj.`,
        );
    }
    const bundleReplace = replaceExactAll(
        nextPbxproj,
        `PRODUCT_BUNDLE_IDENTIFIER = ${PROJECT_BUNDLE_ID};`,
        `PRODUCT_BUNDLE_IDENTIFIER = ${validatedBundleId};`,
        2,
        `PRODUCT_BUNDLE_IDENTIFIER = ${PROJECT_BUNDLE_ID};`,
    );
    nextPbxproj = bundleReplace.content;

    if (/DEVELOPMENT_TEAM\s*=\s*(?!"";)[^;\s]+;/.test(nextPbxproj)) {
        throw new Error('Use a project without a signing team for unsigned builds.');
    }

    const identityReplace = replaceExactAll(
        nextPbxproj,
        'CODE_SIGN_IDENTITY = "iPhone Developer";',
        'CODE_SIGN_IDENTITY = "";',
        2,
        'CODE_SIGN_IDENTITY = "iPhone Developer";',
    );
    nextPbxproj = identityReplace.content;

    const entitlementsBytes = fs.readFileSync(entitlementsPath);
    let entitlementsRaw;
    try {
        entitlementsRaw = new TextDecoder('utf-8', { fatal: true }).decode(entitlementsBytes);
    } catch {
        throw new Error(
            'Malformed entitlements XML plist (input): file is not valid UTF-8.',
        );
    }
    const nextEntitlements = stripIncreasedMemoryEntitlement(entitlementsRaw);

    // Phase 2: Commit all validated outputs only after every check passed.
    fs.writeFileSync(tauriConfPath, nextTauriConf, 'utf8');
    fs.writeFileSync(pbxprojPath, nextPbxproj, 'utf8');
    fs.writeFileSync(entitlementsPath, nextEntitlements, 'utf8');

    return {
        bundleId: validatedBundleId,
        updatedBundleIdCount: bundleReplace.matches,
        clearedCodeSignIdentityCount: identityReplace.matches,
        strippedEntitlements: [RESTRICTED_ENTITLEMENT_KEY],
    };
}

function parseCliArgs(argv) {
    let bundleId = '';
    let repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--bundle-id') {
            bundleId = argv[i + 1] ?? '';
            i += 1;
        } else if (arg === '--repo-root') {
            repoRoot = path.resolve(argv[i + 1] ?? '');
            i += 1;
        } else if (arg === '--help' || arg === '-h') {
            console.log(
                'Usage: node scripts/ci/prepare-ios-sideload.mjs --bundle-id <reverse-dns> [--repo-root <dir>]',
            );
            process.exit(0);
        } else {
            throw new Error(`Unknown argument: ${arg}`);
        }
    }

    return { bundleId, repoRoot };
}

const isDirectExecution = process.argv[1]
    && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
    try {
        const options = parseCliArgs(process.argv.slice(2));
        const result = prepareIosSideload(options);
        console.log(
            `[ios-sideload-prep] bundle_id=${result.bundleId} pbxproj_bundle_ids=${result.updatedBundleIdCount} cleared_identities=${result.clearedCodeSignIdentityCount} stripped=${result.strippedEntitlements.join(',')}`,
        );
    } catch (error) {
        console.error(
            `[ios-sideload-prep] failed: ${error instanceof Error ? error.message : String(error)}`,
        );
        process.exit(1);
    }
}
