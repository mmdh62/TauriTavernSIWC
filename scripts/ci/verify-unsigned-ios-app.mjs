#!/usr/bin/env node

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const POLICY_MARKER_PREFIX = Buffer.from('TAURITAVERN_COMPILED_IOS_POLICY_PROFILE=');

const MACHO_UNAMBIGUOUS_MAGICS = new Set([
    0xfeedface, // MH_MAGIC (32-bit BE)
    0xcefaedfe, // MH_CIGAM (32-bit LE)
    0xfeedfacf, // MH_MAGIC_64 (64-bit BE)
    0xcffaedfe, // MH_CIGAM_64 (64-bit LE)
    0xcafebabf, // FAT_MAGIC_64 (BE)
    0xbfbafeca, // FAT_CIGAM_64 (LE)
]);

const FAT32_MAGICS = new Set([
    0xcafebabe, // FAT_MAGIC (32-bit BE)
    0xbebafeca, // FAT_CIGAM (32-bit LE)
]);

export function classifyMachOFile(filePath) {
    const fd = fs.openSync(filePath, 'r');
    try {
        const stat = fs.fstatSync(fd);
        const fileSize = stat.size;
        const header = Buffer.alloc(8);
        const bytesRead = fs.readSync(fd, header, 0, 8, 0);
        if (bytesRead < 4) {
            return false;
        }

        const magic = header.readUInt32BE(0);
        if (MACHO_UNAMBIGUOUS_MAGICS.has(magic)) {
            return true;
        }
        if (!FAT32_MAGICS.has(magic)) {
            return false;
        }

        if (bytesRead < 8) {
            throw new Error(
                `Malformed truncated Fat Mach-O header (${bytesRead} bytes): ${filePath}`,
            );
        }

        const isBigEndian = magic === 0xcafebabe;
        const readU32 = (buf, offset) =>
            (isBigEndian ? buf.readUInt32BE(offset) : buf.readUInt32LE(offset));

        const nfatArch = readU32(header, 4);
        const tableBytes = nfatArch * 20;
        const headerEnd = 8 + tableBytes;
        if (nfatArch < 1 || !Number.isSafeInteger(headerEnd) || headerEnd > fileSize) {
            throw new Error(
                `Ambiguous or malformed Fat Mach-O container (nfat_arch=${nfatArch}, size=${fileSize}): ${filePath}`,
            );
        }

        const tableBuf = Buffer.alloc(tableBytes);
        let readTotal = 0;
        while (readTotal < tableBytes) {
            const n = fs.readSync(fd, tableBuf, readTotal, tableBytes - readTotal, 8 + readTotal);
            if (n <= 0) {
                throw new Error(`Unexpected EOF reading Fat Mach-O arch table: ${filePath}`);
            }
            readTotal += n;
        }

        for (let i = 0; i < nfatArch; i += 1) {
            const base = i * 20;
            const sliceOffset = readU32(tableBuf, base + 8);
            const sliceSize = readU32(tableBuf, base + 12);
            const sliceAlign = readU32(tableBuf, base + 16);
            if (
                sliceAlign > 31
                || sliceOffset < headerEnd
                || sliceSize < 1
                || sliceOffset + sliceSize > fileSize
            ) {
                throw new Error(
                    `Invalid Fat Mach-O slice #${i} (offset=${sliceOffset}, size=${sliceSize}, align=${sliceAlign}, fileSize=${fileSize}): ${filePath}`,
                );
            }
        }

        return true;
    } finally {
        fs.closeSync(fd);
    }
}

export function extractCompiledIosPolicy(mainBinPath, expectedPolicy = 'full') {
    const buf = fs.readFileSync(mainBinPath);
    const matches = [];
    let pos = 0;

    while (true) {
        const idx = buf.indexOf(POLICY_MARKER_PREFIX, pos);
        if (idx < 0) {
            break;
        }
        const start = idx + POLICY_MARKER_PREFIX.length;
        const nul = buf.indexOf(0, start);
        if (nul < 0) {
            throw new Error(
                `Unterminated TAURITAVERN_COMPILED_IOS_POLICY_PROFILE marker in ${mainBinPath}`,
            );
        }
        matches.push(buf.subarray(start, nul).toString('utf8'));
        pos = nul + 1;
    }

    if (matches.length !== 1) {
        throw new Error(
            `Expected exactly 1 compiled policy marker, found ${matches.length}: ${JSON.stringify(matches)}`,
        );
    }
    if (matches[0] !== expectedPolicy) {
        throw new Error(
            `Expected compiled policy ${JSON.stringify(expectedPolicy)}, got ${JSON.stringify(matches[0])}`,
        );
    }
    return matches[0];
}

function defaultInspectMachO(filePath) {
    return execFileSync('otool', ['-arch', 'all', '-l', filePath], {
        encoding: 'utf8',
        maxBuffer: 128 * 1024 * 1024,
    });
}

export function verifyUnsignedIosApp({
    appDir,
    mainBin,
    expectedPolicy = 'full',
    inspectMachO = defaultInspectMachO,
}) {
    if (!appDir || !mainBin) {
        throw new Error('Both --app-dir and --main-bin are required.');
    }

    const realAppDir = fs.realpathSync(appDir);
    const realMainBin = fs.realpathSync(mainBin);
    const appDirPrefix = realAppDir.endsWith(path.sep) ? realAppDir : `${realAppDir}${path.sep}`;
    if (!realMainBin.startsWith(appDirPrefix)) {
        throw new Error(`Main binary ${realMainBin} is outside app bundle ${realAppDir}`);
    }

    const compiledPolicy = extractCompiledIosPolicy(realMainBin, expectedPolicy);

    let machoCount = 0;
    let mainBinVerified = false;

    function walk(dirPath) {
        const entries = fs.readdirSync(dirPath, { withFileTypes: true });
        for (const entry of entries) {
            const fullPath = path.join(dirPath, entry.name);
            if (entry.name === 'embedded.mobileprovision') {
                throw new Error(
                    `Unsigned IPA must not contain embedded.mobileprovision: ${fullPath}`,
                );
            }
            if (entry.name === '_CodeSignature') {
                throw new Error(
                    `Unsigned IPA must not contain _CodeSignature: ${fullPath}`,
                );
            }

            if (entry.isSymbolicLink()) {
                const resolvedTarget = fs.realpathSync(fullPath);
                if (resolvedTarget !== realAppDir && !resolvedTarget.startsWith(appDirPrefix)) {
                    throw new Error(
                        `App bundle contains symlink pointing outside bundle: ${fullPath} -> ${resolvedTarget}`,
                    );
                }
                continue;
            }

            if (entry.isDirectory()) {
                walk(fullPath);
                continue;
            }

            if (!entry.isFile()) {
                throw new Error(`Unexpected non-regular filesystem entry in app bundle: ${fullPath}`);
            }

            if (!classifyMachOFile(fullPath)) {
                continue;
            }

            machoCount += 1;
            const otoolOut = inspectMachO(fullPath);
            if (typeof otoolOut !== 'string' || !/^\s*Load command\s+\d+/m.test(otoolOut)) {
                throw new Error(
                    `otool -arch all -l returned unexpected or empty load-command output for ${fullPath}`,
                );
            }
            if (/^\s*cmd\s+LC_CODE_SIGNATURE\b/m.test(otoolOut)) {
                throw new Error(
                    `Mach-O binary contains LC_CODE_SIGNATURE (must be unsigned across all slices): ${fullPath}`,
                );
            }
            if (fs.realpathSync(fullPath) === realMainBin) {
                mainBinVerified = true;
            }
        }
    }

    walk(realAppDir);

    if (machoCount < 1) {
        throw new Error(`Expected at least 1 Mach-O binary in ${realAppDir}, found 0.`);
    }
    if (!mainBinVerified) {
        throw new Error(
            `Main executable was not recognized and verified as an unsigned Mach-O binary: ${realMainBin}`,
        );
    }

    return {
        compiledPolicy,
        machoCount,
    };
}

function parseCliArgs(argv) {
    let appDir = '';
    let mainBin = '';
    let expectedPolicy = 'full';

    for (let i = 0; i < argv.length; i += 1) {
        const arg = argv[i];
        if (arg === '--app-dir') {
            appDir = argv[i + 1] ?? '';
            i += 1;
        } else if (arg === '--main-bin') {
            mainBin = argv[i + 1] ?? '';
            i += 1;
        } else if (arg === '--expected-policy') {
            expectedPolicy = argv[i + 1] ?? '';
            i += 1;
        } else if (arg === '--help' || arg === '-h') {
            console.log(
                'Usage: node scripts/ci/verify-unsigned-ios-app.mjs --app-dir <Payload/App.app> --main-bin <path> [--expected-policy full]',
            );
            process.exit(0);
        } else {
            throw new Error(`Unknown argument: ${arg}`);
        }
    }

    return { appDir, mainBin, expectedPolicy };
}

const isDirectExecution = process.argv[1]
    && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
    try {
        const options = parseCliArgs(process.argv.slice(2));
        const result = verifyUnsignedIosApp(options);
        process.stdout.write(`${JSON.stringify(result)}\n`);
    } catch (error) {
        console.error(
            `[verify-unsigned-ios-app] failed: ${error instanceof Error ? error.message : String(error)}`,
        );
        process.exit(1);
    }
}
