import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
    parseEntitlementsPlist,
    prepareIosSideload,
    validateSideloadBundleId,
} from '../scripts/ci/prepare-ios-sideload.mjs';
import {
    classifyMachOFile,
    extractCompiledIosPolicy,
    verifyUnsignedIosApp,
} from '../scripts/ci/verify-unsigned-ios-app.mjs';

const REPO_ROOT = path.resolve(import.meta.dirname, '..');

function stageAppleConfigFixture(t) {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-ios-sideload-'));
    t.after(() => fs.rmSync(tempRoot, { recursive: true, force: true }));

    const files = [
        'src-tauri/crates/tauritavern/tauri.conf.json',
        'src-tauri/crates/tauritavern/gen/apple/tauritavern.xcodeproj/project.pbxproj',
        'src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements',
    ];

    for (const rel of files) {
        const src = path.join(REPO_ROOT, rel);
        const dst = path.join(tempRoot, rel);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.copyFileSync(src, dst);
    }

    return tempRoot;
}

test('validateSideloadBundleId rejects upstream ID and malformed reverse-DNS values', () => {
    for (const invalid of [
        '',
        '   ',
        'com.tauritavern.client',
        'com.onlytwo',
        'Com.UpperCase.App',
        'com.tauritavernsiwc.bad_underscore',
        'com.tauritavernsiwc.-leading-dash',
        `com.${'a'.repeat(160)}.app`,
    ]) {
        assert.throws(() => validateSideloadBundleId(invalid), { message: /.+/ });
    }

    assert.equal(
        validateSideloadBundleId('  org.example.tauritavernsiwc  '),
        'org.example.tauritavernsiwc',
    );
});

test('prepareIosSideload aligns bundle ID, checks the signing team, clears identity, and strips restricted entitlement', (t) => {
    const tempRoot = stageAppleConfigFixture(t);
    const targetBundleId = 'org.example.tauritavernsiwc';

    const result = prepareIosSideload({
        repoRoot: tempRoot,
        bundleId: targetBundleId,
    });

    assert.equal(result.bundleId, targetBundleId);
    assert.equal(result.updatedBundleIdCount, 2);
    assert.equal(result.clearedCodeSignIdentityCount, 2);
    assert.deepEqual(result.strippedEntitlements, [
        'com.apple.developer.kernel.increased-memory-limit',
    ]);

    const tauriConf = JSON.parse(
        fs.readFileSync(
            path.join(tempRoot, 'src-tauri/crates/tauritavern/tauri.conf.json'),
            'utf8',
        ),
    );
    assert.equal(tauriConf.identifier, targetBundleId);
    assert.equal(tauriConf.bundle.iOS.minimumSystemVersion, '15.0');
    assert.equal('developmentTeam' in tauriConf.bundle.iOS, false);

    const pbxproj = fs.readFileSync(
        path.join(
            tempRoot,
            'src-tauri/crates/tauritavern/gen/apple/tauritavern.xcodeproj/project.pbxproj',
        ),
        'utf8',
    );
    assert.equal(pbxproj.includes('com.tauritavern.client'), false);
    assert.equal(pbxproj.includes('DEVELOPMENT_TEAM = "";'), true);
    assert.equal(pbxproj.includes('CODE_SIGN_IDENTITY = "iPhone Developer";'), false);
    assert.equal(pbxproj.includes(`PRODUCT_BUNDLE_IDENTIFIER = ${targetBundleId};`), true);
    assert.equal(pbxproj.includes('IPHONEOS_DEPLOYMENT_TARGET = 15.0;'), true);

    const entitlements = fs.readFileSync(
        path.join(
            tempRoot,
            'src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements',
        ),
        'utf8',
    );
    assert.equal(entitlements.includes('increased-memory-limit'), false);
    assert.equal(entitlements.includes('<dict/>'), true);
});

test('prepareIosSideload leaves all files untouched when entitlements validation fails', (t) => {
    const tempRoot = stageAppleConfigFixture(t);
    const tauriConfPath = path.join(tempRoot, 'src-tauri/crates/tauritavern/tauri.conf.json');
    const pbxprojPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern.xcodeproj/project.pbxproj',
    );
    const entitlementsPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements',
    );

    const originalTauriConf = fs.readFileSync(tauriConfPath, 'utf8');
    const originalPbxproj = fs.readFileSync(pbxprojPath, 'utf8');
    fs.writeFileSync(
        entitlementsPath,
        `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
`,
        'utf8',
    );

    assert.throws(
        () =>
            prepareIosSideload({
                repoRoot: tempRoot,
                bundleId: 'org.example.tauritavernsiwc',
            }),
        /increased-memory-limit/,
    );

    // Atomic validate-before-write: earlier files must remain completely unmodified on failure.
    assert.equal(fs.readFileSync(tauriConfPath, 'utf8'), originalTauriConf);
    assert.equal(fs.readFileSync(pbxprojPath, 'utf8'), originalPbxproj);
});

test('prepareIosSideload removes only increased-memory-limit and preserves other entitlement keys', (t) => {
    const tempRoot = stageAppleConfigFixture(t);
    const entitlementsPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements',
    );
    fs.writeFileSync(
        entitlementsPath,
        `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.developer.kernel.increased-memory-limit</key>
    <true/>
    <key>com.example.kept-entitlement</key>
    <true/>
</dict>
</plist>
`,
        'utf8',
    );

    prepareIosSideload({
        repoRoot: tempRoot,
        bundleId: 'org.example.tauritavernsiwc',
    });

    const updated = fs.readFileSync(entitlementsPath, 'utf8');
    assert.equal(updated.includes('increased-memory-limit'), false);
    assert.equal(updated.includes('<key>com.example.kept-entitlement</key>'), true);
});

test('prepareIosSideload rejects malformed unclosed entitlements plist before writing any file', (t) => {
    const tempRoot = stageAppleConfigFixture(t);
    const tauriConfPath = path.join(tempRoot, 'src-tauri/crates/tauritavern/tauri.conf.json');
    const pbxprojPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern.xcodeproj/project.pbxproj',
    );
    const entitlementsPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements',
    );

    const originalTauriConf = fs.readFileSync(tauriConfPath, 'utf8');
    const originalPbxproj = fs.readFileSync(pbxprojPath, 'utf8');
    fs.writeFileSync(
        entitlementsPath,
        `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>com.apple.developer.kernel.increased-memory-limit</key>
    <true/>
`,
        'utf8',
    );

    assert.throws(
        () =>
            prepareIosSideload({
                repoRoot: tempRoot,
                bundleId: 'org.example.tauritavernsiwc',
            }),
        /Malformed entitlements XML plist/,
    );

    assert.equal(fs.readFileSync(tauriConfPath, 'utf8'), originalTauriConf);
    assert.equal(fs.readFileSync(pbxprojPath, 'utf8'), originalPbxproj);
});

test('prepareIosSideload rejects entitlements with balanced outer tags but unclosed <string> before writing any file', (t) => {
    const tempRoot = stageAppleConfigFixture(t);
    const tauriConfPath = path.join(tempRoot, 'src-tauri/crates/tauritavern/tauri.conf.json');
    const pbxprojPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern.xcodeproj/project.pbxproj',
    );
    const entitlementsPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements',
    );

    const originalTauriConf = fs.readFileSync(tauriConfPath, 'utf8');
    const originalPbxproj = fs.readFileSync(pbxprojPath, 'utf8');
    const malformedEntitlements = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.developer.kernel.increased-memory-limit</key>
    <true/>
    <key>com.example.broken-string</key>
    <string>missing-closing-tag
</dict>
</plist>
`;
    fs.writeFileSync(entitlementsPath, malformedEntitlements, 'utf8');

    assert.throws(
        () =>
            prepareIosSideload({
                repoRoot: tempRoot,
                bundleId: 'org.example.tauritavernsiwc',
            }),
        /Malformed entitlements XML plist/,
    );

    assert.equal(fs.readFileSync(tauriConfPath, 'utf8'), originalTauriConf);
    assert.equal(fs.readFileSync(pbxprojPath, 'utf8'), originalPbxproj);
    assert.equal(fs.readFileSync(entitlementsPath, 'utf8'), malformedEntitlements);
});

test('prepareIosSideload preserves valid nested <dict> and <array> entitlement entries', (t) => {
    const tempRoot = stageAppleConfigFixture(t);
    const entitlementsPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements',
    );
    fs.writeFileSync(
        entitlementsPath,
        `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.developer.kernel.increased-memory-limit</key>
    <true/>
    <key>com.example.nested</key>
    <dict>
        <key>groups</key>
        <array>
            <string>group.a &amp; b</string>
        </array>
    </dict>
</dict>
</plist>
`,
        'utf8',
    );

    prepareIosSideload({
        repoRoot: tempRoot,
        bundleId: 'org.example.tauritavernsiwc',
    });

    const updated = fs.readFileSync(entitlementsPath, 'utf8');
    const parsed = parseEntitlementsPlist(updated, 'verify');
    assert.equal(parsed.entries.length, 1);
    assert.equal(parsed.entries[0].key, 'com.example.nested');
    assert.equal(parsed.entries[0].value.type, 'dict');
    assert.equal(parsed.entries[0].value.entries[0].value.items[0].value, 'group.a & b');
});

test('prepareIosSideload enforces XML 1.0 rules (rejects &#0; before write; preserves > and &#13;)', (t) => {
    const tempRoot = stageAppleConfigFixture(t);
    const tauriConfPath = path.join(tempRoot, 'src-tauri/crates/tauritavern/tauri.conf.json');
    const pbxprojPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern.xcodeproj/project.pbxproj',
    );
    const entitlementsPath = path.join(
        tempRoot,
        'src-tauri/crates/tauritavern/gen/apple/tauritavern_iOS/tauritavern_iOS.entitlements',
    );

    const originalTauriConf = fs.readFileSync(tauriConfPath, 'utf8');
    const originalPbxproj = fs.readFileSync(pbxprojPath, 'utf8');
    const illegalNullXml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>com.apple.developer.kernel.increased-memory-limit</key>
    <true/>
    <key>com.example.null</key>
    <string>&#0;</string>
</dict>
</plist>
`;
    fs.writeFileSync(entitlementsPath, illegalNullXml, 'utf8');

    assert.throws(
        () =>
            prepareIosSideload({
                repoRoot: tempRoot,
                bundleId: 'org.example.tauritavernsiwc',
            }),
        /illegal XML 1\.0 character reference/,
    );
    assert.equal(fs.readFileSync(tauriConfPath, 'utf8'), originalTauriConf);
    assert.equal(fs.readFileSync(pbxprojPath, 'utf8'), originalPbxproj);
    assert.equal(fs.readFileSync(entitlementsPath, 'utf8'), illegalNullXml);

    const illegalAttrXml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="&#0;">
<dict>
    <key>com.apple.developer.kernel.increased-memory-limit</key>
    <true/>
</dict>
</plist>
`;
    fs.writeFileSync(entitlementsPath, illegalAttrXml, 'utf8');
    assert.throws(
        () =>
            prepareIosSideload({
                repoRoot: tempRoot,
                bundleId: 'org.example.tauritavernsiwc',
            }),
        /illegal XML 1\.0 character reference/,
    );
    assert.equal(fs.readFileSync(tauriConfPath, 'utf8'), originalTauriConf);
    assert.equal(fs.readFileSync(pbxprojPath, 'utf8'), originalPbxproj);

    const invalidUtf8Bytes = Buffer.concat([
        Buffer.from('<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>com.apple.developer.kernel.increased-memory-limit</key><true/><key>bad</key><string>', 'utf8'),
        Buffer.from([0xff]),
        Buffer.from('</string></dict></plist>\n', 'utf8'),
    ]);
    fs.writeFileSync(entitlementsPath, invalidUtf8Bytes);
    assert.throws(
        () =>
            prepareIosSideload({
                repoRoot: tempRoot,
                bundleId: 'org.example.tauritavernsiwc',
            }),
        /not valid UTF-8/,
    );
    assert.equal(fs.readFileSync(tauriConfPath, 'utf8'), originalTauriConf);
    assert.equal(fs.readFileSync(pbxprojPath, 'utf8'), originalPbxproj);

    const validSpecialXml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.developer.kernel.increased-memory-limit</key>
    <true/>
    <key>com.example.gt</key>
    <string>A > B</string>
    <key>com.example.cr</key>
    <string>A&#13;B</string>
    <key>com.example.data</key>
    <data>QUJD&#13;REVG</data>
</dict>
</plist>
`;
    fs.writeFileSync(entitlementsPath, validSpecialXml, 'utf8');

    prepareIosSideload({
        repoRoot: tempRoot,
        bundleId: 'org.example.tauritavernsiwc',
    });

    const updated = fs.readFileSync(entitlementsPath, 'utf8');
    assert.equal(updated.includes('A&#13;B'), true);
    assert.equal(updated.includes('QUJD&#13;REVG'), true);
    const parsed = parseEntitlementsPlist(updated, 'verify');
    assert.deepEqual(
        parsed.entries.map(({ key, value }) => [key, value.value]),
        [
            ['com.example.gt', 'A > B'],
            ['com.example.cr', 'A\rB'],
            ['com.example.data', 'QUJD\rREVG'],
        ],
    );
});

function createFakeMachO64(payload = Buffer.alloc(0)) {
    // MH_CIGAM_64 little-endian magic (0xCF 0xFA 0xED 0xFE)
    return Buffer.concat([Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01]), payload]);
}

function createFakeFatMachO(nfatArch = 2) {
    const headerEnd = 8 + nfatArch * 20;
    const slicePayload = createFakeMachO64();
    const totalSize = headerEnd + nfatArch * slicePayload.length;
    const buf = Buffer.alloc(totalSize);
    buf.writeUInt32BE(0xcafebabe, 0);
    buf.writeUInt32BE(nfatArch, 4);
    for (let i = 0; i < nfatArch; i += 1) {
        const entryBase = 8 + i * 20;
        const sliceOffset = headerEnd + i * slicePayload.length;
        buf.writeUInt32BE(0x0100000c, entryBase); // CPU_TYPE_ARM64
        buf.writeUInt32BE(0, entryBase + 4);
        buf.writeUInt32BE(sliceOffset, entryBase + 8);
        buf.writeUInt32BE(slicePayload.length, entryBase + 12);
        buf.writeUInt32BE(14, entryBase + 16); // 2^14 page align
        slicePayload.copy(buf, sliceOffset);
    }
    return buf;
}

function stageFakeUnsignedApp(t, markerBytes = Buffer.from('TAURITAVERN_COMPILED_IOS_POLICY_PROFILE=full\0')) {
    const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-ios-verify-'));
    t.after(() => fs.rmSync(tempRoot, { recursive: true, force: true }));

    const appDir = path.join(tempRoot, 'Payload', 'TauriTavernSIWC.app');
    const fwDir = path.join(appDir, 'Frameworks', 'Helper.framework');
    fs.mkdirSync(fwDir, { recursive: true });

    const mainBin = path.join(appDir, 'TauriTavern');
    fs.writeFileSync(mainBin, createFakeMachO64(markerBytes));
    fs.writeFileSync(path.join(fwDir, 'Helper'), createFakeFatMachO(33));
    fs.writeFileSync(path.join(appDir, 'Info.plist'), '<plist><dict/></plist>\n', 'utf8');

    return { appDir, mainBin, helperBin: path.join(fwDir, 'Helper') };
}

test('classifyMachOFile detects 64-bit and 33-slice Fat Mach-O and fails closed on corrupt 0xCAFEBABE', (t) => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-ios-classify-'));
    t.after(() => fs.rmSync(tempDir, { recursive: true, force: true }));

    const machoPath = path.join(tempDir, 'single');
    const fat33Path = path.join(tempDir, 'fat33');
    const corruptFatPath = path.join(tempDir, 'corrupt-fat');
    const plistPath = path.join(tempDir, 'plain.plist');

    fs.writeFileSync(machoPath, createFakeMachO64());
    fs.writeFileSync(fat33Path, createFakeFatMachO(33));
    // Ambiguous/corrupt 0xCAFEBABE (e.g. Java class header or truncated fat container)
    fs.writeFileSync(corruptFatPath, Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34]));
    fs.writeFileSync(plistPath, '<?xml version="1.0"?>', 'utf8');

    assert.equal(classifyMachOFile(machoPath), true);
    assert.equal(classifyMachOFile(fat33Path), true);
    assert.equal(classifyMachOFile(plistPath), false);
    assert.throws(() => classifyMachOFile(corruptFatPath), /Ambiguous or malformed Fat Mach-O/);
});

test('verifyUnsignedIosApp passes clean unsigned bundle and checks every Mach-O binary', (t) => {
    const { appDir, mainBin } = stageFakeUnsignedApp(t);
    const inspected = [];
    const result = verifyUnsignedIosApp({
        appDir,
        mainBin,
        expectedPolicy: 'full',
        inspectMachO(filePath) {
            inspected.push(filePath);
            return 'Load command 0\n      cmd LC_SEGMENT_64\n  cmdsize 72\n';
        },
    });
    assert.equal(result.compiledPolicy, 'full');
    assert.equal(result.machoCount, 2);
    assert.equal(inspected.length, 2);
});

test('verifyUnsignedIosApp rejects LC_CODE_SIGNATURE even with large trailing output or non-host slice', (t) => {
    const { appDir, mainBin, helperBin } = stageFakeUnsignedApp(t);
    const realHelper = fs.realpathSync(helperBin);
    const largePadding = '      sectname __text\n'.repeat(20_000);

    assert.throws(
        () =>
            verifyUnsignedIosApp({
                appDir,
                mainBin,
                expectedPolicy: 'full',
                inspectMachO(filePath) {
                    if (fs.realpathSync(filePath) === realHelper) {
                        // First slice (arm64) unsigned; second slice (x86_64) signed + >400 KB trailing output
                        return [
                            'Load command 0',
                            '      cmd LC_SEGMENT_64',
                            'Load command 1',
                            '      cmd LC_CODE_SIGNATURE',
                            largePadding,
                        ].join('\n');
                    }
                    return 'Load command 0\n      cmd LC_SEGMENT_64\n';
                },
            }),
        /LC_CODE_SIGNATURE/,
    );
});

test('verifyUnsignedIosApp fails closed on otool error, empty output, provisioning, or _CodeSignature', (t) => {
    const { appDir, mainBin } = stageFakeUnsignedApp(t);

    assert.throws(
        () =>
            verifyUnsignedIosApp({
                appDir,
                mainBin,
                inspectMachO() {
                    throw new Error('otool exited 1');
                },
            }),
        /otool exited 1/,
    );

    assert.throws(
        () =>
            verifyUnsignedIosApp({
                appDir,
                mainBin,
                inspectMachO() {
                    return '';
                },
            }),
        /unexpected or empty load-command output/,
    );

    const provPath = path.join(appDir, 'embedded.mobileprovision');
    fs.writeFileSync(provPath, 'dummy', 'utf8');
    assert.throws(
        () =>
            verifyUnsignedIosApp({
                appDir,
                mainBin,
                inspectMachO: () => 'Load command 0\n      cmd LC_SEGMENT_64\n',
            }),
        /embedded\.mobileprovision/,
    );
    fs.unlinkSync(provPath);

    fs.mkdirSync(path.join(appDir, '_CodeSignature'));
    assert.throws(
        () =>
            verifyUnsignedIosApp({
                appDir,
                mainBin,
                inspectMachO: () => 'Load command 0\n      cmd LC_SEGMENT_64\n',
            }),
        /_CodeSignature/,
    );
});

test('extractCompiledIosPolicy rejects missing, duplicate, unterminated, or mismatched markers', (t) => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tt-ios-policy-'));
    t.after(() => fs.rmSync(tempDir, { recursive: true, force: true }));

    const badPayloads = [
        Buffer.from('no-marker-here'),
        Buffer.from('TAURITAVERN_COMPILED_IOS_POLICY_PROFILE=full'), // unterminated
        Buffer.from('TAURITAVERN_COMPILED_IOS_POLICY_PROFILE=full2\0'),
        Buffer.from('TAURITAVERN_COMPILED_IOS_POLICY_PROFILE=ios_external_beta\0'),
        Buffer.from(
            'TAURITAVERN_COMPILED_IOS_POLICY_PROFILE=full\0TAURITAVERN_COMPILED_IOS_POLICY_PROFILE=full\0',
        ),
    ];

    for (let i = 0; i < badPayloads.length; i += 1) {
        const binPath = path.join(tempDir, `bin-${i}`);
        fs.writeFileSync(binPath, createFakeMachO64(badPayloads[i]));
        assert.throws(() => extractCompiledIosPolicy(binPath, 'full'));
    }
});
