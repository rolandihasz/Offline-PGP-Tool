import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

let unhandledRejectionCount = 0;
process.on('unhandledRejection', (reason) => {
  unhandledRejectionCount += 1;
  console.error('[FAIL] UnhandledPromiseRejection detected:', reason);
});

function readUtf8(relPath) {
  return fs.readFileSync(path.join(ROOT_DIR, relPath), 'utf8');
}

function runCheck(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => {
      console.log(`  [PASS] ${name}`);
    });
}

async function runStaticSecurityAudit() {
  console.log('\n=== 1. Static Offline Security, CSP & DOM Consistency Audit ===');

  const indexHtml = readUtf8('index.html');
  const standaloneHtml = readUtf8('offline-pgp-standalone.html');
  const stylesCss = readUtf8('styles.css');
  const appJs = readUtf8('app.js');
  const vendorOpenPGP = readUtf8('vendor/openpgp.min.js');

  await runCheck('Strict offline CSP meta tag present in index.html & standalone HTML', () => {
    for (const [label, html] of [
      ['index.html', indexHtml],
      ['offline-pgp-standalone.html', standaloneHtml]
    ]) {
      const match = html.match(
        /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i
      );
      assert.ok(match, `${label}: missing Content-Security-Policy meta tag`);
      const csp = match[1];
      for (const required of [
        "default-src 'none'",
        "connect-src 'none'",
        "form-action 'none'",
        "'wasm-unsafe-eval'",
        'file:'
      ]) {
        assert.ok(csp.includes(required), `${label}: CSP missing required token: ${required}`);
      }
    }
  });

  await runCheck('Zero external http:// or https:// resource references in HTML/CSS/app.js', () => {
    const resourcePattern =
      /(?:src|href)\s*=\s*["']https?:\/\/|@import\s+["']?https?:\/\/|url\(\s*["']?https?:\/\//i;

    assert.equal(resourcePattern.test(indexHtml), false, 'index.html references external URL');
    assert.equal(
      resourcePattern.test(standaloneHtml),
      false,
      'offline-pgp-standalone.html references external URL'
    );
    assert.equal(resourcePattern.test(stylesCss), false, 'styles.css references external URL');

    const networkApiPattern = /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(/;
    assert.equal(networkApiPattern.test(appJs), false, 'app.js invokes a network API');
  });

  await runCheck('Zero disk persistence APIs (localStorage/sessionStorage/indexedDB/cookie) in app.js', () => {
    const storagePattern = /\b(?:localStorage|sessionStorage|indexedDB|document\.cookie)\b/;
    assert.equal(storagePattern.test(appJs), false, 'app.js references browser storage API');
  });

  await runCheck('Every DOM element ID referenced in app.js exists in both HTML files', () => {
    const referencedIds = new Set();
    const idCallRegex = /\b(?:el|getElementById)\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*\)/g;
    let m;
    while ((m = idCallRegex.exec(appJs)) !== null) {
      referencedIds.add(m[1]);
    }
    // Also collect string IDs passed into helper functions like setStatus('...'), togglePasswordVisibility('...', '...'), renderSignatureBanner('...')
    const helperRegex =
      /\b(?:setStatus|renderSignatureBanner|togglePasswordVisibility)\(\s*['"]([a-zA-Z0-9_-]+)['"](?:\s*,\s*['"]([a-zA-Z0-9_-]+)['"])?/g;
    while ((m = helperRegex.exec(appJs)) !== null) {
      referencedIds.add(m[1]);
      if (m[2] && m[2].startsWith('btn-')) {
        referencedIds.add(m[2]);
      }
    }

    assert.ok(referencedIds.size >= 40, `Expected >=40 referenced DOM IDs, got ${referencedIds.size}`);

    for (const [label, html] of [
      ['index.html', indexHtml],
      ['offline-pgp-standalone.html', standaloneHtml]
    ]) {
      const missing = [];
      for (const id of referencedIds) {
        if (!html.includes(`id="${id}"`)) {
          missing.push(id);
        }
      }
      assert.deepEqual(missing, [], `${label}: missing DOM element IDs: ${missing.join(', ')}`);
    }
  });

  await runCheck('Standalone HTML embeds exact uncorrupted openpgp.min.js with balanced script tags', () => {
    assert.ok(
      standaloneHtml.includes(vendorOpenPGP),
      'offline-pgp-standalone.html does not contain exact byte-identical openpgp.min.js'
    );
    assert.equal(
      /<script\s+src=/i.test(standaloneHtml),
      false,
      'offline-pgp-standalone.html still has an external <script src=...> tag'
    );
    assert.equal(
      /<link\s+rel="stylesheet"/i.test(standaloneHtml),
      false,
      'offline-pgp-standalone.html still has an external <link rel="stylesheet"> tag'
    );

    const openScripts = (standaloneHtml.match(/<script\b[^>]*>/gi) || []).length;
    const closeScripts = (standaloneHtml.match(/<\/script>/gi) || []).length;
    assert.equal(openScripts, 2, `Expected 2 <script> tags, got ${openScripts}`);
    assert.equal(closeScripts, 2, `Expected 2 </script> tags, got ${closeScripts}`);
  });
}

async function runCryptographicSuite() {
  console.log('\n=== 2. End-to-End OpenPGP.js v6.3.3 Cryptographic Verification ===');

  const vendorOpenPGP = readUtf8('vendor/openpgp.min.js');
  const appJs = readUtf8('app.js');

  vm.runInThisContext(vendorOpenPGP, { filename: 'vendor/openpgp.min.js' });
  vm.runInThisContext(appJs, { filename: 'app.js' });

  const OfflinePGP = globalThis.OfflinePGP;
  assert.ok(globalThis.openpgp, 'window.openpgp did not initialize');
  assert.ok(OfflinePGP, 'window.OfflinePGP did not initialize');

  let alicePair;
  let bobPair;
  let alicePrivateKey;
  let bobPrivateKey;
  let bobPublicKey;

  const alicePass = 'correct-horse-battery-staple-2026!';
  const samplePlaintext =
    'Confidential Offline OpenPGP Test\nUnicode: café · naïve · 日本語 · 🔐\nEnd of message.';

  await runCheck('Generate ECC Curve25519 passphrase-protected keypair (Alice)', async () => {
    alicePair = await OfflinePGP.generateKeyPair({
      name: 'Alice Offline',
      email: 'alice@offline.local',
      passphrase: alicePass,
      keyType: 'ecc-curve25519'
    });
    assert.ok(alicePair.privateKey.includes('-----BEGIN PGP PRIVATE KEY BLOCK-----'));
    assert.ok(alicePair.publicKey.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----'));
    assert.ok(alicePair.revocationCertificate.includes('-----BEGIN PGP PUBLIC KEY BLOCK-----'));
  });

  await runCheck('Generate RSA 2048-bit unencrypted keypair (Bob)', async () => {
    bobPair = await OfflinePGP.generateKeyPair({
      name: 'Bob Offline',
      email: 'bob@offline.local',
      passphrase: '',
      keyType: 'rsa-2048'
    });
    const parsedBob = await OfflinePGP.parseKeyBlocks(bobPair.privateKey);
    assert.equal(parsedBob.privateKeys.length, 1);
    bobPrivateKey = parsedBob.privateKeys[0];
    assert.equal(bobPrivateKey.isDecrypted(), true);

    const parsedBobPub = await OfflinePGP.parseKeyBlocks(bobPair.publicKey);
    assert.equal(parsedBobPub.publicKeys.length, 1);
    bobPublicKey = parsedBobPub.publicKeys[0];
  });

  await runCheck('Inspect locked Private Key metadata without passphrase', async () => {
    const parsed = await OfflinePGP.parseKeyBlocks(alicePair.privateKey);
    assert.equal(parsed.privateKeys.length, 1);
    alicePrivateKey = parsed.privateKeys[0];

    const info = await OfflinePGP.inspectKey(alicePrivateKey);
    assert.equal(info.isPrivate, true);
    assert.equal(info.isDecrypted, false);
    assert.equal(info.primaryUserID, 'Alice Offline <alice@offline.local>');
    assert.equal(info.fingerprint.length, 40);
    assert.equal(info.keyID.length, 16);
    assert.ok(info.algorithm.includes('Curve25519'));
  });

  await runCheck('Derive armored Public Key directly from locked Private Key', () => {
    const derivedPub = OfflinePGP.derivePublicKeyArmored(alicePrivateKey);
    assert.ok(derivedPub.startsWith('-----BEGIN PGP PUBLIC KEY BLOCK-----'));
    assert.ok(!derivedPub.includes('PRIVATE KEY'));
  });

  let selfEncryptedArmored;
  await runCheck('Encrypt using ONLY pasted Private Key (encryptToSelf, no passphrase needed)', async () => {
    selfEncryptedArmored = await OfflinePGP.encryptMessage({
      text: samplePlaintext,
      recipientPublicKeys: [],
      privateKeys: [alicePrivateKey],
      encryptToSelf: true,
      signWithPrivateKey: false,
      passphrase: ''
    });
    assert.ok(selfEncryptedArmored.includes('-----BEGIN PGP MESSAGE-----'));
  });

  await runCheck('Decrypt locked key rejects empty or wrong passphrase with clear error', async () => {
    await assert.rejects(
      () =>
        OfflinePGP.decryptMessage({
          armoredMessage: selfEncryptedArmored,
          privateKeys: [alicePrivateKey],
          passphrase: ''
        }),
      /passphrase-protected/i
    );
    await assert.rejects(
      () =>
        OfflinePGP.decryptMessage({
          armoredMessage: selfEncryptedArmored,
          privateKeys: [alicePrivateKey],
          passphrase: 'wrong-password'
        }),
      /Incorrect passphrase/i
    );
  });

  await runCheck('Decrypt self-encrypted message with correct passphrase recovers exact Unicode text', async () => {
    const decrypted = await OfflinePGP.decryptMessage({
      armoredMessage: selfEncryptedArmored,
      privateKeys: [alicePrivateKey],
      passphrase: alicePass
    });
    assert.equal(decrypted.data, samplePlaintext);
    assert.equal(decrypted.signatures.length, 0);
  });

  await runCheck('Encrypt + Sign to Recipient (Bob) & Self (Alice), then Decrypt & Verify with unencrypted RSA key', async () => {
    const armored = await OfflinePGP.encryptMessage({
      text: samplePlaintext,
      recipientPublicKeys: [bobPublicKey],
      privateKeys: [alicePrivateKey],
      encryptToSelf: true,
      signWithPrivateKey: true,
      passphrase: alicePass
    });

    // Bob has an UNENCRYPTED private key (isDecrypted() === true); must NOT throw "Private key is already decrypted"
    const alicePublicKey = alicePrivateKey.toPublic();
    const bobDecrypted = await OfflinePGP.decryptMessage({
      armoredMessage: armored,
      privateKeys: [bobPrivateKey],
      passphrase: '',
      verificationPublicKeys: [alicePublicKey]
    });
    assert.equal(bobDecrypted.data, samplePlaintext);
    assert.equal(bobDecrypted.signatures.length, 1);
    assert.equal(bobDecrypted.signatures[0].valid, true);
    assert.equal(bobDecrypted.signatures[0].status, 'valid');
    assert.equal(
      bobDecrypted.signatures[0].signerUserID,
      'Alice Offline <alice@offline.local>'
    );

    // Alice can also decrypt her own copy and verify her own signature automatically via privateKeys.toPublic()
    const aliceDecrypted = await OfflinePGP.decryptMessage({
      armoredMessage: armored,
      privateKeys: [alicePrivateKey],
      passphrase: alicePass,
      verificationPublicKeys: []
    });
    assert.equal(aliceDecrypted.data, samplePlaintext);
    assert.equal(aliceDecrypted.signatures[0].valid, true);
  });

  await runCheck('Mismatched Private Key decryption surfaces Key ID mismatch diagnostic', async () => {
    await assert.rejects(
      () =>
        OfflinePGP.decryptMessage({
          armoredMessage: selfEncryptedArmored,
          privateKeys: [bobPrivateKey],
          passphrase: ''
        }),
      /Key mismatch: This message is encrypted for Key ID\(s\)/i
    );
  });

  await runCheck('Combined Public + Private armor paste parses cleanly with surrounding text', async () => {
    const combinedText =
      'Header note before keys\n\n' +
      alicePair.privateKey +
      '\nSome separator text\n' +
      bobPair.publicKey +
      '\nFooter text';
    const parsed = await OfflinePGP.parseKeyBlocks(combinedText);
    assert.equal(parsed.privateKeys.length, 1);
    assert.equal(parsed.publicKeys.length, 1);
    assert.equal(parsed.privateKeys[0].getFingerprint(), alicePrivateKey.getFingerprint());
    assert.equal(parsed.publicKeys[0].getFingerprint(), bobPublicKey.getFingerprint());
  });

  await runCheck('Cleartext Sign & Verify round-trip and tampered message rejection', async () => {
    const signed = await OfflinePGP.signCleartext({
      text: 'Offline cleartext approval statement.',
      privateKey: alicePrivateKey,
      passphrase: alicePass
    });
    assert.ok(signed.includes('-----BEGIN PGP SIGNED MESSAGE-----'));

    const verified = await OfflinePGP.verifyCleartext({
      cleartextArmored: signed,
      verificationKeys: [alicePrivateKey.toPublic()]
    });
    assert.equal(verified.data.trim(), 'Offline cleartext approval statement.');
    assert.equal(verified.signatures.length, 1);
    assert.equal(verified.signatures[0].valid, true);
    assert.equal(verified.signatures[0].status, 'valid');

    const tampered = signed.replace('approval', 'TAMPERED');
    const tamperedResult = await OfflinePGP.verifyCleartext({
      cleartextArmored: tampered,
      verificationKeys: [alicePrivateKey.toPublic()]
    });
    assert.equal(tamperedResult.signatures.length, 1);
    assert.equal(tamperedResult.signatures[0].valid, false);
    assert.equal(tamperedResult.signatures[0].status, 'invalid');
  });

  await runCheck('Symmetric password-only encrypt & decrypt round-trip (AES-256)', async () => {
    const symPass = 'shared-offline-secret-pass-99';
    const enc = await OfflinePGP.encryptMessage({
      text: 'Symmetric password secret!',
      symmetricPassword: symPass
    });
    assert.ok(enc.includes('-----BEGIN PGP MESSAGE-----'));

    const dec = await OfflinePGP.decryptMessage({
      armoredMessage: enc,
      symmetricPassword: symPass
    });
    assert.equal(dec.data, 'Symmetric password secret!');

    await assert.rejects(
      () =>
        OfflinePGP.decryptMessage({
          armoredMessage: enc,
          symmetricPassword: 'wrong-symmetric-password'
        }),
      /Decryption failed/i
    );
  });

  // Allow any pending microtasks to flush so unhandled rejections would surface
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(
    unhandledRejectionCount,
    0,
    `Detected ${unhandledRejectionCount} unhandled promise rejections`
  );
}

async function main() {
  await runStaticSecurityAudit();
  await runCryptographicSuite();
  console.log('\nALL CHECKS PASSED');
}

main().catch((err) => {
  console.error('\nVERIFICATION FAILED:', err);
  process.exit(1);
});
