(function (root) {
  'use strict';

  function getOpenPGP() {
    if (!root.openpgp) {
      throw new Error('OpenPGP.js library is not loaded.');
    }
    return root.openpgp;
  }

  function normalizeLineEndings(text) {
    return String(text || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  }

  function formatFingerprint(fp) {
    const clean = String(fp || '').replace(/\s+/g, '').toUpperCase();
    return clean.replace(/(.{4})(?=.)/g, '$1 ');
  }

  function formatAlgorithmInfo(info) {
    if (!info) return 'Unknown';
    const alg = String(info.algorithm || '');
    const curve = info.curve ? String(info.curve) : '';
    const bits = info.bits ? Number(info.bits) : null;

    if (alg.toLowerCase().includes('rsa')) {
      return bits ? 'RSA ' + bits + '-bit' : 'RSA';
    }
    if (alg === 'ed25519' || alg === 'x25519' || curve.toLowerCase().includes('25519')) {
      return 'ECC Curve25519 / Ed25519';
    }
    if (alg === 'ed448' || alg === 'x448') {
      return 'ECC Curve448 / Ed448';
    }
    if (curve) {
      return 'ECC (' + curve + ')';
    }
    if (bits) {
      return alg.toUpperCase() + ' ' + bits + '-bit';
    }
    return alg || 'Unknown';
  }

  function dedupeKeysByFingerprint(keys) {
    const seen = new Set();
    const out = [];
    for (const key of keys || []) {
      if (!key) continue;
      const fp = key.getFingerprint().toLowerCase();
      if (!seen.has(fp)) {
        seen.add(fp);
        out.push(key);
      }
    }
    return out;
  }

  function extractArmorBlocks(text) {
    const normalized = normalizeLineEndings(text);
    const regex =
      /-----BEGIN PGP (PUBLIC|PRIVATE) KEY BLOCK-----[\s\S]*?-----END PGP \1 KEY BLOCK-----/g;
    const blocks = [];
    let match;
    while ((match = regex.exec(normalized)) !== null) {
      blocks.push({
        type: match[1],
        block: match[0].trim()
      });
    }
    return blocks;
  }

  function extractMessageArmorBlock(text) {
    const normalized = normalizeLineEndings(text).trim();
    const match = normalized.match(
      /-----BEGIN PGP MESSAGE-----[\s\S]*?-----END PGP MESSAGE-----/
    );
    return match ? match[0].trim() : normalized;
  }

  function extractCleartextArmorBlock(text) {
    const normalized = normalizeLineEndings(text).trim();
    const match = normalized.match(
      /-----BEGIN PGP SIGNED MESSAGE-----[\s\S]*?-----END PGP SIGNATURE-----/
    );
    return match ? match[0].trim() : normalized;
  }

  async function parseKeyBlocks(text) {
    const openpgp = getOpenPGP();
    const blocks = extractArmorBlocks(text);
    const privateKeys = [];
    const publicKeys = [];

    if (blocks.length === 0) {
      if (String(text || '').trim().length > 0) {
        throw new Error(
          'No valid OpenPGP armor block found. Expected -----BEGIN PGP PRIVATE KEY BLOCK----- or -----BEGIN PGP PUBLIC KEY BLOCK-----.'
        );
      }
      return { privateKeys: [], publicKeys: [] };
    }

    for (const entry of blocks) {
      const parsed = await openpgp.readKeys({ armoredKeys: entry.block });
      for (const key of parsed) {
        if (key.isPrivate()) {
          privateKeys.push(key);
        } else {
          publicKeys.push(key);
        }
      }
    }

    return {
      privateKeys: dedupeKeysByFingerprint(privateKeys),
      publicKeys: dedupeKeysByFingerprint(publicKeys)
    };
  }

  async function inspectKey(key) {
    const isPrivate = key.isPrivate();
    const isDecrypted = isPrivate ? key.isDecrypted() : true;
    const rawUIDs = key.getUserIDs();
    const userIDs = rawUIDs && rawUIDs.length > 0 ? rawUIDs : ['(No User ID)'];
    const fingerprint = key.getFingerprint().toUpperCase();
    const keyID = key.getKeyID().toHex().toUpperCase();
    const allKeyIDs = key.getKeyIDs().map(function (id) {
      return id.toHex().toUpperCase();
    });
    const algorithm = formatAlgorithmInfo(key.getAlgorithmInfo());
    const createdDate = key.getCreationTime();
    const created = createdDate ? createdDate.toISOString().slice(0, 10) : 'Unknown';

    let expires = 'Never';
    let isExpired = false;
    try {
      const exp = await key.getExpirationTime();
      if (exp instanceof Date && !Number.isNaN(exp.getTime())) {
        expires = exp.toISOString().slice(0, 10);
        isExpired = exp.getTime() < Date.now();
      }
    } catch (_err) {
      expires = 'Unknown';
    }

    return {
      isPrivate: isPrivate,
      isDecrypted: isDecrypted,
      userIDs: userIDs,
      primaryUserID: userIDs[0],
      fingerprint: fingerprint,
      fingerprintFormatted: formatFingerprint(fingerprint),
      keyID: keyID,
      allKeyIDs: allKeyIDs,
      algorithm: algorithm,
      created: created,
      expires: expires,
      isExpired: isExpired
    };
  }

  function derivePublicKeyArmored(privateKey) {
    if (!privateKey) {
      throw new Error('No key available to export public key.');
    }
    return privateKey.toPublic().armor();
  }

  async function unlockPrivateKey(privateKey, passphrase) {
    const openpgp = getOpenPGP();
    if (!privateKey) {
      throw new Error('No private key provided.');
    }
    if (privateKey.isDecrypted()) {
      return privateKey;
    }

    const pass = typeof passphrase === 'string' ? passphrase : '';
    try {
      return await openpgp.decryptKey({
        privateKey: privateKey,
        passphrase: pass
      });
    } catch (_err) {
      if (!pass) {
        throw new Error(
          'This private key is passphrase-protected. Enter its passphrase in the Private Key panel.'
        );
      }
      throw new Error(
        'Incorrect passphrase for private key (failed to unlock secret key material).'
      );
    }
  }

  async function evaluateSignatures(signatures, verificationKeys) {
    const results = [];
    if (!signatures || signatures.length === 0) {
      return results;
    }

    const keyLookup = new Map();
    for (const key of verificationKeys || []) {
      const uids = key.getUserIDs();
      const label = uids && uids.length > 0 ? uids[0] : 'Key ' + key.getKeyID().toHex().toUpperCase();
      for (const id of key.getKeyIDs()) {
        keyLookup.set(id.toHex().toUpperCase(), label);
      }
    }

    for (const sig of signatures) {
      const sigKeyID = sig.keyID ? sig.keyID.toHex().toUpperCase() : 'UNKNOWN';
      const signerUserID = keyLookup.get(sigKeyID) || null;

      try {
        await sig.verified;
        results.push({
          keyID: sigKeyID,
          valid: true,
          status: 'valid',
          signerUserID: signerUserID,
          message:
            'Valid signature from ' +
            (signerUserID ? signerUserID + ' ' : '') +
            '[Key ID: ' +
            sigKeyID +
            ']'
        });
      } catch (err) {
        if (!signerUserID) {
          results.push({
            keyID: sigKeyID,
            valid: false,
            status: 'unknown_key',
            signerUserID: null,
            message:
              'Signed by Key ID ' +
              sigKeyID +
              ' (paste the sender\'s public key in the keyring to verify)'
          });
        } else {
          results.push({
            keyID: sigKeyID,
            valid: false,
            status: 'invalid',
            signerUserID: signerUserID,
            message:
              'INVALID signature claimed by ' +
              signerUserID +
              ' [Key ID: ' +
              sigKeyID +
              ']: ' +
              (err && err.message ? err.message : 'Verification failed')
          });
        }
      }
    }

    return results;
  }

  async function encryptMessage(opts) {
    const openpgp = getOpenPGP();
    const text = opts && typeof opts.text === 'string' ? opts.text : '';
    const recipientPublicKeys = (opts && opts.recipientPublicKeys) || [];
    const privateKeys = (opts && opts.privateKeys) || [];
    const encryptToSelf = Boolean(opts && opts.encryptToSelf);
    const signWithPrivateKey = Boolean(opts && opts.signWithPrivateKey);
    const passphrase = (opts && opts.passphrase) || '';
    const symmetricPassword = (opts && opts.symmetricPassword) || '';

    if (text.length === 0) {
      throw new Error('Enter a message to encrypt.');
    }

    const targetKeysRaw = [];
    for (const k of recipientPublicKeys) {
      targetKeysRaw.push(k.toPublic());
    }
    if (encryptToSelf && privateKeys.length > 0) {
      for (const pk of privateKeys) {
        targetKeysRaw.push(pk.toPublic());
      }
    }

    const encryptionKeys = dedupeKeysByFingerprint(targetKeysRaw);

    if (encryptionKeys.length === 0 && !symmetricPassword) {
      throw new Error(
        'Select an encryption target: paste a Recipient Public Key, enable "Encrypt to My Key" with your pasted Private Key, or enter a Symmetric Password.'
      );
    }

    let signingKey;
    if (signWithPrivateKey) {
      if (privateKeys.length === 0) {
        throw new Error('Signing requires a Private Key pasted in the Private Key panel.');
      }
      signingKey = await unlockPrivateKey(privateKeys[0], passphrase);
    }

    const message = await openpgp.createMessage({ text: text });
    const encryptParams = {
      message: message
    };

    if (encryptionKeys.length > 0) {
      encryptParams.encryptionKeys = encryptionKeys;
    }
    if (symmetricPassword) {
      encryptParams.passwords = [symmetricPassword];
    }
    if (signingKey) {
      encryptParams.signingKeys = signingKey;
    }

    return await openpgp.encrypt(encryptParams);
  }

  async function decryptMessage(opts) {
    const openpgp = getOpenPGP();
    const armoredMessage = (opts && opts.armoredMessage) || '';
    const binaryMessage = (opts && opts.binaryMessage) || null;
    const privateKeys = (opts && opts.privateKeys) || [];
    const passphrase = (opts && opts.passphrase) || '';
    const symmetricPassword = (opts && opts.symmetricPassword) || '';
    const verificationPublicKeys = (opts && opts.verificationPublicKeys) || [];

    if (!binaryMessage) {
      const trimmed = String(armoredMessage).trim();
      if (!trimmed) {
        throw new Error('Paste an encrypted PGP message (or load an encrypted file) to decrypt.');
      }
      if (trimmed.includes('-----BEGIN PGP SIGNED MESSAGE-----')) {
        throw new Error(
          'This is a cleartext signed PGP message (not encrypted). Switch to the "Sign & Verify" tab to verify its signature.'
        );
      }
    }

    let message;
    try {
      if (binaryMessage) {
        message = await openpgp.readMessage({ binaryMessage: binaryMessage });
      } else {
        message = await openpgp.readMessage({
          armoredMessage: extractMessageArmorBlock(armoredMessage)
        });
      }
    } catch (err) {
      throw new Error(
        'Could not parse PGP message: ' + (err && err.message ? err.message : 'Invalid format')
      );
    }

    const messageKeyIDs = message.getEncryptionKeyIDs().map(function (id) {
      return id.toHex().toUpperCase();
    });

    const needsPrivateKey = messageKeyIDs.length > 0;
    const unlockedKeys = [];

    if (privateKeys.length > 0 && (needsPrivateKey || !symmetricPassword)) {
      let lastUnlockErr = null;
      for (const pk of privateKeys) {
        try {
          unlockedKeys.push(await unlockPrivateKey(pk, passphrase));
        } catch (err) {
          lastUnlockErr = err;
        }
      }
      if (unlockedKeys.length === 0 && !symmetricPassword) {
        throw lastUnlockErr || new Error('Failed to unlock private key.');
      }
    }

    if (unlockedKeys.length === 0 && !symmetricPassword) {
      if (needsPrivateKey) {
        throw new Error(
          'This message is encrypted for Key ID(s) [' +
            messageKeyIDs.join(', ') +
            ']. Paste the matching Private Key in the left panel to decrypt.'
        );
      }
      throw new Error(
        'This message requires a Symmetric Password (or a Private Key) to decrypt.'
      );
    }

    const allVerificationKeys = dedupeKeysByFingerprint(
      verificationPublicKeys
        .map(function (k) {
          return k.toPublic();
        })
        .concat(
          privateKeys.map(function (k) {
            return k.toPublic();
          })
        )
    );

    const decryptParams = {
      message: message
    };

    if (unlockedKeys.length > 0) {
      decryptParams.decryptionKeys = unlockedKeys;
    }
    if (symmetricPassword) {
      decryptParams.passwords = [symmetricPassword];
    }
    if (allVerificationKeys.length > 0) {
      decryptParams.verificationKeys = allVerificationKeys;
    }

    let result;
    try {
      result = await openpgp.decrypt(decryptParams);
    } catch (err) {
      if (needsPrivateKey && unlockedKeys.length > 0 && !symmetricPassword) {
        const providedKeyIDs = [];
        for (const uk of unlockedKeys) {
          for (const id of uk.getKeyIDs()) {
            providedKeyIDs.push(id.toHex().toUpperCase());
          }
        }
        const hasMatch = messageKeyIDs.some(function (id) {
          return id === '0000000000000000' || providedKeyIDs.includes(id);
        });
        if (!hasMatch) {
          throw new Error(
            'Key mismatch: This message is encrypted for Key ID(s) [' +
              messageKeyIDs.join(', ') +
              '], which does not match your pasted Private Key ID(s) [' +
              providedKeyIDs.join(', ') +
              '].'
          );
        }
      }
      throw new Error(
        'Decryption failed: ' + (err && err.message ? err.message : 'Unable to decrypt message')
      );
    }

    const signatures = await evaluateSignatures(result.signatures, allVerificationKeys);

    return {
      data: result.data,
      filename: result.filename || null,
      signatures: signatures,
      encryptionKeyIDs: messageKeyIDs
    };
  }

  async function signCleartext(opts) {
    const openpgp = getOpenPGP();
    const text = opts && typeof opts.text === 'string' ? opts.text : '';
    const privateKey = opts && opts.privateKey;
    const passphrase = (opts && opts.passphrase) || '';

    if (!text) {
      throw new Error('Enter a message to sign.');
    }
    if (!privateKey) {
      throw new Error('Paste your Private Key in the left panel before signing.');
    }

    const unlocked = await unlockPrivateKey(privateKey, passphrase);
    const message = await openpgp.createCleartextMessage({ text: text });
    return await openpgp.sign({
      message: message,
      signingKeys: unlocked
    });
  }

  async function verifyCleartext(opts) {
    const openpgp = getOpenPGP();
    const cleartextArmored = (opts && opts.cleartextArmored) || '';
    const verificationKeys = dedupeKeysByFingerprint(
      ((opts && opts.verificationKeys) || []).map(function (k) {
        return k.toPublic();
      })
    );

    const block = extractCleartextArmorBlock(cleartextArmored);
    if (!block) {
      throw new Error('Paste a -----BEGIN PGP SIGNED MESSAGE----- block to verify.');
    }
    if (verificationKeys.length === 0) {
      throw new Error(
        'Paste at least one Public Key (or your Private Key) in the keyring to verify signatures.'
      );
    }

    let message;
    try {
      message = await openpgp.readCleartextMessage({ cleartextMessage: block });
    } catch (err) {
      throw new Error(
        'Could not parse signed cleartext message: ' +
          (err && err.message ? err.message : 'Invalid armor format')
      );
    }

    const result = await openpgp.verify({
      message: message,
      verificationKeys: verificationKeys
    });

    const signatures = await evaluateSignatures(result.signatures, verificationKeys);

    return {
      data: result.data,
      signatures: signatures
    };
  }

  async function generateKeyPair(opts) {
    const openpgp = getOpenPGP();
    const name = String((opts && opts.name) || '').trim();
    const email = String((opts && opts.email) || '').trim();
    const passphrase = (opts && opts.passphrase) || '';
    const keyType = (opts && opts.keyType) || 'ecc-curve25519';

    if (!name && !email) {
      throw new Error('Provide at least a Name or Email for the key User ID.');
    }

    const userID = {};
    if (name) userID.name = name;
    if (email) userID.email = email;

    const genOptions = {
      userIDs: [userID],
      format: 'armored'
    };

    if (passphrase) {
      genOptions.passphrase = passphrase;
    }

    if (keyType === 'rsa-4096') {
      genOptions.type = 'rsa';
      genOptions.rsaBits = 4096;
    } else if (keyType === 'rsa-2048') {
      genOptions.type = 'rsa';
      genOptions.rsaBits = 2048;
    } else {
      genOptions.type = 'ecc';
      genOptions.curve = 'curve25519Legacy';
    }

    const keypair = await openpgp.generateKey(genOptions);
    return {
      publicKey: keypair.publicKey,
      privateKey: keypair.privateKey,
      revocationCertificate: keypair.revocationCertificate
    };
  }

  const OfflinePGP = {
    extractArmorBlocks: extractArmorBlocks,
    parseKeyBlocks: parseKeyBlocks,
    inspectKey: inspectKey,
    derivePublicKeyArmored: derivePublicKeyArmored,
    unlockPrivateKey: unlockPrivateKey,
    encryptMessage: encryptMessage,
    decryptMessage: decryptMessage,
    signCleartext: signCleartext,
    verifyCleartext: verifyCleartext,
    generateKeyPair: generateKeyPair,
    formatAlgorithmInfo: formatAlgorithmInfo,
    formatFingerprint: formatFingerprint
  };

  root.OfflinePGP = OfflinePGP;

  /* ======================== Browser UI Controller ======================== */
  if (typeof document === 'undefined') {
    return;
  }

  const state = {
    privateKeys: [],
    privateKeyInfos: [],
    recipientPublicKeys: [],
    recipientPublicKeyInfos: [],
    decryptBinaryBytes: null,
    decryptBinaryFilename: null,
    lastGeneratedKeypair: null,
    userTouchedSelfCheckbox: false,
    userTouchedRecipientsCheckbox: false
  };

  function el(id) {
    return document.getElementById(id);
  }

  function showToast(message, kind) {
    const region = el('toast-region');
    if (!region) return;
    const item = document.createElement('div');
    item.className = 'toast toast-' + (kind || 'info');
    item.textContent = message;
    region.appendChild(item);
    setTimeout(function () {
      item.classList.add('toast-leaving');
      setTimeout(function () {
        if (item.parentNode) item.parentNode.removeChild(item);
      }, 220);
    }, 2800);
  }

  function setStatus(elementId, message, tone) {
    const node = el(elementId);
    if (!node) return;
    if (!message) {
      node.textContent = '';
      node.className = 'status-banner hidden';
      return;
    }
    node.textContent = message;
    node.className = 'status-banner status-' + (tone || 'info');
  }

  function setButtonBusy(button, busy, busyLabel) {
    if (!button) return;
    if (busy) {
      if (!button.dataset.origLabel) {
        button.dataset.origLabel = button.textContent;
      }
      button.disabled = true;
      button.textContent = busyLabel || 'Working...';
    } else {
      button.disabled = false;
      if (button.dataset.origLabel) {
        button.textContent = button.dataset.origLabel;
      }
    }
  }

  async function copyTextToClipboard(text, label) {
    if (!text) {
      showToast('Nothing to copy.', 'warn');
      return;
    }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
        showToast((label || 'Text') + ' copied to clipboard.', 'success');
        return;
      }
    } catch (_err) {
      // Fallback below for restricted file:// contexts
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
      showToast((label || 'Text') + ' copied to clipboard.', 'success');
    } catch (_err2) {
      showToast('Clipboard blocked by browser; please select and copy manually.', 'warn');
    } finally {
      document.body.removeChild(ta);
    }
  }

  function downloadTextFile(content, filename) {
    if (!content) {
      showToast('Nothing to download.', 'warn');
      return;
    }
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () {
      URL.revokeObjectURL(url);
    }, 500);
  }

  function togglePasswordVisibility(inputId, buttonId) {
    const input = el(inputId);
    const btn = el(buttonId);
    if (!input || !btn) return;
    const isHidden = input.type === 'password';
    input.type = isHidden ? 'text' : 'password';
    btn.textContent = isHidden ? 'Hide' : 'Show';
    btn.setAttribute('aria-pressed', String(isHidden));
  }

  function createMetaLine(label, value, mono) {
    const row = document.createElement('div');
    row.className = 'meta-row';
    const dt = document.createElement('span');
    dt.className = 'meta-label';
    dt.textContent = label;
    const dd = document.createElement('span');
    dd.className = mono ? 'meta-value mono' : 'meta-value';
    dd.textContent = value;
    row.appendChild(dt);
    row.appendChild(dd);
    return row;
  }

  function renderSignatureBanner(elementId, signatures, emptyMessage) {
    const container = el(elementId);
    if (!container) return;
    container.textContent = '';

    if (!signatures || signatures.length === 0) {
      if (!emptyMessage) {
        container.className = 'sig-banner hidden';
        return;
      }
      container.className = 'sig-banner sig-neutral';
      container.textContent = emptyMessage;
      return;
    }

    const hasInvalid = signatures.some(function (s) {
      return s.status === 'invalid';
    });
    const allValid = signatures.every(function (s) {
      return s.status === 'valid';
    });

    if (hasInvalid) {
      container.className = 'sig-banner sig-invalid';
    } else if (allValid) {
      container.className = 'sig-banner sig-valid';
    } else {
      container.className = 'sig-banner sig-warn';
    }

    for (const sig of signatures) {
      const line = document.createElement('div');
      line.className = 'sig-line';
      const prefix =
        sig.status === 'valid'
          ? '[VERIFIED] '
          : sig.status === 'invalid'
          ? '[INVALID] '
          : '[UNVERIFIED KEY] ';
      line.textContent = prefix + sig.message;
      container.appendChild(line);
    }
  }

  function syncEncryptCheckboxes() {
    const selfBox = el('opt-encrypt-self');
    const recBox = el('opt-encrypt-recipients');
    const hint = el('encrypt-target-hint');

    const hasPriv = state.privateKeys.length > 0;
    const hasRec = state.recipientPublicKeys.length > 0;

    if (!state.userTouchedSelfCheckbox) {
      selfBox.checked = hasPriv && !hasRec;
    }
    if (!state.userTouchedRecipientsCheckbox) {
      recBox.checked = hasRec;
    }

    const targets = [];
    if (selfBox.checked && hasPriv) {
      targets.push('your own key (' + state.privateKeyInfos[0].primaryUserID + ')');
    }
    if (recBox.checked && hasRec) {
      targets.push(
        state.recipientPublicKeys.length +
          ' recipient key' +
          (state.recipientPublicKeys.length > 1 ? 's' : '')
      );
    }
    if (el('encrypt-sym-password').value) {
      targets.push('symmetric password');
    }

    if (targets.length > 0) {
      hint.textContent = 'Will encrypt to: ' + targets.join(' + ') + '.';
      hint.className = 'hint-line hint-active';
    } else {
      hint.textContent =
        'Paste your Private Key (to encrypt to yourself), paste Recipient Public Key(s), or enter a Symmetric Password.';
      hint.className = 'hint-line';
    }
  }

  function renderPrivateKeyMeta() {
    const container = el('private-key-meta');
    const copyPubBtn = el('btn-copy-my-public');
    const dlPubBtn = el('btn-download-my-public');
    const unlockBtn = el('btn-unlock-private-key');

    container.textContent = '';

    if (state.privateKeyInfos.length === 0) {
      container.classList.add('hidden');
      copyPubBtn.disabled = true;
      dlPubBtn.disabled = true;
      unlockBtn.disabled = true;
      return;
    }

    container.classList.remove('hidden');
    copyPubBtn.disabled = false;
    dlPubBtn.disabled = false;
    unlockBtn.disabled = false;

    for (const info of state.privateKeyInfos) {
      const card = document.createElement('div');
      card.className = 'key-card';

      const header = document.createElement('div');
      header.className = 'key-card-head';

      const title = document.createElement('strong');
      title.className = 'key-uid';
      title.textContent = info.primaryUserID;

      const lockBadge = document.createElement('span');
      lockBadge.className = info.isDecrypted
        ? 'pill pill-emerald'
        : 'pill pill-amber';
      lockBadge.textContent = info.isDecrypted
        ? 'Unlocked (No Passphrase)'
        : 'Passphrase Protected';

      header.appendChild(title);
      header.appendChild(lockBadge);
      card.appendChild(header);

      card.appendChild(createMetaLine('Algorithm', info.algorithm, false));
      card.appendChild(createMetaLine('Key ID', info.keyID, true));
      card.appendChild(createMetaLine('Fingerprint', info.fingerprintFormatted, true));
      card.appendChild(
        createMetaLine(
          'Created / Expires',
          info.created + ' / ' + info.expires + (info.isExpired ? ' (EXPIRED)' : ''),
          false
        )
      );

      container.appendChild(card);
    }
  }

  function renderPublicKeyList() {
    const container = el('public-key-list');
    container.textContent = '';

    if (state.recipientPublicKeyInfos.length === 0) {
      container.classList.add('hidden');
      return;
    }

    container.classList.remove('hidden');
    for (const info of state.recipientPublicKeyInfos) {
      const card = document.createElement('div');
      card.className = 'key-card key-card-compact';

      const header = document.createElement('div');
      header.className = 'key-card-head';

      const title = document.createElement('strong');
      title.className = 'key-uid';
      title.textContent = info.primaryUserID;

      const badge = document.createElement('span');
      badge.className = info.isExpired ? 'pill pill-rose' : 'pill pill-cyan';
      badge.textContent = info.isExpired ? 'Expired' : info.algorithm;

      header.appendChild(title);
      header.appendChild(badge);
      card.appendChild(header);

      card.appendChild(createMetaLine('Key ID', info.keyID, true));
      card.appendChild(createMetaLine('Fingerprint', info.fingerprintFormatted, true));
      container.appendChild(card);
    }
  }

  async function parsePrivateKeyInput() {
    const raw = el('private-key-input').value;
    if (!raw.trim()) {
      state.privateKeys = [];
      state.privateKeyInfos = [];
      setStatus('private-key-status', '', 'info');
      renderPrivateKeyMeta();
      syncEncryptCheckboxes();
      return;
    }

    try {
      const parsed = await OfflinePGP.parseKeyBlocks(raw);
      if (parsed.privateKeys.length === 0) {
        state.privateKeys = [];
        state.privateKeyInfos = [];
        if (parsed.publicKeys.length > 0) {
          setStatus(
            'private-key-status',
            'Detected a PUBLIC key block here. Paste your PRIVATE key block here, or paste public keys into the Recipient Public Key(s) panel below.',
            'warn'
          );
        } else {
          setStatus('private-key-status', 'No private key found.', 'error');
        }
        renderPrivateKeyMeta();
        syncEncryptCheckboxes();
        return;
      }

      state.privateKeys = parsed.privateKeys;
      state.privateKeyInfos = await Promise.all(parsed.privateKeys.map(OfflinePGP.inspectKey));

      const countMsg =
        parsed.privateKeys.length === 1
          ? 'Private key loaded. Ready for encryption (via derived public key) and decryption.'
          : parsed.privateKeys.length + ' private keys loaded.';

      setStatus('private-key-status', countMsg, 'success');
      renderPrivateKeyMeta();
      syncEncryptCheckboxes();
    } catch (err) {
      state.privateKeys = [];
      state.privateKeyInfos = [];
      setStatus(
        'private-key-status',
        err && err.message ? err.message : 'Invalid private key block.',
        'error'
      );
      renderPrivateKeyMeta();
      syncEncryptCheckboxes();
    }
  }

  async function parsePublicKeyInput() {
    const raw = el('public-key-input').value;
    if (!raw.trim()) {
      state.recipientPublicKeys = [];
      state.recipientPublicKeyInfos = [];
      setStatus('public-key-status', '', 'info');
      renderPublicKeyList();
      syncEncryptCheckboxes();
      return;
    }

    try {
      const parsed = await OfflinePGP.parseKeyBlocks(raw);
      const combined = dedupeKeysByFingerprint(
        parsed.publicKeys.concat(
          parsed.privateKeys.map(function (k) {
            return k.toPublic();
          })
        )
      );

      if (combined.length === 0) {
        state.recipientPublicKeys = [];
        state.recipientPublicKeyInfos = [];
        setStatus('public-key-status', 'No public key found in input.', 'error');
        renderPublicKeyList();
        syncEncryptCheckboxes();
        return;
      }

      state.recipientPublicKeys = combined;
      state.recipientPublicKeyInfos = await Promise.all(combined.map(OfflinePGP.inspectKey));

      let note =
        combined.length === 1
          ? '1 public key loaded for encryption & signature verification.'
          : combined.length + ' public keys loaded for encryption & signature verification.';
      if (parsed.privateKeys.length > 0) {
        note += ' (Extracted public portion from pasted private key block.)';
      }
      setStatus('public-key-status', note, 'success');
      renderPublicKeyList();
      syncEncryptCheckboxes();
    } catch (err) {
      state.recipientPublicKeys = [];
      state.recipientPublicKeyInfos = [];
      setStatus(
        'public-key-status',
        err && err.message ? err.message : 'Invalid public key block.',
        'error'
      );
      renderPublicKeyList();
      syncEncryptCheckboxes();
    }
  }

  function switchTab(tabName) {
    const map = [
      { key: 'encrypt', btn: 'tab-btn-encrypt', panel: 'panel-encrypt' },
      { key: 'decrypt', btn: 'tab-btn-decrypt', panel: 'panel-decrypt' },
      { key: 'signverify', btn: 'tab-btn-signverify', panel: 'panel-signverify' },
      { key: 'keygen', btn: 'tab-btn-keygen', panel: 'panel-keygen' }
    ];

    for (const item of map) {
      const active = item.key === tabName;
      const b = el(item.btn);
      const p = el(item.panel);
      if (b) {
        b.classList.toggle('active', active);
        b.setAttribute('aria-selected', String(active));
      }
      if (p) {
        p.classList.toggle('hidden', !active);
      }
    }
  }

  function readFileAsText(file) {
    return new Promise(function (resolve, reject) {
      const reader = new FileReader();
      reader.onload = function () {
        resolve(String(reader.result || ''));
      };
      reader.onerror = function () {
        reject(new Error('Failed to read file.'));
      };
      reader.readAsText(file);
    });
  }

  function readFileAsBytes(file) {
    return new Promise(function (resolve, reject) {
      const reader = new FileReader();
      reader.onload = function () {
        resolve(new Uint8Array(reader.result));
      };
      reader.onerror = function () {
        reject(new Error('Failed to read binary file.'));
      };
      reader.readAsArrayBuffer(file);
    });
  }

  function updateEncryptCharCount() {
    const val = el('encrypt-input').value;
    const bytes = new TextEncoder().encode(val).length;
    el('encrypt-char-count').textContent = val.length + ' chars · ' + bytes + ' bytes';
  }

  function clearDecryptBinaryState() {
    state.decryptBinaryBytes = null;
    state.decryptBinaryFilename = null;
    const badge = el('decrypt-binary-badge');
    if (badge) {
      badge.textContent = '';
      badge.classList.add('hidden');
    }
  }

  async function handleEncrypt() {
    const btn = el('btn-encrypt-run');
    setButtonBusy(btn, true, 'Encrypting...');
    setStatus('encrypt-status', '', 'info');

    try {
      const armored = await OfflinePGP.encryptMessage({
        text: el('encrypt-input').value,
        recipientPublicKeys: el('opt-encrypt-recipients').checked
          ? state.recipientPublicKeys
          : [],
        privateKeys: state.privateKeys,
        encryptToSelf: el('opt-encrypt-self').checked,
        signWithPrivateKey: el('opt-encrypt-sign').checked,
        passphrase: el('private-key-passphrase').value,
        symmetricPassword: el('encrypt-sym-password').value
      });

      el('encrypt-output').value = armored;
      const signedNote = el('opt-encrypt-sign').checked ? ' and signed' : '';
      setStatus(
        'encrypt-status',
        'Message encrypted' + signedNote + ' locally (0 network calls).',
        'success'
      );
    } catch (err) {
      setStatus(
        'encrypt-status',
        err && err.message ? err.message : 'Encryption failed.',
        'error'
      );
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function handleDecrypt() {
    const btn = el('btn-decrypt-run');
    setButtonBusy(btn, true, 'Decrypting...');
    setStatus('decrypt-status', '', 'info');
    renderSignatureBanner('decrypt-sig-banner', [], '');

    try {
      const res = await OfflinePGP.decryptMessage({
        armoredMessage: el('decrypt-input').value,
        binaryMessage: state.decryptBinaryBytes,
        privateKeys: state.privateKeys,
        passphrase: el('private-key-passphrase').value,
        symmetricPassword: el('decrypt-sym-password').value,
        verificationPublicKeys: state.recipientPublicKeys
      });

      el('decrypt-output').value = res.data;
      setStatus('decrypt-status', 'Message decrypted successfully.', 'success');

      if (res.signatures.length > 0) {
        renderSignatureBanner('decrypt-sig-banner', res.signatures, '');
      } else {
        renderSignatureBanner(
          'decrypt-sig-banner',
          [],
          'Unsigned message (valid encryption, no embedded signature).'
        );
      }
    } catch (err) {
      setStatus(
        'decrypt-status',
        err && err.message ? err.message : 'Decryption failed.',
        'error'
      );
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function handleCleartextSign() {
    const btn = el('btn-sign-run');
    setButtonBusy(btn, true, 'Signing...');
    setStatus('sign-status', '', 'info');
    try {
      const signed = await OfflinePGP.signCleartext({
        text: el('sign-input').value,
        privateKey: state.privateKeys[0] || null,
        passphrase: el('private-key-passphrase').value
      });
      el('sign-output').value = signed;
      setStatus('sign-status', 'Cleartext message signed with your Private Key.', 'success');
    } catch (err) {
      setStatus('sign-status', err && err.message ? err.message : 'Signing failed.', 'error');
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function handleCleartextVerify() {
    const btn = el('btn-verify-run');
    setButtonBusy(btn, true, 'Verifying...');
    setStatus('verify-status', '', 'info');
    renderSignatureBanner('verify-sig-banner', [], '');
    try {
      const allKeys = state.recipientPublicKeys.concat(
        state.privateKeys.map(function (k) {
          return k.toPublic();
        })
      );
      const res = await OfflinePGP.verifyCleartext({
        cleartextArmored: el('verify-input').value,
        verificationKeys: allKeys
      });
      el('verify-output').value = res.data;
      renderSignatureBanner(
        'verify-sig-banner',
        res.signatures,
        'No signature packets found.'
      );
      const anyValid = res.signatures.some(function (s) {
        return s.valid;
      });
      setStatus(
        'verify-status',
        anyValid
          ? 'Signature verified against loaded key.'
          : 'Parsed signed text, but signature could not be verified with loaded keys.',
        anyValid ? 'success' : 'warn'
      );
    } catch (err) {
      setStatus(
        'verify-status',
        err && err.message ? err.message : 'Verification failed.',
        'error'
      );
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function handleGenerateKeypair() {
    const btn = el('btn-keygen-run');
    const name = el('keygen-name').value.trim();
    const email = el('keygen-email').value.trim();
    const keyType = el('keygen-type').value;
    const pass = el('keygen-passphrase').value;
    const confirm = el('keygen-passphrase-confirm').value;

    setStatus('keygen-status', '', 'info');
    if (pass !== confirm) {
      setStatus('keygen-status', 'Passphrases do not match.', 'error');
      return;
    }

    setButtonBusy(btn, true, keyType === 'rsa-4096' ? 'Generating RSA-4096...' : 'Generating...');
    try {
      const pair = await OfflinePGP.generateKeyPair({
        name: name,
        email: email,
        passphrase: pass,
        keyType: keyType
      });
      state.lastGeneratedKeypair = {
        publicKey: pair.publicKey,
        privateKey: pair.privateKey,
        revocationCertificate: pair.revocationCertificate,
        passphrase: pass
      };
      el('keygen-public-out').value = pair.publicKey;
      el('keygen-private-out').value = pair.privateKey;
      el('keygen-revocation-out').value = pair.revocationCertificate;
      el('keygen-results').classList.remove('hidden');
      setStatus(
        'keygen-status',
        'Offline keypair generated in RAM! Download or copy your private key and revocation certificate before closing this tab.',
        'success'
      );
    } catch (err) {
      setStatus(
        'keygen-status',
        err && err.message ? err.message : 'Key generation failed.',
        'error'
      );
    } finally {
      setButtonBusy(btn, false);
    }
  }

  async function handleQuickDemoKeypair() {
    const btn = el('btn-demo-keypair');
    setButtonBusy(btn, true, 'Generating...');
    try {
      const demoPass = 'offline-demo-passphrase';
      const pair = await OfflinePGP.generateKeyPair({
        name: 'Offline Demo User',
        email: 'demo@offline.local',
        passphrase: demoPass,
        keyType: 'ecc-curve25519'
      });
      el('private-key-input').value = pair.privateKey;
      el('private-key-passphrase').value = demoPass;
      state.userTouchedSelfCheckbox = false;
      await parsePrivateKeyInput();
      showToast('Loaded fresh ephemeral ECC demo private key into keyring.', 'success');
    } catch (err) {
      showToast(err && err.message ? err.message : 'Failed to create demo key.', 'error');
    } finally {
      setButtonBusy(btn, false);
    }
  }

  function wipeAllMemory() {
    state.privateKeys = [];
    state.privateKeyInfos = [];
    state.recipientPublicKeys = [];
    state.recipientPublicKeyInfos = [];
    state.lastGeneratedKeypair = null;
    state.userTouchedSelfCheckbox = false;
    state.userTouchedRecipientsCheckbox = false;
    clearDecryptBinaryState();

    const textIds = [
      'private-key-input',
      'private-key-passphrase',
      'public-key-input',
      'encrypt-input',
      'encrypt-sym-password',
      'encrypt-output',
      'decrypt-input',
      'decrypt-sym-password',
      'decrypt-output',
      'sign-input',
      'sign-output',
      'verify-input',
      'verify-output',
      'keygen-name',
      'keygen-email',
      'keygen-passphrase',
      'keygen-passphrase-confirm',
      'keygen-public-out',
      'keygen-private-out',
      'keygen-revocation-out'
    ];
    for (const id of textIds) {
      const node = el(id);
      if (node) node.value = '';
    }

    const fileIds = [
      'private-key-file',
      'public-key-file',
      'encrypt-file-input',
      'decrypt-file-input'
    ];
    for (const id of fileIds) {
      const node = el(id);
      if (node) node.value = '';
    }

    el('opt-encrypt-self').checked = false;
    el('opt-encrypt-recipients').checked = false;
    el('opt-encrypt-sign').checked = false;
    el('keygen-results').classList.add('hidden');

    setStatus('private-key-status', '', 'info');
    setStatus('public-key-status', '', 'info');
    setStatus('encrypt-status', '', 'info');
    setStatus('decrypt-status', '', 'info');
    setStatus('sign-status', '', 'info');
    setStatus('verify-status', '', 'info');
    setStatus('keygen-status', '', 'info');
    renderSignatureBanner('decrypt-sig-banner', [], '');
    renderSignatureBanner('verify-sig-banner', [], '');

    renderPrivateKeyMeta();
    renderPublicKeyList();
    updateEncryptCharCount();
    syncEncryptCheckboxes();
    showToast('All keys, passphrases, and messages wiped from memory.', 'success');
  }

  function checkEnvironment() {
    const pgpBadge = el('status-openpgp');
    const cryptoBadge = el('status-webcrypto');

    if (root.openpgp) {
      pgpBadge.textContent = 'OpenPGP.js v6.3.3 Local';
      pgpBadge.className = 'env-pill env-ok';
    } else {
      pgpBadge.textContent = 'OpenPGP.js Missing!';
      pgpBadge.className = 'env-pill env-bad';
    }

    if (root.crypto && root.crypto.subtle) {
      cryptoBadge.textContent = 'WebCrypto Active';
      cryptoBadge.className = 'env-pill env-ok';
    } else {
      cryptoBadge.textContent = 'WebCrypto Unavailable (Open via file:// or HTTPS)';
      cryptoBadge.className = 'env-pill env-bad';
    }
  }

  function bindUI() {
    checkEnvironment();

    el('btn-theme-toggle').addEventListener('click', function () {
      const htmlEl = document.documentElement;
      const isLight = htmlEl.getAttribute('data-theme') === 'light';
      htmlEl.setAttribute('data-theme', isLight ? 'dark' : 'light');
      el('btn-theme-toggle').textContent = isLight ? 'Light Theme' : 'Dark Theme';
    });

    el('btn-wipe-all').addEventListener('click', wipeAllMemory);
    el('btn-demo-keypair').addEventListener('click', handleQuickDemoKeypair);

    // Keyring: Private Key
    let privTimer = null;
    el('private-key-input').addEventListener('input', function () {
      clearTimeout(privTimer);
      privTimer = setTimeout(parsePrivateKeyInput, 180);
    });

    el('btn-load-private-file').addEventListener('click', function () {
      el('private-key-file').click();
    });
    el('private-key-file').addEventListener('change', async function (e) {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        el('private-key-input').value = await readFileAsText(file);
        await parsePrivateKeyInput();
        showToast('Loaded private key file: ' + file.name, 'info');
      } catch (err) {
        setStatus('private-key-status', err.message, 'error');
      }
      e.target.value = '';
    });

    el('btn-clear-private-key').addEventListener('click', function () {
      el('private-key-input').value = '';
      el('private-key-passphrase').value = '';
      parsePrivateKeyInput();
    });

    el('btn-toggle-passphrase').addEventListener('click', function () {
      togglePasswordVisibility('private-key-passphrase', 'btn-toggle-passphrase');
    });

    el('btn-unlock-private-key').addEventListener('click', async function () {
      if (state.privateKeys.length === 0) return;
      const btn = el('btn-unlock-private-key');
      setButtonBusy(btn, true, 'Checking...');
      try {
        await OfflinePGP.unlockPrivateKey(
          state.privateKeys[0],
          el('private-key-passphrase').value
        );
        setStatus(
          'private-key-status',
          'Passphrase verified! Private key successfully unlocked in memory.',
          'success'
        );
      } catch (err) {
        setStatus('private-key-status', err.message, 'error');
      } finally {
        setButtonBusy(btn, false);
      }
    });

    el('btn-copy-my-public').addEventListener('click', function () {
      if (state.privateKeys.length === 0) return;
      try {
        const pubArmor = OfflinePGP.derivePublicKeyArmored(state.privateKeys[0]);
        copyTextToClipboard(pubArmor, 'Derived Public Key');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    el('btn-download-my-public').addEventListener('click', function () {
      if (state.privateKeys.length === 0) return;
      try {
        const pubArmor = OfflinePGP.derivePublicKeyArmored(state.privateKeys[0]);
        const keyID = state.privateKeyInfos[0] ? state.privateKeyInfos[0].keyID : 'key';
        downloadTextFile(pubArmor, 'public-key-' + keyID + '.asc');
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    // Keyring: Recipient / Peer Public Key(s)
    let pubTimer = null;
    el('public-key-input').addEventListener('input', function () {
      clearTimeout(pubTimer);
      pubTimer = setTimeout(parsePublicKeyInput, 180);
    });

    el('btn-load-public-file').addEventListener('click', function () {
      el('public-key-file').click();
    });
    el('public-key-file').addEventListener('change', async function (e) {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        const text = await readFileAsText(file);
        const existing = el('public-key-input').value.trim();
        el('public-key-input').value = existing ? existing + '\n\n' + text : text;
        await parsePublicKeyInput();
        showToast('Loaded public key file: ' + file.name, 'info');
      } catch (err) {
        setStatus('public-key-status', err.message, 'error');
      }
      e.target.value = '';
    });

    el('btn-clear-public-key').addEventListener('click', function () {
      el('public-key-input').value = '';
      parsePublicKeyInput();
    });

    // Tabs
    el('tab-btn-encrypt').addEventListener('click', function () {
      switchTab('encrypt');
    });
    el('tab-btn-decrypt').addEventListener('click', function () {
      switchTab('decrypt');
    });
    el('tab-btn-signverify').addEventListener('click', function () {
      switchTab('signverify');
    });
    el('tab-btn-keygen').addEventListener('click', function () {
      switchTab('keygen');
    });

    // Encrypt tab
    el('encrypt-input').addEventListener('input', updateEncryptCharCount);
    el('encrypt-input').addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        handleEncrypt();
      }
    });

    el('btn-load-encrypt-file').addEventListener('click', function () {
      el('encrypt-file-input').click();
    });
    el('encrypt-file-input').addEventListener('change', async function (e) {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        el('encrypt-input').value = await readFileAsText(file);
        updateEncryptCharCount();
        showToast('Loaded text file: ' + file.name, 'info');
      } catch (err) {
        setStatus('encrypt-status', err.message, 'error');
      }
      e.target.value = '';
    });

    el('btn-clear-encrypt-input').addEventListener('click', function () {
      el('encrypt-input').value = '';
      updateEncryptCharCount();
    });

    el('opt-encrypt-self').addEventListener('change', function () {
      state.userTouchedSelfCheckbox = true;
      syncEncryptCheckboxes();
    });
    el('opt-encrypt-recipients').addEventListener('change', function () {
      state.userTouchedRecipientsCheckbox = true;
      syncEncryptCheckboxes();
    });
    el('encrypt-sym-password').addEventListener('input', syncEncryptCheckboxes);
    el('btn-toggle-encrypt-sym').addEventListener('click', function () {
      togglePasswordVisibility('encrypt-sym-password', 'btn-toggle-encrypt-sym');
    });

    el('btn-encrypt-run').addEventListener('click', handleEncrypt);
    el('btn-copy-encrypt-output').addEventListener('click', function () {
      copyTextToClipboard(el('encrypt-output').value, 'Encrypted PGP Message');
    });
    el('btn-download-encrypt-output').addEventListener('click', function () {
      downloadTextFile(el('encrypt-output').value, 'encrypted-message.pgp.asc');
    });
    el('btn-send-to-decrypt').addEventListener('click', function () {
      const ciphertext = el('encrypt-output').value;
      if (!ciphertext) {
        showToast('Encrypt a message first.', 'warn');
        return;
      }
      clearDecryptBinaryState();
      el('decrypt-input').value = ciphertext;
      if (el('encrypt-sym-password').value && !el('decrypt-sym-password').value) {
        el('decrypt-sym-password').value = el('encrypt-sym-password').value;
      }
      switchTab('decrypt');
      showToast('Copied ciphertext into Decrypt input.', 'info');
    });
    el('btn-clear-encrypt-output').addEventListener('click', function () {
      el('encrypt-output').value = '';
      setStatus('encrypt-status', '', 'info');
    });

    // Decrypt tab
    el('decrypt-input').addEventListener('input', clearDecryptBinaryState);
    el('decrypt-input').addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        handleDecrypt();
      }
    });

    el('btn-load-decrypt-file').addEventListener('click', function () {
      el('decrypt-file-input').click();
    });
    el('decrypt-file-input').addEventListener('change', async function (e) {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        const bytes = await readFileAsBytes(file);
        const asText = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        if (asText.includes('-----BEGIN PGP MESSAGE-----')) {
          clearDecryptBinaryState();
          el('decrypt-input').value = asText;
        } else {
          state.decryptBinaryBytes = bytes;
          state.decryptBinaryFilename = file.name;
          el('decrypt-input').value = '';
          const badge = el('decrypt-binary-badge');
          badge.textContent =
            'Binary PGP file loaded: ' + file.name + ' (' + bytes.length.toLocaleString() + ' bytes)';
          badge.classList.remove('hidden');
        }
        showToast('Loaded encrypted file: ' + file.name, 'info');
      } catch (err) {
        setStatus('decrypt-status', err.message, 'error');
      }
      e.target.value = '';
    });

    el('btn-clear-decrypt-input').addEventListener('click', function () {
      el('decrypt-input').value = '';
      clearDecryptBinaryState();
    });
    el('btn-toggle-decrypt-sym').addEventListener('click', function () {
      togglePasswordVisibility('decrypt-sym-password', 'btn-toggle-decrypt-sym');
    });
    el('btn-decrypt-run').addEventListener('click', handleDecrypt);
    el('btn-copy-decrypt-output').addEventListener('click', function () {
      copyTextToClipboard(el('decrypt-output').value, 'Decrypted Plaintext');
    });
    el('btn-download-decrypt-output').addEventListener('click', function () {
      downloadTextFile(el('decrypt-output').value, 'decrypted-message.txt');
    });
    el('btn-clear-decrypt-output').addEventListener('click', function () {
      el('decrypt-output').value = '';
      setStatus('decrypt-status', '', 'info');
      renderSignatureBanner('decrypt-sig-banner', [], '');
    });

    // Sign & Verify tab
    el('btn-sign-run').addEventListener('click', handleCleartextSign);
    el('btn-clear-sign').addEventListener('click', function () {
      el('sign-input').value = '';
      el('sign-output').value = '';
      setStatus('sign-status', '', 'info');
    });
    el('btn-copy-sign-output').addEventListener('click', function () {
      copyTextToClipboard(el('sign-output').value, 'Signed Cleartext Message');
    });
    el('btn-send-to-verify').addEventListener('click', function () {
      const signed = el('sign-output').value;
      if (!signed) {
        showToast('Sign a message first.', 'warn');
        return;
      }
      el('verify-input').value = signed;
      showToast('Copied signed message into Verify input.', 'info');
    });
    el('btn-verify-run').addEventListener('click', handleCleartextVerify);
    el('btn-clear-verify').addEventListener('click', function () {
      el('verify-input').value = '';
      el('verify-output').value = '';
      setStatus('verify-status', '', 'info');
      renderSignatureBanner('verify-sig-banner', [], '');
    });

    // Generate Keys tab
    el('btn-toggle-keygen-pass').addEventListener('click', function () {
      const p1 = el('keygen-passphrase');
      const p2 = el('keygen-passphrase-confirm');
      const btn = el('btn-toggle-keygen-pass');
      const show = p1.type === 'password';
      p1.type = show ? 'text' : 'password';
      p2.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show';
    });
    el('btn-keygen-run').addEventListener('click', handleGenerateKeypair);
    el('btn-copy-gen-public').addEventListener('click', function () {
      copyTextToClipboard(el('keygen-public-out').value, 'Generated Public Key');
    });
    el('btn-download-gen-public').addEventListener('click', function () {
      downloadTextFile(el('keygen-public-out').value, 'public-key.asc');
    });
    el('btn-copy-gen-private').addEventListener('click', function () {
      copyTextToClipboard(el('keygen-private-out').value, 'Generated Private Key');
    });
    el('btn-download-gen-private').addEventListener('click', function () {
      downloadTextFile(el('keygen-private-out').value, 'private-key.asc');
    });
    el('btn-copy-gen-revocation').addEventListener('click', function () {
      copyTextToClipboard(el('keygen-revocation-out').value, 'Revocation Certificate');
    });
    el('btn-download-gen-revocation').addEventListener('click', function () {
      downloadTextFile(el('keygen-revocation-out').value, 'revocation-certificate.asc');
    });
    el('btn-load-generated-keyring').addEventListener('click', async function () {
      if (!state.lastGeneratedKeypair) return;
      el('private-key-input').value = state.lastGeneratedKeypair.privateKey;
      el('private-key-passphrase').value = state.lastGeneratedKeypair.passphrase || '';
      state.userTouchedSelfCheckbox = false;
      await parsePrivateKeyInput();
      switchTab('encrypt');
      showToast('Loaded generated Private Key into your active keyring.', 'success');
    });

    updateEncryptCharCount();
    syncEncryptCheckboxes();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bindUI);
  } else {
    bindUI();
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
