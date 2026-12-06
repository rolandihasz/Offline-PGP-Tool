# Offline OpenPGP Workbench

A **100% browser-only, offline OpenPGP encryption and decryption tool** powered locally by **OpenPGP.js v6.3.3** and your browser's native **WebCrypto API (`SubtleCrypto`)** — no Java, no Python, no local server, and no internet connection required.

## How to Use Offline (Two Options)

1. **Open from this folder**: Double-click `index.html` in Chrome, Edge, Firefox, Brave, or Safari (`file:///.../index.html`).
2. **Single-file portable edition**: Copy `offline-pgp-standalone.html` (~475 KB) to a USB drive or air-gapped computer and double-click it in any modern browser. Everything (HTML, CSS, app logic, and OpenPGP.js v6.3.3) is self-contained inside that one file.

## Features

- **Paste Your Private Key for Both Encrypt & Decrypt**:
  - OpenPGP private key blocks (`-----BEGIN PGP PRIVATE KEY BLOCK-----`) embed their public key material.
  - Pasting your private key immediately inspects its User ID, Key ID, Fingerprint, Algorithm, Creation/Expiration date, and Lock status (without even entering your passphrase).
  - **Encrypt to Yourself** directly from your pasted Private Key, or **Copy / Download your Public Key (`.asc`)** in one click.
  - **Decrypt** incoming PGP messages (ASCII-armored `.asc` or binary `.gpg`/`.pgp` files) using passphrase-protected or unprotected private keys, with automatic signature verification and clear Key ID mismatch diagnostics.
- **Recipient / Sender Public Keys**: Paste one or multiple `-----BEGIN PGP PUBLIC KEY BLOCK-----` entries (including multi-key GnuPG exports) to encrypt to others, optionally also encrypting to your own key and signing with your private key.
- **Cleartext Sign & Verify**: Produce and verify `-----BEGIN PGP SIGNED MESSAGE-----` blocks offline.
- **Symmetric Encryption (AES-256)**: Optional password-only OpenPGP encryption/decryption without keys.
- **Offline Keypair Generator**: Generate fresh Curve25519/Ed25519 (recommended, GnuPG-compatible) or RSA 4096/2048 keypairs plus revocation certificates directly in RAM.

## Offline Security Architecture

- **Network Sandbox (`Content-Security-Policy`)**: Both `index.html` and `offline-pgp-standalone.html` enforce `default-src 'none'; connect-src 'none'; form-action 'none'; object-src 'none'`, blocking outbound `fetch`, `XHR`, `WebSocket`, and form submissions at the browser engine level.
- **RAM-Only (Zero Persistence)**: Private keys, passphrases, and messages are never written to `localStorage`, `sessionStorage`, `IndexedDB`, or cookies. Use the **Wipe All Memory** button in the top bar when done.
- **Integrity-Verified Cryptography**: `vendor/openpgp.min.js` is extracted from the official `openpgp@6.3.3` npm tarball verified against its pinned SHA-512 SRI hash.

### Recommended Operational Hygiene
- Open the HTML file in a **Private / Incognito** browser window with third-party extensions disabled (and optionally with Wi-Fi / Ethernet disconnected).
- Protect your private keys with a strong passphrase and store your revocation certificate offline.
- Click **Wipe All Memory** and close the tab when finished.

## Rebuilding & Verifying Locally (Optional, for Developers)

Requires only Node.js (zero npm dependencies / no `node_modules`):

```powershell
# Re-verify openpgp@6.3.3 SHA-512 hash and rebuild offline-pgp-standalone.html
node scripts/setup-and-build.mjs

# Run static security/CSP/DOM audit + end-to-end OpenPGP cryptographic test suite
node tests/verify.mjs
```
