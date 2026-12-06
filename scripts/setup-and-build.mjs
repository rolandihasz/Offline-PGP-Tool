import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const OPENPGP_VERSION = '6.3.3';
const TARBALL_URL = `https://registry.npmjs.org/openpgp/-/openpgp-${OPENPGP_VERSION}.tgz`;
const EXPECTED_INTEGRITY =
  'sha512-W0foQI+Zb7/TCy7Z50gqZejYe3oJkiZJ9OSV4ImuRT8MmoKOJhtAMvRm6w9STlyYluLiuezG7+0Qdqbcmmx7ig==';

const VENDOR_DIR = path.join(ROOT_DIR, 'vendor');
const VENDOR_JS_PATH = path.join(VENDOR_DIR, 'openpgp.min.js');
const VENDOR_LICENSE_PATH = path.join(VENDOR_DIR, 'OPENPGP-LICENSE.txt');

const INDEX_HTML_PATH = path.join(ROOT_DIR, 'index.html');
const STYLES_CSS_PATH = path.join(ROOT_DIR, 'styles.css');
const APP_JS_PATH = path.join(ROOT_DIR, 'app.js');
const STANDALONE_HTML_PATH = path.join(ROOT_DIR, 'offline-pgp-standalone.html');

function downloadBuffer(url, maxRedirects = 5) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, (res) => {
      if (
        res.statusCode &&
        res.statusCode >= 300 &&
        res.statusCode < 400 &&
        res.headers.location
      ) {
        res.resume();
        if (maxRedirects <= 0) {
          reject(new Error(`Too many redirects downloading ${url}`));
          return;
        }
        const nextUrl = new URL(res.headers.location, url).toString();
        resolve(downloadBuffer(nextUrl, maxRedirects - 1));
        return;
      }

      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`Failed to download ${url}: HTTP ${res.statusCode}`));
        return;
      }

      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.on('error', reject);
  });
}

function extractTarEntries(tarBuffer, targetNames) {
  const found = new Map();
  let offset = 0;

  while (offset + 512 <= tarBuffer.length) {
    const header = tarBuffer.subarray(offset, offset + 512);
    const rawName = header.subarray(0, 100).toString('utf8').replace(/\0.*$/, '');
    if (!rawName) {
      break;
    }

    const prefix = header.subarray(345, 500).toString('utf8').replace(/\0.*$/, '');
    const fullName = prefix ? `${prefix}/${rawName}` : rawName;
    const sizeOctal = header.subarray(124, 136).toString('utf8').replace(/\0.*$/, '').trim();
    const size = parseInt(sizeOctal, 8) || 0;
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;

    if (targetNames.includes(fullName)) {
      found.set(fullName, tarBuffer.subarray(dataStart, dataEnd));
    }

    offset = dataStart + Math.ceil(size / 512) * 512;
  }

  return found;
}

async function ensureVendorFiles() {
  if (fs.existsSync(VENDOR_JS_PATH) && fs.existsSync(VENDOR_LICENSE_PATH)) {
    const jsSize = fs.statSync(VENDOR_JS_PATH).size;
    console.log(`[vendor] Using existing vendor/openpgp.min.js (${jsSize.toLocaleString()} bytes)`);
    return;
  }

  console.log(`[vendor] Downloading openpgp@${OPENPGP_VERSION} from ${TARBALL_URL}...`);
  const tgzBuffer = await downloadBuffer(TARBALL_URL);

  const actualIntegrity =
    'sha512-' + crypto.createHash('sha512').update(tgzBuffer).digest('base64');

  if (actualIntegrity !== EXPECTED_INTEGRITY) {
    throw new Error(
      `SHA-512 integrity check FAILED for openpgp@${OPENPGP_VERSION}!\n` +
        `  Expected: ${EXPECTED_INTEGRITY}\n` +
        `  Actual:   ${actualIntegrity}`
    );
  }
  console.log(`[vendor] SHA-512 integrity verified: ${actualIntegrity}`);

  const tarBuffer = zlib.gunzipSync(tgzBuffer);
  const targets = ['package/dist/openpgp.min.js', 'package/LICENSE'];
  const entries = extractTarEntries(tarBuffer, targets);

  for (const name of targets) {
    if (!entries.has(name)) {
      throw new Error(`Expected tar entry missing in openpgp@${OPENPGP_VERSION}: ${name}`);
    }
  }

  fs.mkdirSync(VENDOR_DIR, { recursive: true });
  fs.writeFileSync(VENDOR_JS_PATH, entries.get('package/dist/openpgp.min.js'));
  fs.writeFileSync(VENDOR_LICENSE_PATH, entries.get('package/LICENSE'));

  console.log(
    `[vendor] Extracted vendor/openpgp.min.js (${entries.get('package/dist/openpgp.min.js').length.toLocaleString()} bytes)`
  );
  console.log(
    `[vendor] Extracted vendor/OPENPGP-LICENSE.txt (${entries.get('package/LICENSE').length.toLocaleString()} bytes)`
  );
}

function escapeClosingScriptTags(jsSource) {
  return jsSource.replace(/<\/script/gi, '<\\/script');
}

function buildStandaloneHtml() {
  const required = [INDEX_HTML_PATH, STYLES_CSS_PATH, VENDOR_JS_PATH, APP_JS_PATH];
  for (const filePath of required) {
    if (!fs.existsSync(filePath)) {
      throw new Error(`Missing required source file for standalone build: ${filePath}`);
    }
  }

  let html = fs.readFileSync(INDEX_HTML_PATH, 'utf8');
  const css = fs.readFileSync(STYLES_CSS_PATH, 'utf8');
  const openpgpJs = escapeClosingScriptTags(fs.readFileSync(VENDOR_JS_PATH, 'utf8'));
  const appJs = escapeClosingScriptTags(fs.readFileSync(APP_JS_PATH, 'utf8'));

  const cssTag = '<link rel="stylesheet" href="./styles.css">';
  const openpgpTag = '<script src="./vendor/openpgp.min.js"></script>';
  const appTag = '<script src="./app.js"></script>';

  if (!html.includes(cssTag)) {
    throw new Error(`Expected stylesheet link tag not found in index.html: ${cssTag}`);
  }
  if (!html.includes(openpgpTag)) {
    throw new Error(`Expected OpenPGP script tag not found in index.html: ${openpgpTag}`);
  }
  if (!html.includes(appTag)) {
    throw new Error(`Expected app script tag not found in index.html: ${appTag}`);
  }

  // Always use function replacers so $&, $$, $', etc. in minified JS are never interpreted.
  html = html.replace(cssTag, () => `<style>\n${css}\n</style>`);
  html = html.replace(openpgpTag, () => `<script>\n${openpgpJs}\n</script>`);
  html = html.replace(appTag, () => `<script>\n${appJs}\n</script>`);

  const openScripts = (html.match(/<script\b[^>]*>/gi) || []).length;
  const closeScripts = (html.match(/<\/script>/gi) || []).length;
  if (openScripts !== closeScripts || openScripts !== 2) {
    throw new Error(
      `Script tag balance check failed in standalone build: open=${openScripts}, close=${closeScripts}`
    );
  }

  fs.writeFileSync(STANDALONE_HTML_PATH, html, 'utf8');
  const outBytes = fs.statSync(STANDALONE_HTML_PATH).size;
  console.log(
    `[build] Generated offline-pgp-standalone.html (${outBytes.toLocaleString()} bytes, ${(outBytes / 1024).toFixed(1)} KB)`
  );
}

async function main() {
  await ensureVendorFiles();
  buildStandaloneHtml();
  console.log('[done] Offline OpenPGP Tool build complete.');
}

main().catch((err) => {
  console.error('[error]', err.message || err);
  process.exit(1);
});
