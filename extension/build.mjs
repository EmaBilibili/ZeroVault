#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const EXPECTED_CHROMIUM_EXTENSION_ID = 'nefehhefamjaofahjmgknfjnjkbopnfe';
const EXPECTED_VERSION = '0.5.0';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const SRC_DIR = path.join(__dirname, 'src');
const ICONS_DIR = path.join(__dirname, 'icons');
const DIST_DIR = path.join(__dirname, 'dist');

const SRC_FILES = [
  'background.js',
  'content.js',
  'page_webauthn.js',
  'popup.html',
  'popup.css',
  'popup.js',
];
const ICON_FILES = ['16.png', '32.png', '48.png', '128.png'];

const TARGETS = [
  {
    name: 'chromium',
    manifestFile: 'manifest.chromium.json',
    outDir: path.join(DIST_DIR, 'chromium'),
  },
  {
    name: 'firefox',
    manifestFile: 'manifest.firefox.json',
    outDir: path.join(DIST_DIR, 'firefox'),
  },
];

function fail(message) {
  console.error(`[build] ERROR: ${message}`);
  process.exit(1);
}

function assertExists(filePath, label) {
  if (!fs.existsSync(filePath)) {
    fail(`Missing ${label}: ${filePath}`);
  }
}

function deriveChromiumExtensionId(base64Key) {
  const der = Buffer.from(base64Key, 'base64');
  const hashHex = crypto.createHash('sha256').update(der).digest('hex').slice(0, 32);
  let id = '';
  for (const ch of hashHex) {
    id += String.fromCharCode(97 + parseInt(ch, 16));
  }
  return id;
}

function validateManifest(targetName, manifest) {
  if (manifest.manifest_version !== 3) {
    fail(`${targetName}: manifest_version must be 3`);
  }
  if (manifest.name !== 'ZeroVault') {
    fail(`${targetName}: unexpected name "${manifest.name}"`);
  }
  if (manifest.version !== EXPECTED_VERSION) {
    fail(`${targetName}: version must be "${EXPECTED_VERSION}", got "${manifest.version}"`);
  }

  const requiredPerms = ['nativeMessaging', 'activeTab', 'storage', 'clipboardWrite'];
  for (const perm of requiredPerms) {
    if (!Array.isArray(manifest.permissions) || !manifest.permissions.includes(perm)) {
      fail(`${targetName}: missing permission "${perm}"`);
    }
  }

  if (targetName === 'chromium') {
    if (!manifest.background || manifest.background.service_worker !== 'background.js') {
      fail('chromium: background.service_worker must be "background.js"');
    }
    if (typeof manifest.key !== 'string' || manifest.key.trim().length === 0) {
      fail('chromium: missing deterministic "key"');
    }
    const derivedId = deriveChromiumExtensionId(manifest.key);
    if (derivedId !== EXPECTED_CHROMIUM_EXTENSION_ID) {
      fail(
        `chromium: derived extension ID "${derivedId}" does not match expected "${EXPECTED_CHROMIUM_EXTENSION_ID}"`,
      );
    }
  } else if (targetName === 'firefox') {
    if (
      !manifest.background ||
      !Array.isArray(manifest.background.scripts) ||
      !manifest.background.scripts.includes('background.js')
    ) {
      fail('firefox: background.scripts must include "background.js"');
    }
    const gecko = manifest.browser_specific_settings?.gecko;
    if (!gecko || gecko.id !== 'zerovault@zerovault.app' || gecko.strict_min_version !== '109.0') {
      fail('firefox: invalid browser_specific_settings.gecko');
    }
  }

  if (!Array.isArray(manifest.content_scripts) || manifest.content_scripts.length === 0) {
    fail(`${targetName}: missing content_scripts`);
  }
  const hasWebAuthnWar =
    Array.isArray(manifest.web_accessible_resources) &&
    manifest.web_accessible_resources.some(
      (entry) =>
        entry &&
        Array.isArray(entry.resources) &&
        entry.resources.includes('page_webauthn.js') &&
        Array.isArray(entry.matches) &&
        entry.matches.includes('<all_urls>'),
    );
  if (!hasWebAuthnWar) {
    fail(`${targetName}: web_accessible_resources must expose "page_webauthn.js" for "<all_urls>"`);
  }
  if (!manifest.action || manifest.action.default_popup !== 'popup.html') {
    fail(`${targetName}: action.default_popup must be "popup.html"`);
  }
}

function checkZeroExternalUrls(filePath) {
  const content = fs.readFileSync(filePath, 'utf8');
  const matches = content.match(/https?:\/\/[^\s"'`)>]+/gi) ?? [];
  const forbidden = matches.filter((u) => !u.startsWith('http://www.w3.org/'));
  if (forbidden.length > 0) {
    fail(`External URL found in ${path.relative(__dirname, filePath)}: ${forbidden.join(', ')}`);
  }
}

function verifyDistFiles(target) {
  const manifestPath = path.join(target.outDir, 'manifest.json');
  assertExists(manifestPath, `${target.name} manifest.json`);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  validateManifest(target.name, manifest);

  for (const file of SRC_FILES) {
    assertExists(path.join(target.outDir, file), `${target.name} ${file}`);
  }
  for (const icon of ICON_FILES) {
    assertExists(path.join(target.outDir, 'icons', icon), `${target.name} icons/${icon}`);
  }
  for (const uiFile of ['content.js', 'page_webauthn.js', 'popup.html', 'popup.css', 'popup.js']) {
    checkZeroExternalUrls(path.join(target.outDir, uiFile));
  }
}

function buildTarget(target) {
  const srcManifestPath = path.join(__dirname, target.manifestFile);
  assertExists(srcManifestPath, target.manifestFile);

  let manifestRaw;
  let manifest;
  try {
    manifestRaw = fs.readFileSync(srcManifestPath, 'utf8');
    manifest = JSON.parse(manifestRaw);
  } catch (err) {
    fail(`Invalid JSON in ${target.manifestFile}: ${err.message}`);
  }

  validateManifest(target.name, manifest);

  fs.rmSync(target.outDir, { recursive: true, force: true });
  fs.mkdirSync(path.join(target.outDir, 'icons'), { recursive: true });

  fs.writeFileSync(
    path.join(target.outDir, 'manifest.json'),
    JSON.stringify(manifest, null, 2) + '\n',
    'utf8',
  );

  for (const file of SRC_FILES) {
    const srcPath = path.join(SRC_DIR, file);
    assertExists(srcPath, `src/${file}`);
    fs.copyFileSync(srcPath, path.join(target.outDir, file));
  }

  for (const icon of ICON_FILES) {
    const iconPath = path.join(ICONS_DIR, icon);
    assertExists(iconPath, `icons/${icon}`);
    fs.copyFileSync(iconPath, path.join(target.outDir, 'icons', icon));
  }

  verifyDistFiles(target);
  const extraInfo =
    target.name === 'chromium' ? `, id=${deriveChromiumExtensionId(manifest.key)}` : '';
  console.log(
    `[build] ${target.name}: OK -> ${path.relative(process.cwd(), target.outDir)} (v${manifest.version}, ${SRC_FILES.length + ICON_FILES.length + 1} files${extraInfo})`,
  );
}

for (const target of TARGETS) {
  buildTarget(target);
}
