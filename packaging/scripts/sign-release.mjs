#!/usr/bin/env node
/**
 * Signs ZeroVault release artifacts (Ed25519 + SHA-256) and produces `latest.json`
 * compatible with `src-tauri/src/services/updater.rs`.
 *
 * Uses only Node.js built-ins: node:fs, node:crypto, node:path, node:os.
 *
 * Private key format (`~/.config/zerovault/updater-ed25519.key`, mode 0600):
 *   - 64 lowercase/uppercase hex characters (raw 32-byte Ed25519 seed), OR
 *   - Standard PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`).
 *
 * Usage example:
 *   node packaging/scripts/sign-release.mjs \
 *     --version 0.5.1 \
 *     --repo owner/ZeroVault \
 *     --notes "Security improvements and bug fixes" \
 *     --android-apk ./dist/ZeroVault-0.5.1-arm64.apk \
 *     --linux-bin ./dist/zerovault-linux-x86_64 \
 *     --windows-exe ./dist/ZeroVault-0.5.1-x64.exe \
 *     --out ./latest.json
 */

import fs from 'node:fs';
import crypto from 'node:crypto';
import path from 'node:path';
import os from 'node:os';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const DEFAULT_KEY_PATH = path.join(os.homedir(), '.config', 'zerovault', 'updater-ed25519.key');
const ALLOWED_HOSTS = new Set([
  'github.com',
  'objects.githubusercontent.com',
  'github-releases.githubusercontent.com',
  'release-assets.githubusercontent.com',
]);

function fail(message) {
  console.error(`Error: ${message}`);
  process.exit(1);
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) {
      fail(`Unexpected positional argument: ${token}`);
    }
    const key = token.slice(2);
    if (key === 'help') {
      args.help = true;
      continue;
    }
    const val = argv[i + 1];
    if (val === undefined || val.startsWith('--')) {
      fail(`Missing value for --${key}`);
    }
    args[key] = val;
    i += 1;
  }
  return args;
}

function validateVersion(raw) {
  const clean = raw.trim().replace(/^[vV]/, '');
  if (!/^\d+\.\d+\.\d+$/.test(clean)) {
    fail(`Invalid --version "${raw}". Expected strict major.minor.patch (e.g. 0.5.1).`);
  }
  return clean;
}

function validateRepo(raw) {
  const clean = raw.trim();
  const parts = clean.split('/');
  if (parts.length !== 2) {
    fail(`Invalid --repo "${raw}". Expected owner/repo.`);
  }
  for (const seg of parts) {
    if (
      !seg ||
      seg.length > 100 ||
      seg === '.' ||
      seg === '..' ||
      seg.includes('..') ||
      !/^[A-Za-z0-9._-]+$/.test(seg)
    ) {
      fail(`Invalid --repo segment "${seg}".`);
    }
  }
  return `${parts[0]}/${parts[1]}`;
}

function validateReleaseUrl(raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    fail(`Invalid asset URL: ${raw}`);
  }
  if (parsed.protocol !== 'https:') {
    fail(`Asset URL must use https://: ${raw}`);
  }
  if (!ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) {
    fail(`Asset URL host is not allowlisted: ${parsed.hostname}`);
  }
  if (parsed.username || parsed.password) {
    fail(`Asset URL must not contain userinfo: ${raw}`);
  }
  return raw.trim();
}

function loadPrivateKey(keyPath) {
  if (!fs.existsSync(keyPath)) {
    fail(`Signing key not found at ${keyPath}`);
  }
  const stat = fs.statSync(keyPath);
  if (!stat.isFile()) {
    fail(`Signing key path is not a regular file: ${keyPath}`);
  }
  if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) {
    fail(
      `Signing key ${keyPath} has insecure permissions (expected 0600; run: chmod 600 "${keyPath}")`
    );
  }
  const raw = fs.readFileSync(keyPath, 'utf8').trim();
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    const seed = Buffer.from(raw, 'hex');
    const der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
    seed.fill(0);
    try {
      return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    } finally {
      der.fill(0);
    }
  }
  if (raw.includes('BEGIN PRIVATE KEY')) {
    return crypto.createPrivateKey(raw);
  }
  fail(
    `Unsupported key format in ${keyPath}. Expected 64-char hex 32-byte Ed25519 seed or PKCS#8 PEM.`
  );
}

function signArtifact(privateKey, version, platform, filePath, url) {
  if (!fs.existsSync(filePath)) {
    fail(`Artifact not found for ${platform}: ${filePath}`);
  }
  const stat = fs.statSync(filePath);
  if (!stat.isFile()) {
    fail(`Artifact path is not a regular file for ${platform}: ${filePath}`);
  }

  const data = fs.readFileSync(filePath);
  const sha256 = crypto.createHash('sha256').update(data).digest('hex').toLowerCase();
  const safeUrl = validateReleaseUrl(url);
  const canonical = `zerovault-update-v1\n${version}\n${platform}\n${sha256}\n${safeUrl}`;
  const signature = crypto
    .sign(null, Buffer.from(canonical, 'utf8'), privateKey)
    .toString('hex')
    .toLowerCase();

  return {
    url: safeUrl,
    sha256,
    signature,
  };
}

function printUsage() {
  console.log(`Usage: node packaging/scripts/sign-release.mjs [options]

Required:
  --version <X.Y.Z>         Release version (strict major.minor.patch)
  --repo <owner/repo>       GitHub repository slug

Artifacts (at least one required):
  --android-apk <path>      Android ARM64 APK (key: android-arm64)
  --linux-bin <path>        Linux x86_64 binary (key: linux-x86_64)
  --windows-exe <path>      Windows x86_64 executable (key: windows-x86_64)

Optional:
  --android-url <https://>  Override release URL for android-arm64
  --linux-url <https://>    Override release URL for linux-x86_64
  --windows-url <https://>  Override release URL for windows-x86_64
  --notes <text>            Release notes text
  --pub-date <iso8601>      Publication timestamp (default: now UTC)
  --key <path>              Ed25519 private key path (default: ${DEFAULT_KEY_PATH})
  --out <path>              Output manifest path (default: ./latest.json)
`);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printUsage();
    return;
  }
  if (!args.version) fail('Missing required --version');
  if (!args.repo) fail('Missing required --repo');

  const version = validateVersion(args.version);
  const repo = validateRepo(args.repo);
  const keyPath = args.key ? path.resolve(args.key) : DEFAULT_KEY_PATH;
  const outPath = args.out ? path.resolve(args.out) : path.resolve('./latest.json');
  const pubDate = args['pub-date'] ? args['pub-date'].trim() : new Date().toISOString();
  const notes = typeof args.notes === 'string' ? args.notes : null;

  const targets = [
    { platform: 'android-arm64', file: args['android-apk'], urlOverride: args['android-url'] },
    { platform: 'linux-x86_64', file: args['linux-bin'], urlOverride: args['linux-url'] },
    { platform: 'windows-x86_64', file: args['windows-exe'], urlOverride: args['windows-url'] },
  ].filter((entry) => Boolean(entry.file));

  if (targets.length === 0) {
    fail('Provide at least one artifact (--android-apk, --linux-bin, or --windows-exe).');
  }

  const privateKey = loadPrivateKey(keyPath);
  const platforms = {};

  for (const target of targets) {
    const resolvedFile = path.resolve(target.file);
    const filename = path.basename(resolvedFile);
    const defaultUrl = `https://github.com/${repo}/releases/download/v${version}/${encodeURIComponent(filename)}`;
    const assetUrl = target.urlOverride ? target.urlOverride.trim() : defaultUrl;
    platforms[target.platform] = signArtifact(privateKey, version, target.platform, resolvedFile, assetUrl);
  }

  const manifest = {
    version,
    notes,
    pubDate,
    platforms,
  };

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  const pubDer = crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  const pubHex = pubDer.subarray(pubDer.length - 32).toString('hex');
  console.log(`Signed ${targets.length} platform artifact(s) for v${version} -> ${outPath}`);
  console.log(`Public key (hex): ${pubHex}`);
}

main();
