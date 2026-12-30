'use strict';

const ext = globalThis.browser ?? globalThis.chrome;

const NMH_HOST_NAME = 'com.zerovault.nmh';
const STORAGE_TOKEN_KEY = 'zv_session_token';
const STORAGE_PAIRING_KEY = 'zv_pending_pairing';
const STORAGE_PENDING_CAPTURES_KEY = 'zv_pending_captured_logins';
const STEP2_TTL_MS = 2 * 60 * 1000;
const CAPTURED_LOGIN_TTL_MS = 5 * 60 * 1000;
const CROSS_DOMAIN_REDIRECT_TTL_MS = 2 * 60 * 1000;
const RECENT_USERNAME_TTL_MS = 2 * 60 * 1000;
const LOGIN_SUBMIT_RATE_LIMIT_MS = 1500;
const PASSKEY_POLL_INTERVAL_MS = 400;
const PASSKEY_POLL_TIMEOUT_MS = 120_000;

const MULTIPART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'net.uk',
  'com.ar', 'org.ar', 'gov.ar', 'gob.ar', 'edu.ar', 'net.ar',
  'com.br', 'org.br', 'net.br', 'gov.br', 'edu.br',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
  'co.nz', 'org.nz', 'net.nz', 'govt.nz',
  'com.mx', 'org.mx', 'net.mx', 'gob.mx', 'edu.mx',
  'com.es', 'org.es', 'gob.es', 'edu.es',
  'co.in', 'net.in', 'org.in', 'gov.in',
  'com.co', 'org.co', 'gov.co', 'com.pe', 'com.cl', 'com.uy', 'com.ve', 'com.ec', 'com.py', 'com.bo',
  // Multi-tenant shared-hosting / dynamic-DNS public suffixes (align with PSL)
  'github.io', 'gitlab.io', 'bitbucket.io',
  'pages.dev', 'workers.dev', 'r2.dev',
  'vercel.app', 'netlify.app', 'herokuapp.com', 'onrender.com', 'fly.dev', 'railway.app',
  'glitch.me', 'replit.app', 'repl.co',
  'firebaseapp.com', 'web.app', 'appspot.com',
  'cloudfront.net', 'azurewebsites.net', 's3.amazonaws.com',
  'trycloudflare.com', 'duckdns.org', 'ngrok-free.app', 'ngrok.io',
  'myshopify.com', 'blogspot.com', 'wordpress.com', 'tumblr.com',
  'notion.site', 'framer.website', 'webflow.io', 'surge.sh',
]);

const PASSKEY_FALLBACK_CODES = new Set([
  'APP_NOT_RUNNING',
  'VAULT_LOCKED',
  'EXTENSION_UNAUTHORIZED',
  'NATIVE_MESSAGING_ERROR',
  'BRIDGE_ERROR',
  'UNKNOWN_ACTION',
  'NO_MATCHING_PASSKEY',
  'PASSKEY_FALLBACK',
  'PASSKEY_TIMEOUT',
]);

/** @type {Map<string, { itemId: string, title: string, username: string, origin: string, ts: number }>} */
const step2Memory = new Map();

/** @type {Map<string, { username: string, ts: number }>} */
const recentUsernameMemory = new Map();

/**
 * Pending captured credentials awaiting user save/update confirmation (memory + chrome.storage.session).
 * Never written to disk or logged.
 * @type {Map<string, { captureId: string, key: string, tabId: number | null, decision: 'save' | 'update', existingItemId: string | null, url: string, origin: string, hostname: string, title: string, username: string, password: string, ts: number }>}
 */
const pendingCaptureMemory = new Map();

/** @type {Map<string, Promise<unknown>>} */
const pendingSubmitInFlight = new Map();

/** @type {Map<string, number>} */
const loginSubmitLastTs = new Map();

const POPUP_ONLY_ACTIONS = new Set([
  'handshake',
  'poll_handshake',
  'poll_passkey_request',
  'search_items',
  'generate_password',
  'lock_vault',
  'reset_pairing',
  'approve_pairing',
]);

/**
 * Wraps browser/chrome storage.local.get cleanly for both Promise and callback APIs.
 * @param {string[]} keys
 * @returns {Promise<Record<string, unknown>>}
 */
function storageGet(keys) {
  return new Promise((resolve) => {
    try {
      const maybePromise = ext.storage.local.get(keys, (res) => {
        if (ext.runtime?.lastError) {
          resolve({});
          return;
        }
        resolve(res || {});
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then((res) => resolve(res || {}), () => resolve({}));
      }
    } catch {
      resolve({});
    }
  });
}

/**
 * @param {Record<string, unknown>} items
 * @returns {Promise<void>}
 */
function storageSet(items) {
  return new Promise((resolve) => {
    try {
      const maybePromise = ext.storage.local.set(items, () => resolve());
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(() => resolve(), () => resolve());
      }
    } catch {
      resolve();
    }
  });
}

/**
 * @param {string[]} keys
 * @returns {Promise<void>}
 */
function storageRemove(keys) {
  return new Promise((resolve) => {
    try {
      const maybePromise = ext.storage.local.remove(keys, () => resolve());
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(() => resolve(), () => resolve());
      }
    } catch {
      resolve();
    }
  });
}

/**
 * Wraps browser/chrome storage.session.get safely (RAM-only, ephemeral across redirects/SW restarts).
 * @param {string[]} keys
 * @returns {Promise<Record<string, unknown>>}
 */
function sessionStorageGet(keys) {
  return new Promise((resolve) => {
    try {
      const sessionArea = ext.storage?.session;
      if (!sessionArea || typeof sessionArea.get !== 'function') {
        resolve({});
        return;
      }
      const maybePromise = sessionArea.get(keys, (res) => {
        if (ext.runtime?.lastError) {
          resolve({});
          return;
        }
        resolve(res || {});
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then((res) => resolve(res || {}), () => resolve({}));
      }
    } catch {
      resolve({});
    }
  });
}

/**
 * @param {Record<string, unknown>} items
 * @returns {Promise<void>}
 */
function sessionStorageSet(items) {
  return new Promise((resolve) => {
    try {
      const sessionArea = ext.storage?.session;
      if (!sessionArea || typeof sessionArea.set !== 'function') {
        resolve();
        return;
      }
      const maybePromise = sessionArea.set(items, () => resolve());
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(() => resolve(), () => resolve());
      }
    } catch {
      resolve();
    }
  });
}

/**
 * @param {string[]} keys
 * @returns {Promise<void>}
 */
function sessionStorageRemove(keys) {
  return new Promise((resolve) => {
    try {
      const sessionArea = ext.storage?.session;
      if (!sessionArea || typeof sessionArea.remove !== 'function') {
        resolve();
        return;
      }
      const maybePromise = sessionArea.remove(keys, () => resolve());
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(() => resolve(), () => resolve());
      }
    } catch {
      resolve();
    }
  });
}

/**
 * Wraps ext.runtime.sendNativeMessage for both Promise (Firefox / MV3) and callback (Chrome) APIs.
 * @param {Record<string, unknown>} message
 * @returns {Promise<Record<string, unknown>>}
 */
function sendNativeRaw(message) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finishOk = (value) => {
      if (settled) return;
      settled = true;
      resolve(value && typeof value === 'object' ? value : { ok: false, code: 'NATIVE_MESSAGING_ERROR', message: 'Respuesta inválida del puente local.' });
    };
    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    try {
      const usePromise = typeof globalThis.browser !== 'undefined' && typeof globalThis.browser.runtime?.sendNativeMessage === 'function';
      if (usePromise) {
        globalThis.browser.runtime.sendNativeMessage(NMH_HOST_NAME, message).then(finishOk, finishErr);
        return;
      }

      const maybePromise = ext.runtime.sendNativeMessage(NMH_HOST_NAME, message, (response) => {
        if (ext.runtime?.lastError) {
          finishErr(new Error(ext.runtime.lastError.message || 'Native messaging error'));
          return;
        }
        finishOk(response);
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(finishOk, finishErr);
      }
    } catch (err) {
      finishErr(err);
    }
  });
}

/**
 * Normalizes transport/host errors into clean ZeroVault error objects.
 * @param {unknown} err
 * @returns {{ ok: false, code: string, message: string }}
 */
function normalizeNativeError(err) {
  const raw = err instanceof Error ? err.message : String(err ?? '');
  const lower = raw.toLowerCase();
  if (
    lower.includes('not found') ||
    lower.includes('disconnected') ||
    lower.includes('exited') ||
    lower.includes('no such file') ||
    lower.includes('connection refused') ||
    lower.includes('forbidden')
  ) {
    return {
      ok: false,
      code: 'APP_NOT_RUNNING',
      message: 'Abrí ZeroVault en tu escritorio para continuar.',
    };
  }
  return {
    ok: false,
    code: 'NATIVE_MESSAGING_ERROR',
    message: raw || 'No se pudo comunicar con ZeroVault.',
  };
}

/**
 * Detects the current browser label for pairing display in ZeroVault desktop.
 * @returns {string}
 */
function detectBrowserName() {
  const uaData = globalThis.navigator?.userAgentData;
  if (Array.isArray(uaData?.brands)) {
    const brands = uaData.brands.map((b) => String(b.brand || '').toLowerCase());
    if (brands.some((b) => b.includes('brave'))) return 'Brave';
    if (brands.some((b) => b.includes('edge'))) return 'Microsoft Edge';
    if (brands.some((b) => b.includes('opera'))) return 'Opera';
    if (brands.some((b) => b.includes('vivaldi'))) return 'Vivaldi';
    if (brands.some((b) => b.includes('chrome'))) return 'Google Chrome';
    if (brands.some((b) => b.includes('chromium'))) return 'Chromium';
  }
  const ua = String(globalThis.navigator?.userAgent || '');
  if (/Firefox\//i.test(ua)) return 'Firefox';
  if (/Edg\//i.test(ua)) return 'Microsoft Edge';
  if (/OPR\//i.test(ua)) return 'Opera';
  if (/Vivaldi\//i.test(ua)) return 'Vivaldi';
  if (/Brave/i.test(ua)) return 'Brave';
  if (/Chromium\//i.test(ua)) return 'Chromium';
  if (/Chrome\//i.test(ua)) return 'Google Chrome';
  return 'Navegador';
}

async function getStoredToken() {
  const data = await storageGet([STORAGE_TOKEN_KEY]);
  return typeof data[STORAGE_TOKEN_KEY] === 'string' && data[STORAGE_TOKEN_KEY].length > 0
    ? data[STORAGE_TOKEN_KEY]
    : null;
}

async function setStoredToken(token) {
  if (typeof token === 'string' && token.length > 0) {
    await storageSet({ [STORAGE_TOKEN_KEY]: token });
  } else {
    await storageRemove([STORAGE_TOKEN_KEY]);
  }
}

async function getPendingPairing() {
  const data = await storageGet([STORAGE_PAIRING_KEY]);
  const entry = data[STORAGE_PAIRING_KEY];
  if (
    entry &&
    typeof entry === 'object' &&
    typeof entry.requestId === 'string' &&
    typeof entry.verificationCode === 'string'
  ) {
    return entry;
  }
  return null;
}

async function setPendingPairing(entry) {
  if (entry && typeof entry.requestId === 'string' && typeof entry.verificationCode === 'string') {
    await storageSet({ [STORAGE_PAIRING_KEY]: entry });
  } else {
    await storageRemove([STORAGE_PAIRING_KEY]);
  }
}

/**
 * Sends a structured action to ZeroVault via Native Messaging.
 * Automatically injects the persisted sessionToken when present.
 * @param {string} action
 * @param {Record<string, unknown>} [params]
 * @param {{ includeToken?: boolean }} [opts]
 */
async function callNative(action, params = {}, opts = {}) {
  const includeToken = opts.includeToken !== false;
  const payload = { action, ...params };
  if (includeToken && !payload.sessionToken) {
    const token = await getStoredToken();
    if (token) {
      payload.sessionToken = token;
    }
  }

  let res;
  try {
    res = await sendNativeRaw(payload);
  } catch (err) {
    return normalizeNativeError(err);
  }

  if (res && res.ok === false && res.code === 'EXTENSION_UNAUTHORIZED') {
    if (includeToken && payload.sessionToken) {
      await setStoredToken(null);
    }
  }
  return res;
}

function parseOrigin(urlString) {
  if (typeof urlString !== 'string') return null;
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function pruneExpiredStep2() {
  const now = Date.now();
  for (const [key, entry] of step2Memory.entries()) {
    if (now - entry.ts > STEP2_TTL_MS) {
      step2Memory.delete(key);
    }
  }
}

function step2Key(tabId, origin) {
  if (typeof tabId !== 'number' || !origin) return null;
  return `${tabId}:${origin}`;
}

function captureKeyFor(tabId, origin) {
  if (typeof tabId === 'number') return `tab:${tabId}`;
  if (origin) return `origin:${origin}`;
  return null;
}

function generateCaptureId() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  return `cap_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
}

function extractHostname(urlString) {
  if (typeof urlString !== 'string') return '';
  try {
    return new URL(urlString).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function normalizeUsername(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function extractSimpleBaseDomain(hostname) {
  const host = String(hostname || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return '';
  if (host === 'localhost' || host.endsWith('.localhost') || /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':')) {
    return host;
  }
  const labels = host.split('.').filter(Boolean);
  if (labels.length <= 2) return host;
  const lastThree = `${labels[labels.length - 3]}.${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTIPART_PUBLIC_SUFFIXES.has(lastThree)) {
    return labels.length >= 4 ? `${labels[labels.length - 4]}.${lastThree}` : host;
  }
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTIPART_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3) {
    return `${labels[labels.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function pruneExpiredRecentUsernames() {
  const now = Date.now();
  for (const [key, entry] of recentUsernameMemory.entries()) {
    if (now - entry.ts > RECENT_USERNAME_TTL_MS) {
      recentUsernameMemory.delete(key);
    }
  }
}

function pruneExpiredCaptures() {
  const now = Date.now();
  let changed = false;
  for (const [key, entry] of pendingCaptureMemory.entries()) {
    if (!entry || typeof entry.ts !== 'number' || now - entry.ts > CAPTURED_LOGIN_TTL_MS) {
      if (entry && typeof entry === 'object') {
        entry.password = '';
      }
      pendingCaptureMemory.delete(key);
      changed = true;
    }
  }
  return changed;
}

async function persistPendingCaptures() {
  pruneExpiredCaptures();
  if (pendingCaptureMemory.size === 0) {
    await sessionStorageRemove([STORAGE_PENDING_CAPTURES_KEY]);
    return;
  }
  const serialized = {};
  for (const [key, entry] of pendingCaptureMemory.entries()) {
    serialized[key] = entry;
  }
  await sessionStorageSet({ [STORAGE_PENDING_CAPTURES_KEY]: serialized });
}

async function hydratePendingCaptures() {
  const data = await sessionStorageGet([STORAGE_PENDING_CAPTURES_KEY]);
  const stored = data[STORAGE_PENDING_CAPTURES_KEY];
  const now = Date.now();
  if (stored && typeof stored === 'object') {
    for (const [key, entry] of Object.entries(stored)) {
      if (
        entry &&
        typeof entry === 'object' &&
        typeof entry.captureId === 'string' &&
        typeof entry.password === 'string' &&
        entry.password.length > 0 &&
        typeof entry.ts === 'number' &&
        now - entry.ts <= CAPTURED_LOGIN_TTL_MS
      ) {
        if (!pendingCaptureMemory.has(key)) {
          pendingCaptureMemory.set(key, entry);
        }
      }
    }
  }
  if (pruneExpiredCaptures()) {
    await persistPendingCaptures();
  }
}

function sanitizeCaptureForUi(entry) {
  if (!entry) return null;
  return {
    captureId: entry.captureId,
    decision: entry.decision,
    existingItemId: entry.existingItemId || null,
    url: entry.url,
    origin: entry.origin,
    hostname: entry.hostname,
    title: entry.title,
    username: entry.username,
    ts: entry.ts,
  };
}

async function clearPendingCapture({ captureId, tabId, origin } = {}) {
  if (pendingCaptureMemory.size === 0) {
    await hydratePendingCaptures();
  }
  let removed = false;
  for (const [key, entry] of pendingCaptureMemory.entries()) {
    const matchId = Boolean(captureId && entry.captureId === captureId);
    const matchTab = typeof tabId === 'number' && entry.tabId === tabId;
    const matchOrigin = Boolean(origin && !captureId && typeof tabId !== 'number' && entry.origin === origin);
    if (matchId || matchTab || matchOrigin) {
      entry.password = '';
      pendingCaptureMemory.delete(key);
      removed = true;
    }
  }
  if (removed) {
    await persistPendingCaptures();
  }
}

async function clearAllPendingCaptures() {
  for (const entry of pendingCaptureMemory.values()) {
    if (entry && typeof entry === 'object') {
      entry.password = '';
    }
  }
  pendingCaptureMemory.clear();
  recentUsernameMemory.clear();
  await sessionStorageRemove([STORAGE_PENDING_CAPTURES_KEY]);
}

function findMatchingVaultItem(matches, origin, username, step2Entry) {
  if (!Array.isArray(matches) || matches.length === 0) return null;
  const normUser = normalizeUsername(username);
  if (normUser) {
    const exactOriginAndUser = matches.find(
      (m) => normalizeUsername(m.username) === normUser && parseOrigin(m.primaryUrl) === origin,
    );
    if (exactOriginAndUser) return exactOriginAndUser;
    const domainUser = matches.find((m) => normalizeUsername(m.username) === normUser);
    if (domainUser) return domainUser;
    return null;
  }
  if (step2Entry && typeof step2Entry.itemId === 'string') {
    const step2Match = matches.find((m) => m.id === step2Entry.itemId);
    if (step2Match) return step2Match;
  }
  if (matches.length === 1 && normalizeUsername(matches[0].username) === '' && parseOrigin(matches[0].primaryUrl) === origin) {
    return matches[0];
  }
  return null;
}

async function evaluateLoginFormSubmission(msg, sender, senderTabId, senderUrl, isContentScript) {
  const raw = msg.payload && typeof msg.payload === 'object' ? msg.payload : msg;
  const password = typeof raw.password === 'string' ? raw.password : '';
  if (password.length === 0) {
    return { ok: false, decision: 'noop', code: 'INVALID_CREDENTIAL', message: 'Contraseña vacía.' };
  }

  const rawUrl = !isContentScript && typeof raw.url === 'string' && raw.url.length > 0 ? raw.url : senderUrl;
  const origin = isContentScript
    ? (parseOrigin(sender?.origin) || parseOrigin(sender?.url) || parseOrigin(senderUrl))
    : (parseOrigin(sender?.origin) ||
      parseOrigin(sender?.url) ||
      parseOrigin(raw.origin) ||
      parseOrigin(rawUrl) ||
      parseOrigin(senderUrl));

  if (!origin) {
    return { ok: false, decision: 'noop', code: 'INVALID_ORIGIN', message: 'Origen inválido.' };
  }

  const url =
    parseOrigin(rawUrl) === origin
      ? rawUrl
      : parseOrigin(senderUrl) === origin
        ? senderUrl
        : origin;
  const hostname = extractHostname(url) || extractHostname(origin);

  pruneExpiredStep2();
  pruneExpiredRecentUsernames();
  const sKey = step2Key(senderTabId, origin);
  const step2Entry = sKey ? step2Memory.get(sKey) ?? null : null;
  const recentUserEntry = sKey ? recentUsernameMemory.get(sKey) ?? null : null;

  let username = typeof raw.username === 'string' ? raw.username.trim() : '';
  if (!username && step2Entry?.username) {
    username = step2Entry.username.trim();
  } else if (!username && recentUserEntry?.username) {
    username = recentUserEntry.username.trim();
  }

  const rawTitle = typeof raw.title === 'string' ? raw.title.trim().slice(0, 80) : '';
  const defaultTitle = rawTitle || hostname || 'Login';

  const matchRes = await callNative('get_matches', { url });
  if (!matchRes?.ok) {
    return {
      ok: false,
      decision: 'noop',
      code: matchRes?.code || 'BRIDGE_ERROR',
      message: matchRes?.message || 'No se pudo consultar ZeroVault.',
    };
  }

  const matches = Array.isArray(matchRes.matches) ? matchRes.matches : [];
  const existing = findMatchingVaultItem(matches, origin, username, step2Entry);

  let decision = 'save';
  let existingItemId = null;
  let finalTitle = defaultTitle;
  let finalUsername = username;

  if (existing) {
    const credRes = await callNative('get_fill_credential', {
      itemId: existing.id,
      url,
      copyTotp: false,
    });
    if (!credRes?.ok) {
      return {
        ok: false,
        decision: 'noop',
        code: credRes?.code || 'BRIDGE_ERROR',
        message: credRes?.message || 'No se pudo verificar la credencial existente.',
      };
    }
    if (typeof credRes.password === 'string' && credRes.password === password) {
      await clearPendingCapture({ tabId: senderTabId, origin });
      return { ok: true, decision: 'noop', reason: 'unchanged' };
    }
    decision = 'update';
    existingItemId = existing.id;
    finalTitle = existing.title || defaultTitle;
    finalUsername = username || existing.username || '';
  }

  const key = captureKeyFor(senderTabId, origin);
  const entry = {
    captureId: generateCaptureId(),
    key: key || `origin:${origin}`,
    tabId: typeof senderTabId === 'number' ? senderTabId : null,
    decision,
    existingItemId,
    url,
    origin,
    hostname,
    title: finalTitle,
    username: finalUsername,
    password,
    ts: Date.now(),
  };

  if (key) {
    pendingCaptureMemory.set(key, entry);
    await persistPendingCaptures();
  }

  return {
    ok: true,
    decision,
    capture: sanitizeCaptureForUi(entry),
  };
}

async function handleLoginFormSubmitted(msg, sender, senderTabId, senderUrl, isContentScript) {
  const raw = msg.payload && typeof msg.payload === 'object' ? msg.payload : msg;
  const origin = isContentScript
    ? (parseOrigin(sender?.origin) || parseOrigin(sender?.url) || parseOrigin(senderUrl))
    : (parseOrigin(sender?.origin) ||
      parseOrigin(sender?.url) ||
      parseOrigin(raw.origin) ||
      parseOrigin(raw.url) ||
      parseOrigin(senderUrl));
  if (!origin) {
    return { ok: false, decision: 'noop', code: 'INVALID_ORIGIN', message: 'Origen inválido.' };
  }

  const rateKey = `${typeof senderTabId === 'number' ? senderTabId : 'none'}:${origin}`;
  const now = Date.now();
  if (loginSubmitLastTs.size > 128) {
    for (const [k, ts] of loginSubmitLastTs.entries()) {
      if (now - ts > LOGIN_SUBMIT_RATE_LIMIT_MS * 4) {
        loginSubmitLastTs.delete(k);
      }
    }
  }
  const lastTs = loginSubmitLastTs.get(rateKey) || 0;
  if (now - lastTs < LOGIN_SUBMIT_RATE_LIMIT_MS) {
    return { ok: false, decision: 'noop', code: 'RATE_LIMITED', message: 'Demasiados intentos recientes.' };
  }
  loginSubmitLastTs.set(rateKey, now);

  const inFlightKey = captureKeyFor(senderTabId, origin);

  const task = evaluateLoginFormSubmission(msg, sender, senderTabId, senderUrl, isContentScript);
  if (inFlightKey) {
    pendingSubmitInFlight.set(inFlightKey, task);
  }
  try {
    return await task;
  } finally {
    if (inFlightKey && pendingSubmitInFlight.get(inFlightKey) === task) {
      pendingSubmitInFlight.delete(inFlightKey);
    }
  }
}

async function handleGetPendingCapturedLogin(msg, sender, senderTabId, senderUrl, isContentScript) {
  const currentOrigin = isContentScript
    ? (parseOrigin(sender?.origin) || parseOrigin(sender?.url) || parseOrigin(senderUrl))
    : (parseOrigin(sender?.origin) ||
      parseOrigin(sender?.url) ||
      parseOrigin(msg.origin) ||
      parseOrigin(senderUrl));
  const tabKey = typeof senderTabId === 'number' ? `tab:${senderTabId}` : null;
  const originKey = currentOrigin ? `origin:${currentOrigin}` : null;

  const inFlight = (tabKey && pendingSubmitInFlight.get(tabKey)) || (originKey && pendingSubmitInFlight.get(originKey));
  if (inFlight) {
    await Promise.race([inFlight.catch(() => null), sleep(2500)]);
  }

  await hydratePendingCaptures();

  let entry = (tabKey && pendingCaptureMemory.get(tabKey)) || (originKey && pendingCaptureMemory.get(originKey)) || null;
  if (!entry && currentOrigin) {
    for (const candidate of pendingCaptureMemory.values()) {
      if (candidate.origin === currentOrigin) {
        entry = candidate;
        break;
      }
    }
  }
  if (!entry) {
    return { ok: true, capture: null };
  }

  const age = Date.now() - entry.ts;
  if (entry.origin !== currentOrigin) {
    const sameTab = typeof senderTabId === 'number' && entry.tabId === senderTabId;
    if (!sameTab) {
      return { ok: true, capture: null };
    }
    const currentBase = extractSimpleBaseDomain(extractHostname(currentOrigin));
    const captureBase = extractSimpleBaseDomain(entry.hostname || extractHostname(entry.origin));
    const sameSite = Boolean(currentBase && captureBase && currentBase === captureBase);
    if (!sameSite && age > CROSS_DOMAIN_REDIRECT_TTL_MS) {
      await clearPendingCapture({ captureId: entry.captureId });
      return { ok: true, capture: null };
    }
  }

  return {
    ok: true,
    capture: sanitizeCaptureForUi(entry),
  };
}

async function handleSaveOrUpdateCapturedLogin(mode, msg, sender, senderTabId, senderUrl, isContentScript) {
  await hydratePendingCaptures();
  const raw = msg.payload && typeof msg.payload === 'object' ? msg.payload : msg;
  const captureId = typeof raw.captureId === 'string' && raw.captureId.length > 0 ? raw.captureId : null;
  const verifiedOrigin = parseOrigin(sender?.origin) || parseOrigin(sender?.url) || parseOrigin(senderUrl);

  let stored = null;
  if (captureId) {
    for (const candidate of pendingCaptureMemory.values()) {
      if (candidate.captureId === captureId) {
        if (
          !isContentScript ||
          (typeof senderTabId === 'number' && candidate.tabId === senderTabId) ||
          (verifiedOrigin && candidate.origin === verifiedOrigin)
        ) {
          stored = candidate;
        }
        break;
      }
    }
  }
  if (!stored && typeof senderTabId === 'number') {
    stored = pendingCaptureMemory.get(`tab:${senderTabId}`) ?? null;
  }
  if (!stored) {
    const fallbackOrigin = isContentScript
      ? verifiedOrigin
      : (parseOrigin(raw.origin) || parseOrigin(raw.url) || parseOrigin(senderUrl));
    if (fallbackOrigin) {
      stored = pendingCaptureMemory.get(`origin:${fallbackOrigin}`) ?? null;
    }
  }

  const url = isContentScript
    ? (stored?.url || (parseOrigin(senderUrl) ? senderUrl : ''))
    : ((typeof raw.url === 'string' && parseOrigin(raw.url) ? raw.url : null) ||
      stored?.url ||
      (parseOrigin(senderUrl) ? senderUrl : ''));
  const password = isContentScript
    ? (stored?.password || '')
    : (typeof raw.password === 'string' && raw.password.length > 0
      ? raw.password
      : stored?.password || '');
  const username =
    typeof raw.username === 'string' && raw.username.trim().length > 0
      ? raw.username.trim()
      : stored?.username || '';
  const title =
    typeof raw.title === 'string' && raw.title.trim().length > 0
      ? raw.title.trim()
      : stored?.title || extractHostname(url) || 'Login';
  const existingItemId =
    mode === 'update'
      ? (isContentScript
        ? (stored?.existingItemId || '')
        : (typeof raw.existingItemId === 'string' && raw.existingItemId.length > 0
          ? raw.existingItemId
          : stored?.existingItemId || ''))
      : '';

  if (!url || password.length === 0) {
    return {
      ok: false,
      code: 'INVALID_CREDENTIAL',
      message: 'Los datos capturados expiraron o están incompletos.',
    };
  }
  if (mode === 'update' && !existingItemId) {
    return {
      ok: false,
      code: 'INVALID_ITEM',
      message: 'Falta el identificador de la credencial a actualizar.',
    };
  }

  const nmhPayload = {
    url,
    title,
    username,
    password,
    ...(mode === 'update' ? { existingItemId } : {}),
  };

  const res = await callNative('save_or_update_login', nmhPayload);
  if (res?.ok) {
    const resolvedOrigin = stored?.origin || parseOrigin(url);
    await clearPendingCapture({ captureId: stored?.captureId || captureId, tabId: senderTabId, origin: resolvedOrigin });
    if (typeof senderTabId === 'number' && resolvedOrigin) {
      step2Memory.delete(`${senderTabId}:${resolvedOrigin}`);
      recentUsernameMemory.delete(`${senderTabId}:${resolvedOrigin}`);
    }
    return {
      ok: true,
      mode: mode === 'update' ? 'updated' : 'saved',
      itemId: res.itemId || existingItemId || null,
    };
  }

  if (res?.code === 'UNKNOWN_ACTION') {
    await clearPendingCapture({ captureId: stored?.captureId || captureId, tabId: senderTabId });
    return {
      ok: false,
      unsupported: true,
      code: 'UNKNOWN_ACTION',
      message: 'Abrí ZeroVault en tu escritorio para confirmar el guardado de esta credencial.',
    };
  }

  return res;
}

async function handleHandshake() {
  const existingToken = await getStoredToken();
  const browserName = detectBrowserName();
  const extensionId = String(ext.runtime?.id || '');

  const res = await callNative(
    'handshake',
    {
      browserName,
      extensionId,
      ...(existingToken ? { sessionToken: existingToken } : {}),
    },
    { includeToken: false },
  );

  if (res?.ok && res.status === 'authorized') {
    if (typeof res.sessionToken === 'string' && res.sessionToken.length > 0) {
      await setStoredToken(res.sessionToken);
    }
    await setPendingPairing(null);
    return { ...res, hasSession: Boolean(res.sessionToken || existingToken) };
  }

  if (res?.ok && res.status === 'pending' && typeof res.requestId === 'string') {
    if (existingToken) {
      await setStoredToken(null);
    }
    await setPendingPairing({
      requestId: res.requestId,
      verificationCode: String(res.verificationCode || ''),
      requestedAt: Date.now(),
    });
    return res;
  }

  if (res?.ok === false && res.code === 'EXTENSION_PAIRING_PENDING') {
    await setPendingPairing({
      requestId: String(res.requestId || ''),
      verificationCode: String(res.verificationCode || ''),
      requestedAt: Date.now(),
    });
  }

  return res;
}

async function handlePollHandshake(requestIdParam) {
  const pending = await getPendingPairing();
  const requestId = typeof requestIdParam === 'string' && requestIdParam.length > 0
    ? requestIdParam
    : pending?.requestId;

  if (!requestId) {
    return { ok: false, code: 'NO_PENDING_PAIRING', message: 'No hay ninguna vinculación pendiente.' };
  }

  const res = await callNative('poll_handshake', { requestId }, { includeToken: false });
  if (res?.ok && res.status === 'authorized' && typeof res.sessionToken === 'string') {
    await setStoredToken(res.sessionToken);
    await setPendingPairing(null);
    return res;
  }
  if (res?.ok && res.status === 'rejected') {
    await setPendingPairing(null);
    return res;
  }
  if (res?.ok && res.status === 'pending') {
    return {
      ...res,
      requestId,
      verificationCode: pending?.verificationCode || res.verificationCode || '',
    };
  }
  return res;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizePasskeyOutcome(res) {
  if (!res || typeof res !== 'object') {
    return { ok: false, fallback: true, code: 'BRIDGE_ERROR', message: 'Respuesta inválida de ZeroVault.' };
  }
  if (res.ok === true && res.result && typeof res.result === 'object') {
    return { ok: true, status: 'approved', result: res.result };
  }
  if (res.status === 'fallback' || res.fallback === true || res.code === 'PASSKEY_FALLBACK') {
    return {
      ok: false,
      status: 'fallback',
      fallback: true,
      code: 'PASSKEY_FALLBACK',
      message: typeof res.message === 'string' ? res.message : 'Usando autenticador del sistema.',
    };
  }
  if (res.status === 'rejected' || res.code === 'PASSKEY_REJECTED') {
    return {
      ok: false,
      status: 'rejected',
      fallback: false,
      code: 'PASSKEY_REJECTED',
      message: typeof res.message === 'string' ? res.message : 'Solicitud de Passkey rechazada.',
    };
  }
  if (res.ok === false) {
    const code = typeof res.code === 'string' ? res.code : 'PASSKEY_ERROR';
    const fallback = PASSKEY_FALLBACK_CODES.has(code);
    return { ...res, code, fallback };
  }
  return res;
}

async function handleWebAuthnCeremony(action, msg, sender) {
  if (sender?.origin === 'null') {
    return {
      ok: false,
      fallback: true,
      code: 'INVALID_ORIGIN',
      message: 'Origen opaco no permitido para WebAuthn.',
    };
  }
  // Prefer browser-process sender origin/url over content-script message origin.
  const isContentScript = Boolean(sender?.tab);
  const authoritativeOrigin = isContentScript
    ? (parseOrigin(sender?.origin) || parseOrigin(sender?.url) || parseOrigin(sender?.tab?.url))
    : (parseOrigin(sender?.origin) ||
      parseOrigin(sender?.url) ||
      parseOrigin(sender?.tab?.url) ||
      parseOrigin(msg.origin));

  if (!authoritativeOrigin) {
    return {
      ok: false,
      fallback: true,
      code: 'INVALID_ORIGIN',
      message: 'Origen inválido para WebAuthn.',
    };
  }

  const rawPayload = msg.payload && typeof msg.payload === 'object' ? msg.payload : {};
  const payload = { ...rawPayload };
  delete payload.origin;
  delete payload.sessionToken;

  const initial = await callNative(action, { ...payload, origin: authoritativeOrigin });
  if (!initial || initial.ok !== true || initial.status !== 'pending' || typeof initial.requestId !== 'string') {
    return normalizePasskeyOutcome(initial);
  }

  const requestId = initial.requestId;
  const deadline = Date.now() + PASSKEY_POLL_TIMEOUT_MS;

  while (Date.now() < deadline) {
    await sleep(PASSKEY_POLL_INTERVAL_MS);
    const poll = await callNative('poll_passkey_request', { requestId });
    if (poll?.ok === true && poll.status === 'pending') {
      continue;
    }
    return normalizePasskeyOutcome(poll);
  }

  return {
    ok: false,
    status: 'fallback',
    fallback: true,
    code: 'PASSKEY_TIMEOUT',
    message: 'Tiempo de espera agotado para aprobar la Passkey.',
  };
}

async function handleMessage(msg, sender) {
  if (!msg || typeof msg !== 'object') {
    return { ok: false, code: 'INVALID_MESSAGE', message: 'Mensaje inválido.' };
  }

  if (sender?.origin === 'null') {
    return { ok: false, code: 'INVALID_ORIGIN', message: 'Origen opaco no permitido.' };
  }

  const action = typeof msg.action === 'string' && msg.action.length > 0
    ? msg.action
    : typeof msg.type === 'string'
      ? msg.type
      : '';
  const isContentScript = Boolean(sender?.tab);

  if (isContentScript && POPUP_ONLY_ACTIONS.has(action)) {
    return {
      ok: false,
      code: 'POPUP_ONLY',
      message: 'Usá el popup de ZeroVault para esta acción.',
    };
  }

  // Content scripts must never override tabId or URL; derive strictly from browser-verified sender metadata.
  const senderTabId = isContentScript
    ? (typeof sender?.tab?.id === 'number' ? sender.tab.id : undefined)
    : (typeof msg.tabId === 'number' ? msg.tabId : sender?.tab?.id);
  const senderUrl = isContentScript
    ? (typeof sender?.url === 'string' && sender.url.length > 0
      ? sender.url
      : typeof sender?.tab?.url === 'string'
        ? sender.tab.url
        : '')
    : (typeof msg.url === 'string' && msg.url.length > 0
      ? msg.url
      : typeof msg.payload?.url === 'string' && msg.payload.url.length > 0
        ? msg.payload.url
        : typeof sender?.tab?.url === 'string'
          ? sender.tab.url
          : '');

  switch (action) {
    case 'ping': {
      const token = await getStoredToken();
      const pending = await getPendingPairing();
      const res = await callNative('ping', {}, { includeToken: false });
      return {
        ...res,
        hasSession: Boolean(token),
        pendingPairing: pending,
        browserName: detectBrowserName(),
      };
    }

    case 'handshake':
      return handleHandshake();

    case 'poll_handshake':
      return handlePollHandshake(msg.requestId);

    case 'webauthn_create':
    case 'webauthn_get':
      return handleWebAuthnCeremony(action, msg, sender);

    case 'poll_passkey_request': {
      if (typeof msg.requestId !== 'string' || msg.requestId.length === 0) {
        return { ok: false, code: 'INVALID_REQUEST', message: 'ID de solicitud Passkey inválido.' };
      }
      return callNative('poll_passkey_request', { requestId: msg.requestId });
    }

    case 'get_matches': {
      if (!senderUrl) {
        return { ok: true, matches: [] };
      }
      return callNative('get_matches', { url: senderUrl });
    }

    case 'get_fill_credential': {
      if (typeof msg.itemId !== 'string' || msg.itemId.length === 0) {
        return { ok: false, code: 'INVALID_ITEM', message: 'ID de elemento inválido.' };
      }
      if (!senderUrl) {
        return { ok: false, code: 'INVALID_URL', message: 'URL activa no disponible.' };
      }
      return callNative('get_fill_credential', {
        itemId: msg.itemId,
        url: senderUrl,
        copyTotp: Boolean(msg.copyTotp),
      });
    }

    case 'search_items': {
      const query = typeof msg.query === 'string' ? msg.query : '';
      return callNative('search_items', { query });
    }

    case 'generate_password': {
      const options = msg.options && typeof msg.options === 'object' ? msg.options : undefined;
      return callNative('generate_password', options ? { options } : {});
    }

    case 'LOGIN_FORM_SUBMITTED':
      return handleLoginFormSubmitted(msg, sender, senderTabId, senderUrl, isContentScript);

    case 'GET_PENDING_CAPTURED_LOGIN':
      return handleGetPendingCapturedLogin(msg, sender, senderTabId, senderUrl, isContentScript);

    case 'DISMISS_CAPTURED_LOGIN': {
      const origin = isContentScript
        ? (parseOrigin(sender?.origin) || parseOrigin(senderUrl))
        : (parseOrigin(msg.origin) || parseOrigin(sender?.origin) || parseOrigin(senderUrl));
      await clearPendingCapture({
        captureId: typeof msg.captureId === 'string' ? msg.captureId : null,
        tabId: senderTabId,
        origin,
      });
      return { ok: true };
    }

    case 'SAVE_CAPTURED_LOGIN':
      return handleSaveOrUpdateCapturedLogin('save', msg, sender, senderTabId, senderUrl, isContentScript);

    case 'UPDATE_CAPTURED_LOGIN':
      return handleSaveOrUpdateCapturedLogin('update', msg, sender, senderTabId, senderUrl, isContentScript);

    case 'TRACK_LOGIN_USERNAME': {
      pruneExpiredRecentUsernames();
      const origin = isContentScript
        ? (parseOrigin(sender?.origin) || parseOrigin(senderUrl))
        : (parseOrigin(sender?.origin) || parseOrigin(msg.origin) || parseOrigin(senderUrl));
      const username = typeof msg.username === 'string' ? msg.username.trim() : '';
      const key = step2Key(senderTabId, origin);
      if (key && username.length > 0 && username.length <= 256) {
        recentUsernameMemory.set(key, { username, ts: Date.now() });
      }
      return { ok: true };
    }

    case 'save_or_update_login': {
      if (!senderUrl || typeof msg.password !== 'string' || msg.password.length === 0) {
        return { ok: false, code: 'INVALID_CREDENTIAL', message: 'Datos de inicio de sesión incompletos.' };
      }
      const payload = {
        url: senderUrl,
        title: typeof msg.title === 'string' ? msg.title : '',
        username: typeof msg.username === 'string' ? msg.username : '',
        password: msg.password,
      };
      if (typeof msg.existingItemId === 'string' && msg.existingItemId.length > 0) {
        payload.existingItemId = msg.existingItemId;
      }
      return callNative('save_or_update_login', payload);
    }

    case 'lock_vault': {
      await clearAllPendingCaptures();
      return callNative('lock_vault');
    }

    case 'focus_app':
      return callNative('focus_app');

    case 'get_pending_step2': {
      pruneExpiredStep2();
      const origin = !isContentScript && typeof msg.origin === 'string' && msg.origin.length > 0
        ? msg.origin
        : (parseOrigin(sender?.origin) || parseOrigin(senderUrl));
      const key = step2Key(senderTabId, origin);
      if (!key) return { ok: true, entry: null };
      const entry = step2Memory.get(key) ?? null;
      return { ok: true, entry };
    }

    case 'set_pending_step2': {
      pruneExpiredStep2();
      const origin = !isContentScript && typeof msg.origin === 'string' && msg.origin.length > 0
        ? msg.origin
        : (parseOrigin(sender?.origin) || parseOrigin(senderUrl));
      const key = step2Key(senderTabId, origin);
      if (!key || typeof msg.itemId !== 'string' || msg.itemId.length === 0) {
        return { ok: false, code: 'INVALID_STEP2', message: 'No se pudo registrar el paso 2.' };
      }
      step2Memory.set(key, {
        itemId: msg.itemId,
        title: typeof msg.title === 'string' ? msg.title : '',
        username: typeof msg.username === 'string' ? msg.username : '',
        origin,
        ts: Date.now(),
      });
      return { ok: true };
    }

    case 'clear_pending_step2': {
      const origin = !isContentScript && typeof msg.origin === 'string' && msg.origin.length > 0
        ? msg.origin
        : (parseOrigin(sender?.origin) || parseOrigin(senderUrl));
      if (origin && typeof senderTabId === 'number') {
        step2Memory.delete(`${senderTabId}:${origin}`);
      } else if (typeof senderTabId === 'number') {
        const prefix = `${senderTabId}:`;
        for (const k of step2Memory.keys()) {
          if (k.startsWith(prefix)) step2Memory.delete(k);
        }
      }
      return { ok: true };
    }

    case 'reset_pairing': {
      await setStoredToken(null);
      await setPendingPairing(null);
      step2Memory.clear();
      await clearAllPendingCaptures();
      return { ok: true };
    }

    default:
      return { ok: false, code: 'UNKNOWN_ACTION', message: `Acción desconocida: ${String(action)}` };
  }
}

if (ext.tabs?.onUpdated) {
  ext.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo?.status !== 'complete') return;
    pruneExpiredCaptures();
    const tabKey = `tab:${tabId}`;
    const entry = pendingCaptureMemory.get(tabKey);
    if (!entry || (entry.decision !== 'save' && entry.decision !== 'update')) return;
    const currentOrigin = parseOrigin(tab?.url);
    if (entry.origin && currentOrigin && entry.origin !== currentOrigin) {
      const age = Date.now() - entry.ts;
      const currentBase = extractSimpleBaseDomain(extractHostname(currentOrigin));
      const captureBase = extractSimpleBaseDomain(entry.hostname || extractHostname(entry.origin));
      const sameSite = Boolean(currentBase && captureBase && currentBase === captureBase);
      if (!sameSite && age > CROSS_DOMAIN_REDIRECT_TTL_MS) {
        return;
      }
    }
    try {
      const maybePromise = ext.tabs.sendMessage(tabId, {
        type: 'PENDING_CAPTURED_LOGIN_READY',
        capture: sanitizeCaptureForUi(entry),
      });
      if (maybePromise && typeof maybePromise.catch === 'function') {
        maybePromise.catch(() => {});
      }
    } catch {
      // Content script may not be ready on restricted pages
    }
  });
}

if (ext.tabs?.onRemoved) {
  ext.tabs.onRemoved.addListener((tabId) => {
    const prefix = `${tabId}:`;
    for (const key of step2Memory.keys()) {
      if (key.startsWith(prefix)) {
        step2Memory.delete(key);
      }
    }
    for (const key of recentUsernameMemory.keys()) {
      if (key.startsWith(prefix)) {
        recentUsernameMemory.delete(key);
      }
    }
    for (const key of loginSubmitLastTs.keys()) {
      if (key.startsWith(prefix)) {
        loginSubmitLastTs.delete(key);
      }
    }
    void clearPendingCapture({ tabId });
  });
}

if (ext.runtime?.onMessage) {
  ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (ext.runtime.id && sender?.id && sender.id !== ext.runtime.id) {
      return false;
    }
    handleMessage(message, sender).then(
      (res) => sendResponse(res),
      (err) => sendResponse(normalizeNativeError(err)),
    );
    return true;
  });
}
