'use strict';

const ext = globalThis.browser ?? globalThis.chrome;

const $ = (id) => document.getElementById(id);

const statusBadge = $('status-badge');
const btnLock = $('btn-lock');
const btnFocusApp = $('btn-focus-app');
const viewDisconnected = $('view-disconnected');
const viewPairing = $('view-pairing');
const viewLocked = $('view-locked');
const viewUnlocked = $('view-unlocked');
const disconnectedMsg = $('disconnected-msg');
const pairingCodeEl = $('pairing-code');
const siteChip = $('site-chip');
const resultsCount = $('results-count');
const itemsList = $('items-list');
const searchInput = $('search-input');
const tabVault = $('tab-vault');
const tabGenerator = $('tab-generator');
const panelVault = $('panel-vault');
const panelGenerator = $('panel-generator');
const genOutput = $('gen-output');
const genStrength = $('gen-strength');
const genEntropy = $('gen-entropy');
const genLength = $('gen-length');
const genLengthVal = $('gen-length-val');
const genUpper = $('gen-upper');
const genLower = $('gen-lower');
const genNumbers = $('gen-numbers');
const genSymbols = $('gen-symbols');
const genAmbiguous = $('gen-ambiguous');
const toastEl = $('toast');

let activeTabId = null;
let activeTabUrl = '';
let pairingPollTimer = null;
let searchTimer = null;
let toastTimer = null;
let lastGenerated = '';

function sendBg(payload) {
  return new Promise((resolve) => {
    try {
      const usePromise = typeof globalThis.browser !== 'undefined' && typeof globalThis.browser.runtime?.sendMessage === 'function';
      if (usePromise) {
        globalThis.browser.runtime.sendMessage(payload).then(
          (res) => resolve(res && typeof res === 'object' ? res : { ok: false }),
          () => resolve({ ok: false, code: 'APP_NOT_RUNNING', message: 'Extensión desconectada.' }),
        );
        return;
      }
      const maybePromise = ext.runtime.sendMessage(payload, (res) => {
        if (ext.runtime?.lastError) {
          resolve({ ok: false, code: 'APP_NOT_RUNNING', message: ext.runtime.lastError.message || 'Extensión desconectada.' });
          return;
        }
        resolve(res && typeof res === 'object' ? res : { ok: false });
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(
          (res) => resolve(res && typeof res === 'object' ? res : { ok: false }),
          () => resolve({ ok: false, code: 'APP_NOT_RUNNING', message: 'Extensión desconectada.' }),
        );
      }
    } catch {
      resolve({ ok: false, code: 'APP_NOT_RUNNING', message: 'Error de mensajería.' });
    }
  });
}

function getActiveTab() {
  return new Promise((resolve) => {
    try {
      const usePromise = typeof globalThis.browser !== 'undefined' && typeof globalThis.browser.tabs?.query === 'function';
      if (usePromise) {
        globalThis.browser.tabs.query({ active: true, currentWindow: true }).then(
          (tabs) => resolve(Array.isArray(tabs) ? tabs[0] ?? null : null),
          () => resolve(null),
        );
        return;
      }
      const maybePromise = ext.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        resolve(Array.isArray(tabs) ? tabs[0] ?? null : null);
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then((tabs) => resolve(Array.isArray(tabs) ? tabs[0] ?? null : null), () => resolve(null));
      }
    } catch {
      resolve(null);
    }
  });
}

function sendTabMessage(tabId, message) {
  return new Promise((resolve) => {
    if (typeof tabId !== 'number') {
      resolve({ ok: false });
      return;
    }
    try {
      const usePromise = typeof globalThis.browser !== 'undefined' && typeof globalThis.browser.tabs?.sendMessage === 'function';
      if (usePromise) {
        globalThis.browser.tabs.sendMessage(tabId, message).then(
          (res) => resolve(res && typeof res === 'object' ? res : { ok: false }),
          () => resolve({ ok: false }),
        );
        return;
      }
      const maybePromise = ext.tabs.sendMessage(tabId, message, (res) => {
        if (ext.runtime?.lastError) {
          resolve({ ok: false });
          return;
        }
        resolve(res && typeof res === 'object' ? res : { ok: false });
      });
      if (maybePromise && typeof maybePromise.then === 'function') {
        maybePromise.then(
          (res) => resolve(res && typeof res === 'object' ? res : { ok: false }),
          () => resolve({ ok: false }),
        );
      }
    } catch {
      resolve({ ok: false });
    }
  });
}

function setToast(text, kind = '') {
  toastEl.textContent = text;
  toastEl.className = kind ? `toast ${kind}` : 'toast';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.textContent = 'ZeroVault v0.5.0 · Local sin red';
    toastEl.className = 'toast';
  }, 3000);
}

// TODO(#326-11): nmh_server does not currently expose a clipboard/copy action for arbitrary secrets
// (only get_fill_credential supports copyTotp: true). Once an NMH auto-clearing clipboard action
// exists, route password/secret copies here through it so OS clipboard auto-clear & vault-lock
// clearing apply to extension popup copies as well.
async function copyText(text, label) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    setToast(`${label} copiado`, 'ok');
  } catch {
    setToast(`No se pudo copiar ${label.toLowerCase()}`, 'err');
  }
}

function stopPairingPoll() {
  if (pairingPollTimer) {
    clearInterval(pairingPollTimer);
    pairingPollTimer = null;
  }
}

function showView(view, badgeText, badgeClass) {
  viewDisconnected.classList.add('hidden');
  viewPairing.classList.add('hidden');
  viewLocked.classList.add('hidden');
  viewUnlocked.classList.add('hidden');
  btnLock.classList.add('hidden');

  statusBadge.textContent = badgeText;
  statusBadge.className = `badge ${badgeClass}`;

  if (view === 'disconnected') viewDisconnected.classList.remove('hidden');
  if (view === 'pairing') viewPairing.classList.remove('hidden');
  if (view === 'locked') viewLocked.classList.remove('hidden');
  if (view === 'unlocked') {
    viewUnlocked.classList.remove('hidden');
    btnLock.classList.remove('hidden');
  }
}

function formatPairingCode(code) {
  const digits = String(code || '').replace(/\D/g, '').slice(0, 6);
  if (digits.length === 6) return `${digits.slice(0, 3)} ${digits.slice(3)}`;
  return digits || '--- ---';
}

function isWebUrl(url) {
  return typeof url === 'string' && (url.startsWith('http://') || url.startsWith('https://'));
}

function renderHostChip() {
  const q = searchInput.value.trim();
  if (q.length > 0) {
    siteChip.textContent = `Resultados para “${q}”`;
    return;
  }
  if (!isWebUrl(activeTabUrl)) {
    siteChip.textContent = 'Página no compatible';
    return;
  }
  try {
    const u = new URL(activeTabUrl);
    siteChip.textContent = u.hostname;
  } catch {
    siteChip.textContent = 'Sitio actual';
  }
}

function renderItems(items, emptyMessage) {
  while (itemsList.firstChild) itemsList.removeChild(itemsList.firstChild);
  const list = Array.isArray(items) ? items : [];
  resultsCount.textContent = String(list.length);

  if (list.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty-state';
    empty.textContent = emptyMessage;
    itemsList.appendChild(empty);
    return;
  }

  for (const item of list) {
    const card = document.createElement('article');
    card.className = 'item-card';

    const meta = document.createElement('div');
    meta.className = 'item-meta';

    const textWrap = document.createElement('div');
    textWrap.className = 'item-text';

    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = item.title || item.primaryUrl || 'Sin título';

    const sub = document.createElement('div');
    sub.className = 'item-sub';
    sub.textContent = item.username || '(sin usuario)';

    textWrap.appendChild(title);
    textWrap.appendChild(sub);
    meta.appendChild(textWrap);

    if (item.hasTotp) {
      const badge = document.createElement('span');
      badge.className = 'badge badge-secure';
      badge.textContent = '2FA';
      meta.appendChild(badge);
    }

    const actions = document.createElement('div');
    actions.className = 'item-actions';

    const btnFill = document.createElement('button');
    btnFill.type = 'button';
    btnFill.className = 'mini-btn primary';
    btnFill.textContent = 'Rellenar';
    btnFill.disabled = !isWebUrl(activeTabUrl);
    btnFill.addEventListener('click', () => void handleFill(item, 'all'));

    const btnUser = document.createElement('button');
    btnUser.type = 'button';
    btnUser.className = 'mini-btn';
    btnUser.textContent = 'Usuario';
    btnUser.addEventListener('click', () => void copyText(item.username || '', 'Usuario'));

    const btnPass = document.createElement('button');
    btnPass.type = 'button';
    btnPass.className = 'mini-btn';
    btnPass.textContent = 'Clave';
    btnPass.addEventListener('click', () => void handleCopySecret(item, 'password'));

    const btnTotp = document.createElement('button');
    btnTotp.type = 'button';
    btnTotp.className = item.hasTotp ? 'mini-btn totp' : 'mini-btn';
    btnTotp.textContent = '2FA';
    btnTotp.disabled = !item.hasTotp;
    btnTotp.addEventListener('click', () => void handleCopySecret(item, 'totp'));

    actions.appendChild(btnFill);
    actions.appendChild(btnUser);
    actions.appendChild(btnPass);
    actions.appendChild(btnTotp);

    card.appendChild(meta);
    card.appendChild(actions);
    itemsList.appendChild(card);
  }
}

async function handleFill(item, mode) {
  const tabRes = await sendTabMessage(activeTabId, {
    action: 'zv_fill_from_popup',
    item,
    mode,
  });
  if (tabRes?.ok) {
    setToast('Credencial rellenada en la pestaña', 'ok');
    window.close();
    return;
  }

  // Fallback: request credential via Native Messaging and copy password + 2FA
  const res = await sendBg({
    action: 'get_fill_credential',
    itemId: item.id,
    url: activeTabUrl || item.primaryUrl || '',
    copyTotp: Boolean(item.hasTotp),
  });
  if (res?.ok && res.password) {
    await copyText(res.password, 'No se halló formulario · clave');
  } else {
    setToast(res?.message || 'No se pudo rellenar.', 'err');
  }
}

async function handleCopySecret(item, kind) {
  const url = isWebUrl(activeTabUrl) ? activeTabUrl : item.primaryUrl || '';
  const res = await sendBg({
    action: 'get_fill_credential',
    itemId: item.id,
    url,
    copyTotp: kind === 'totp',
  });
  if (!res?.ok) {
    if (res?.code === 'VAULT_LOCKED') {
      showView('locked', 'Bloqueada', 'badge-warning');
    }
    setToast(res?.message || 'No se pudo obtener la credencial.', 'err');
    return;
  }
  if (kind === 'totp') {
    if (res.totpCode) {
      await copyText(res.totpCode, 'Código 2FA');
    } else {
      setToast('Este elemento no tiene código 2FA', 'err');
    }
  } else if (res.password) {
    await copyText(res.password, 'Clave');
  }
}

async function loadSiteMatches() {
  renderHostChip();
  if (!isWebUrl(activeTabUrl)) {
    renderItems([], 'Abrí un sitio http(s) o usá el buscador para encontrar credenciales.');
    return;
  }
  const res = await sendBg({ action: 'get_matches', url: activeTabUrl });
  if (!res?.ok) {
    if (res?.code === 'VAULT_LOCKED') {
      showView('locked', 'Bloqueada', 'badge-warning');
      return;
    }
    if (res?.code === 'EXTENSION_UNAUTHORIZED') {
      await beginPairing();
      return;
    }
    renderItems([], res?.message || 'No se pudieron cargar coincidencias.');
    return;
  }
  renderItems(res.matches, 'No hay credenciales guardadas para este dominio.');
}

async function loadSearch(query) {
  renderHostChip();
  const q = query.trim();
  if (!q) {
    await loadSiteMatches();
    return;
  }
  const res = await sendBg({ action: 'search_items', query: q });
  if (!res?.ok) {
    if (res?.code === 'VAULT_LOCKED') {
      showView('locked', 'Bloqueada', 'badge-warning');
      return;
    }
    renderItems([], res?.message || 'Error al buscar.');
    return;
  }
  renderItems(res.items || res.matches || [], 'Sin resultados para esa búsqueda.');
}

function renderGeneratedSecret(value) {
  while (genOutput.firstChild) genOutput.removeChild(genOutput.firstChild);
  for (const ch of value) {
    const span = document.createElement('span');
    if (/\d/.test(ch)) span.className = 'ch-digit';
    else if (/[^a-zA-Z0-9]/.test(ch)) span.className = 'ch-symbol';
    else span.className = 'ch-letter';
    span.textContent = ch;
    genOutput.appendChild(span);
  }
}

function strengthLabel(strength) {
  switch (String(strength || '').toLowerCase()) {
    case 'strong':
    case 'very_strong':
    case 'verystrong':
      return { text: 'Fuerte', cls: 'badge-secure' };
    case 'good':
    case 'fair':
    case 'medium':
      return { text: 'Media', cls: 'badge-warning' };
    case 'weak':
      return { text: 'Débil', cls: 'badge-danger' };
    default:
      return { text: String(strength || '—'), cls: 'badge-muted' };
  }
}

async function runGenerator() {
  const options = {
    length: Number(genLength.value) || 20,
    uppercase: genUpper.checked,
    lowercase: genLower.checked,
    numbers: genNumbers.checked,
    symbols: genSymbols.checked,
    excludeAmbiguous: genAmbiguous.checked,
  };
  if (!options.uppercase && !options.lowercase && !options.numbers && !options.symbols) {
    genLower.checked = true;
    options.lowercase = true;
  }
  genLengthVal.textContent = String(options.length);

  const res = await sendBg({ action: 'generate_password', options });
  if (!res?.ok) {
    setToast(res?.message || 'No se pudo generar contraseña.', 'err');
    return;
  }
  const secret = res.generated || res;
  const value = typeof secret.value === 'string' ? secret.value : '';
  lastGenerated = value;
  renderGeneratedSecret(value || '—');
  const sl = strengthLabel(secret.strength);
  genStrength.textContent = sl.text;
  genStrength.className = `badge ${sl.cls}`;
  genEntropy.textContent = typeof secret.entropyBits === 'number'
    ? `${Math.round(secret.entropyBits)} bits`
    : '—';
}

function startPairingPoll() {
  stopPairingPoll();
  pairingPollTimer = setInterval(async () => {
    const res = await sendBg({ action: 'poll_handshake' });
    if (res?.ok && res.status === 'authorized') {
      stopPairingPoll();
      setToast('Extensión vinculada correctamente', 'ok');
      await bootstrap();
    } else if (res?.ok && res.status === 'rejected') {
      stopPairingPoll();
      setToast('Vinculación rechazada en ZeroVault', 'err');
      showView('disconnected', 'Rechazada', 'badge-danger');
      disconnectedMsg.textContent = 'La solicitud de vinculación fue rechazada. Podés reintentar.';
    }
  }, 2000);
}

async function beginPairing() {
  const hs = await sendBg({ action: 'handshake' });
  if (!hs?.ok) {
    if (hs?.code === 'APP_NOT_RUNNING') {
      showView('disconnected', 'Desconectada', 'badge-danger');
      disconnectedMsg.textContent = hs.message || 'Abrí ZeroVault en tu escritorio para continuar.';
      return;
    }
    if (hs?.code === 'EXTENSION_PAIRING_PENDING') {
      pairingCodeEl.textContent = formatPairingCode(hs.verificationCode);
      showView('pairing', 'Vinculando…', 'badge-accent');
      startPairingPoll();
      return;
    }
    showView('disconnected', 'Error', 'badge-danger');
    disconnectedMsg.textContent = hs?.message || 'No se pudo iniciar la vinculación.';
    return;
  }

  if (hs.status === 'pending') {
    pairingCodeEl.textContent = formatPairingCode(hs.verificationCode);
    showView('pairing', 'Vinculando…', 'badge-accent');
    startPairingPoll();
    return;
  }

  if (hs.status === 'authorized') {
    stopPairingPoll();
    await bootstrap();
  }
}

async function bootstrap() {
  stopPairingPoll();
  const tab = await getActiveTab();
  activeTabId = tab?.id ?? null;
  activeTabUrl = tab?.url ?? '';

  const ping = await sendBg({ action: 'ping' });
  if (!ping?.ok) {
    showView('disconnected', 'Sin conexión', 'badge-danger');
    disconnectedMsg.textContent = ping?.message || 'Abrí ZeroVault en tu escritorio para continuar.';
    return;
  }

  if (ping.pendingPairing && !ping.hasSession) {
    pairingCodeEl.textContent = formatPairingCode(ping.pendingPairing.verificationCode);
    showView('pairing', 'Vinculando…', 'badge-accent');
    const pollNow = await sendBg({ action: 'poll_handshake', requestId: ping.pendingPairing.requestId });
    if (pollNow?.ok && pollNow.status === 'authorized') {
      await bootstrap();
      return;
    }
    if (pollNow?.ok && pollNow.status === 'rejected') {
      showView('disconnected', 'Rechazada', 'badge-danger');
      disconnectedMsg.textContent = 'La solicitud fue rechazada. Pulsá Reintentar para vincular.';
      return;
    }
    startPairingPoll();
    return;
  }

  if (!ping.hasSession) {
    await beginPairing();
    return;
  }

  // Verify session via handshake/auth check if vault is unlocked
  if (!ping.unlocked) {
    const hs = await sendBg({ action: 'handshake' });
    if (hs?.ok && hs.status === 'pending') {
      pairingCodeEl.textContent = formatPairingCode(hs.verificationCode);
      showView('pairing', 'Vinculando…', 'badge-accent');
      startPairingPoll();
      return;
    }
    showView('locked', 'Bloqueada', 'badge-warning');
    return;
  }

  showView('unlocked', 'Desbloqueada', 'badge-secure');
  await loadSiteMatches();
}

// Event bindings
$('btn-retry-connect').addEventListener('click', () => void bootstrap());
$('btn-focus-app').addEventListener('click', () => void sendBg({ action: 'focus_app' }));
$('btn-unlock-open').addEventListener('click', () => void sendBg({ action: 'focus_app' }));

btnLock.addEventListener('click', async () => {
  const res = await sendBg({ action: 'lock_vault' });
  if (res?.ok) {
    showView('locked', 'Bloqueada', 'badge-warning');
    setToast('Bóveda bloqueada', 'ok');
  } else {
    setToast(res?.message || 'No se pudo bloquear.', 'err');
  }
});

$('btn-check-pairing').addEventListener('click', async () => {
  const res = await sendBg({ action: 'poll_handshake' });
  if (res?.ok && res.status === 'authorized') {
    stopPairingPoll();
    setToast('¡Vinculación confirmada!', 'ok');
    await bootstrap();
  } else if (res?.ok && res.status === 'pending') {
    setToast('Todavía esperando confirmación en ZeroVault');
  } else if (res?.ok && res.status === 'rejected') {
    stopPairingPoll();
    showView('disconnected', 'Rechazada', 'badge-danger');
    disconnectedMsg.textContent = 'La solicitud fue rechazada. Pulsá Reintentar.';
  } else {
    setToast(res?.message || 'Error al verificar', 'err');
  }
});

$('btn-reset-pairing').addEventListener('click', async () => {
  stopPairingPoll();
  await sendBg({ action: 'reset_pairing' });
  await bootstrap();
});

searchInput.addEventListener('input', () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => void loadSearch(searchInput.value), 180);
});

tabVault.addEventListener('click', () => {
  tabVault.classList.add('active');
  tabGenerator.classList.remove('active');
  panelVault.classList.remove('hidden');
  panelGenerator.classList.add('hidden');
});

tabGenerator.addEventListener('click', () => {
  tabGenerator.classList.add('active');
  tabVault.classList.remove('active');
  panelGenerator.classList.remove('hidden');
  panelVault.classList.add('hidden');
  if (!lastGenerated) void runGenerator();
});

genLength.addEventListener('input', () => {
  genLengthVal.textContent = String(genLength.value);
});
genLength.addEventListener('change', () => void runGenerator());
for (const toggle of [genUpper, genLower, genNumbers, genSymbols, genAmbiguous]) {
  toggle.addEventListener('change', () => void runGenerator());
}

$('btn-gen-refresh').addEventListener('click', () => void runGenerator());
$('btn-gen-copy').addEventListener('click', () => void copyText(lastGenerated, 'Contraseña'));

window.addEventListener('unload', () => stopPairingPoll());

void bootstrap();
