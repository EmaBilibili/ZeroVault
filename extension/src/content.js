(() => {
  'use strict';

  if (globalThis.__zvContentLoaded) return;
  if (location.protocol !== 'http:' && location.protocol !== 'https:') return;
  // Bail out on opaque "null" origins (e.g., CSP sandbox allow-scripts) to avoid WebAuthn/autofill spoofing.
  if (location.origin === 'null') return;
  globalThis.__zvContentLoaded = true;

  const ext = globalThis.browser ?? globalThis.chrome;
  const ORIGIN = location.origin;

  const USER_HINT_RE = /(user|email|e-mail|mail|login|correo|usuario|account|identifier|signin|uid|telefono|phone|cuil|cuit|dni|doc|documento|rut|rfc|curp|legajo|socio|nro|n[uú]mero|cliente|cbu)/i;
  const SKIP_HINT_RE = /(search|buscar|captcha|otp|totp|2fa|coupon|promo|zip|postal|city|ciudad|card|cvv|iban)/i;
  const LOGIN_BTN_HINT_RE = /(log\s*in|sign\s*in|sign\s*up|register|submit|continue|next|enter|access|authenticate|iniciar\s*sesi[oó]n|ingresar|entrar|acceder|registr|crear\s*cuenta|continuar|siguiente|enviar|guardar|actualizar|cambiar\s*contrase|confirmar)/i;
  const NON_SUBMIT_BTN_RE = /(show|hide|reveal|toggle|visibility|mostrar|ocultar|ver\s+clave|ver\s+contrase|eye|clear|limpiar|cancel|cancelar|close|cerrar|back|volver|atr[aá]s|forgot|olvid|reset|recuperar|help|ayuda)/i;
  const NEW_PW_HINT_RE = /(new[-_\s]?pass|nueva|confirm|repeat|retype)/i;
  const SESSION_FALLBACK_KEY = 'zv_pending_submit_fallback';
  const SESSION_FALLBACK_TTL_MS = 30_000;
  const SUBMIT_DEDUPE_MS = 1_500;

  const MONOGRAM_PALETTE = [
    '#a87424',
    '#4b616e',
    '#2d746d',
    '#3f7858',
    '#9c5e31',
    '#9f4242',
    '#686158',
    '#846840',
  ];

  /** @type {HTMLInputElement | null} */
  let activeField = null;
  /** @type {HTMLDivElement | null} */
  let shieldHost = null;
  /** @type {ShadowRoot | null} */
  let shieldShadow = null;
  /** @type {HTMLButtonElement | null} */
  let shieldBtn = null;
  /** @type {HTMLDivElement | null} */
  let pickerEl = null;
  /** @type {HTMLDivElement | null} */
  let bannerHost = null;
  /** @type {ShadowRoot | null} */
  let bannerShadow = null;
  /** @type {HTMLDivElement | null} */
  let toastHost = null;
  /** @type {ShadowRoot | null} */
  let toastShadow = null;
  /** @type {HTMLDivElement | null} */
  let pillHost = null;
  /** @type {ShadowRoot | null} */
  let pillShadow = null;

  let pickerOpen = false;
  let scanTimer = null;
  let toastTimer = null;
  let bannerTimer = null;
  let searchTimer = null;
  let positioned = false;

  /** Pill state (in-memory only; never persisted to page storage) */
  let pillDismissed = false;
  let pillHiddenAfterFill = false;
  let pillHiddenForStep1 = false;
  let pillExpanded = false;
  let pillState = null; // 'unlocked' | 'locked' | null
  let pillRenderedKey = '';
  let pillCheckInFlight = false;
  let pillLastCheckTs = 0;
  let pillSearchQuery = '';
  let pillSearchSeq = 0;
  let cachedFaviconUrl = undefined;

  /** In-memory only (never persisted to page storage) */
  let trackedUsername = '';
  let trackedPassword = '';
  let lastFilled = null; // { itemId, title, username, passwordFilled, ts }
  let pendingStep2 = null; // { itemId, title, username, origin, ts }
  let cachedMatches = [];
  let cachedMatchesTs = 0;
  let activeBannerCapture = null; // { captureId, origin, ... } (never holds password)
  let lastSubmittedCred = null; // { origin, username, password, ts } (ephemeral dedupe, cleared quickly)
  let lastSubmittedClearTimer = null;
  let lastObservedHref = location.href;

  /**
   * Sends a message to background.js safely across Chromium & Firefox.
   * @param {Record<string, unknown>} payload
   * @returns {Promise<Record<string, unknown>>}
   */
  function bgSend(payload) {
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
        resolve({ ok: false, code: 'APP_NOT_RUNNING', message: 'No se pudo enviar el mensaje.' });
      }
    });
  }

  /**
   * Optional chrome.storage.session helpers (RAM-only, guarded for browsers/contexts where available).
   */
  function trySessionGet(keys) {
    return new Promise((resolve) => {
      try {
        const area = ext?.storage?.session;
        if (!area || typeof area.get !== 'function') {
          resolve({});
          return;
        }
        const maybePromise = area.get(keys, (res) => {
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

  function trySessionSet(items) {
    try {
      const area = ext?.storage?.session;
      if (!area || typeof area.set !== 'function') return;
      const maybePromise = area.set(items, () => {});
      if (maybePromise && typeof maybePromise.catch === 'function') {
        maybePromise.catch(() => {});
      }
    } catch {
      // Ignore if session storage is restricted in this context
    }
  }

  function trySessionRemove(keys) {
    try {
      const area = ext?.storage?.session;
      if (!area || typeof area.remove !== 'function') return;
      const maybePromise = area.remove(keys, () => {});
      if (maybePromise && typeof maybePromise.catch === 'function') {
        maybePromise.catch(() => {});
      }
    } catch {
      // Ignore if session storage is restricted in this context
    }
  }

  function isVisible(el) {
    if (!el || !(el instanceof HTMLInputElement)) return false;
    if (el.disabled || el.readOnly) return false;
    const type = (el.type || 'text').toLowerCase();
    if (type === 'hidden' || type === 'checkbox' || type === 'radio' || type === 'submit' || type === 'button' || type === 'file') {
      return false;
    }
    const style = getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || parseFloat(style.opacity || '1') === 0) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width >= 40 && rect.height >= 16;
  }

  function isPasswordField(el) {
    return isVisible(el) && (el.type || '').toLowerCase() === 'password';
  }

  function getLabelText(el) {
    const parts = [];
    if (el.id) {
      const esc = typeof CSS !== 'undefined' && typeof CSS.escape === 'function'
        ? CSS.escape(el.id)
        : el.id.replace(/["\\]/g, '\\$&');
      try {
        const root = typeof el.getRootNode === 'function' ? el.getRootNode() : document;
        const container = root && typeof root.querySelectorAll === 'function' ? root : document;
        const labels = container.querySelectorAll(`label[for="${esc}"]`);
        for (const lbl of labels) {
          if (lbl.textContent) parts.push(lbl.textContent.trim());
        }
      } catch {
        // Ignore invalid selector edge cases
      }
    }
    const wrap = el.closest?.('label');
    if (wrap && wrap.textContent) {
      parts.push(wrap.textContent.trim());
    }
    return parts.join(' ');
  }

  function hasPasswordFieldInScope(el) {
    const scope = el?.form || el?.closest?.('form') || document;
    const inputs = scope.querySelectorAll('input[type="password"]');
    for (const input of inputs) {
      if (isPasswordField(input)) return true;
    }
    return false;
  }

  function fieldHintString(el) {
    return [
      el.name || '',
      el.id || '',
      el.placeholder || '',
      el.getAttribute('aria-label') || '',
      el.getAttribute('autocomplete') || '',
      getLabelText(el),
    ].join(' ');
  }

  function isUsernameField(el) {
    if (!isVisible(el)) return false;
    const type = (el.type || 'text').toLowerCase();
    if (type === 'password') return false;
    if (type === 'email') return true;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (ac.includes('username') || ac.includes('email')) return true;
    if (type !== 'text' && type !== 'tel' && type !== 'number') return false;
    const hints = fieldHintString(el);
    if (SKIP_HINT_RE.test(hints) && !USER_HINT_RE.test(hints)) return false;
    if (USER_HINT_RE.test(hints)) return true;
    if (type === 'number' && hasPasswordFieldInScope(el) && !SKIP_HINT_RE.test(hints)) {
      return true;
    }
    return false;
  }

  function isLoginField(el) {
    return isPasswordField(el) || isUsernameField(el);
  }

  function getCandidateInputs(root = document) {
    return Array.from(root.querySelectorAll('input')).filter(isVisible);
  }

  function findFormPair(referenceEl) {
    const scope = referenceEl?.form || referenceEl?.closest?.('form') || document;
    const inputs = getCandidateInputs(scope);
    let pw = referenceEl && isPasswordField(referenceEl)
      ? referenceEl
      : inputs.find(isPasswordField) || null;

    let user = referenceEl && isUsernameField(referenceEl)
      ? referenceEl
      : null;

    if (!user && pw) {
      // Pick the closest username/email/text input before the password input
      const idx = inputs.indexOf(pw);
      const before = idx >= 0 ? inputs.slice(0, idx).reverse() : [];
      user = before.find(isUsernameField) || before.find((el) => {
        const t = (el.type || 'text').toLowerCase();
        return (t === 'text' || t === 'email' || t === 'tel' || t === 'number') && !SKIP_HINT_RE.test(fieldHintString(el));
      }) || null;
    }

    if (!user && !pw) {
      user = inputs.find(isUsernameField) || null;
    }

    return { user, pw };
  }

  /**
   * Uses the native HTMLInputElement.prototype.value setter so React/Vue/Svelte detect changes.
   * @param {HTMLInputElement} el
   * @param {string} value
   */
  function setNativeValue(el, value) {
    const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
    const prevValue = el.value;
    let nextValue = value;
    const applyRaw = (val) => {
      if (descriptor && typeof descriptor.set === 'function') {
        descriptor.set.call(el, val);
      } else {
        el.value = val;
      }
    };
    applyRaw(nextValue);
    // For numeric CUIL/CUIT/DNI inputs, strip separators if the browser rejected the formatted string.
    if ((el.type || '').toLowerCase() === 'number' && el.value === '' && /\d/.test(value) && /\D/.test(value)) {
      nextValue = value.replace(/\D+/g, '');
      applyRaw(nextValue);
    }
    // Reset React 15/16+ internal _valueTracker if present
    if (el._valueTracker && typeof el._valueTracker.setValue === 'function') {
      el._valueTracker.setValue(prevValue);
    }
    try {
      el.dispatchEvent(new InputEvent('input', { bubbles: true, cancelable: true, data: nextValue, inputType: 'insertText' }));
    } catch {
      el.dispatchEvent(new Event('input', { bubbles: true, cancelable: true }));
    }
    el.dispatchEvent(new Event('change', { bubbles: true, cancelable: true }));
  }

  function createSvgIcon(size, paths) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    for (const d of paths) {
      const p = document.createElementNS(ns, 'path');
      p.setAttribute('d', d);
      svg.appendChild(p);
    }
    return svg;
  }

  function createSvgVaultDial(size = 16, accent = true) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(ns, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('width', String(size));
    svg.setAttribute('height', String(size));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('aria-hidden', 'true');

    const outer = document.createElementNS(ns, 'circle');
    outer.setAttribute('cx', '12');
    outer.setAttribute('cy', '12');
    outer.setAttribute('r', '9.5');
    outer.setAttribute('stroke', 'currentColor');
    outer.setAttribute('stroke-width', '1.7');
    svg.appendChild(outer);

    if (size > 11) {
      const inner = document.createElementNS(ns, 'circle');
      inner.setAttribute('cx', '12');
      inner.setAttribute('cy', '12');
      inner.setAttribute('r', '5.8');
      inner.setAttribute('stroke', 'currentColor');
      inner.setAttribute('stroke-width', '1');
      inner.setAttribute('stroke-opacity', '0.42');
      svg.appendChild(inner);
    }

    const notchColor = accent ? '#e0a43b' : 'currentColor';
    const ticks = [
      { d: 'M12 2.5V5.5', stroke: notchColor, width: '2' },
      { d: 'M12 19V21.5', stroke: 'currentColor', width: '1.6' },
      { d: 'M2.5 12H5', stroke: 'currentColor', width: '1.6' },
      { d: 'M19 12H21.5', stroke: 'currentColor', width: '1.6' },
    ];
    for (const t of ticks) {
      const p = document.createElementNS(ns, 'path');
      p.setAttribute('d', t.d);
      p.setAttribute('stroke', t.stroke);
      p.setAttribute('stroke-width', t.width);
      p.setAttribute('stroke-linecap', 'round');
      svg.appendChild(p);
    }

    const keyhole = document.createElementNS(ns, 'circle');
    keyhole.setAttribute('cx', '12');
    keyhole.setAttribute('cy', '11');
    keyhole.setAttribute('r', '1.75');
    keyhole.setAttribute('fill', notchColor);
    svg.appendChild(keyhole);

    const slot = document.createElementNS(ns, 'path');
    slot.setAttribute('d', 'M12 12.6V15.4');
    slot.setAttribute('stroke', notchColor);
    slot.setAttribute('stroke-width', '1.7');
    slot.setAttribute('stroke-linecap', 'round');
    svg.appendChild(slot);

    return svg;
  }

  function createSvgClose(size = 15) {
    return createSvgIcon(size, ['M18 6L6 18', 'M6 6l12 12']);
  }

  function createSvgChevronDown(size = 13) {
    return createSvgIcon(size, ['M6 9l6 6 6-6']);
  }

  function createSvgSearch(size = 14) {
    const ns = 'http://www.w3.org/2000/svg';
    const svg = createSvgIcon(size, ['M21 21l-4.35-4.35']);
    const circle = document.createElementNS(ns, 'circle');
    circle.setAttribute('cx', '11');
    circle.setAttribute('cy', '11');
    circle.setAttribute('r', '7');
    svg.insertBefore(circle, svg.firstChild);
    return svg;
  }

  function getSameOriginFaviconUrl() {
    if (cachedFaviconUrl !== undefined) return cachedFaviconUrl;
    cachedFaviconUrl = null;
    try {
      const links = document.querySelectorAll('link[rel~="icon"]');
      for (const link of links) {
        const rawHref = link.getAttribute('href');
        if (!rawHref) continue;
        const parsed = new URL(rawHref, location.href);
        if (parsed.protocol === location.protocol && parsed.origin === location.origin) {
          cachedFaviconUrl = parsed.href;
          return cachedFaviconUrl;
        }
      }
    } catch {
      cachedFaviconUrl = null;
    }
    return cachedFaviconUrl;
  }

  function hashString(str) {
    let h = 0;
    for (let i = 0; i < str.length; i += 1) {
      h = (h * 31 + str.charCodeAt(i)) | 0;
    }
    return Math.abs(h);
  }

  function monogramText(label) {
    const clean = String(label || location.hostname || 'ZV').trim();
    const words = clean.split(/[\s._-]+/).filter(Boolean);
    if (words.length >= 2) {
      return `${words[0][0]}${words[1][0]}`.toUpperCase();
    }
    return clean.slice(0, 2).toUpperCase() || 'ZV';
  }

  function createAvatarElement(label, { size = 36, showBadge = false, faviconUrl = null } = {}) {
    const wrap = document.createElement('div');
    wrap.className = size <= 30 ? 'zv-pill-avatar zv-pill-avatar-sm' : 'zv-pill-avatar';

    const circle = document.createElement('div');
    circle.className = 'zv-pill-avatar-circle';
    circle.style.width = `${size}px`;
    circle.style.height = `${size}px`;

    const buildFallback = () => {
      clearElement(circle);
      const color = MONOGRAM_PALETTE[hashString(label || location.hostname) % MONOGRAM_PALETTE.length];
      circle.style.background = color;
      circle.style.color = '#f0ede6';
      const mono = document.createElement('span');
      mono.className = 'zv-pill-mono';
      mono.textContent = monogramText(label);
      circle.appendChild(mono);
    };

    if (faviconUrl) {
      const img = document.createElement('img');
      img.className = 'zv-pill-favicon';
      img.alt = '';
      img.referrerPolicy = 'no-referrer';
      img.src = faviconUrl;
      img.addEventListener('error', buildFallback, { once: true });
      circle.style.background = '#1c1b19';
      circle.appendChild(img);
    } else {
      buildFallback();
    }

    wrap.appendChild(circle);

    if (showBadge) {
      const badge = document.createElement('span');
      badge.className = 'zv-pill-mini-badge';
      badge.appendChild(createSvgVaultDial(10, false));
      wrap.appendChild(badge);
    }
    return wrap;
  }

  function makeHost(id) {
    const host = document.createElement('div');
    host.id = id;
    host.setAttribute('data-zv-ui', '1');
    host.style.all = 'initial';
    host.style.position = 'fixed';
    host.style.zIndex = '2147483647';
    host.style.pointerEvents = 'none';
    host.style.top = '0px';
    host.style.left = '0px';
    return host;
  }

  const SHARED_STYLES = `
    :host { all: initial; font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color-scheme: dark; }
    * { box-sizing: border-box; }
    .zv-shield-btn {
      position: fixed;
      width: 24px;
      height: 24px;
      padding: 0;
      border: 1px solid #3e3c38;
      border-radius: 6px;
      background: #151515;
      color: #f0ede6;
      display: flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
      pointer-events: auto;
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.55);
      transition: background 120ms ease, border-color 120ms ease, color 120ms ease, transform 120ms ease;
    }
    .zv-shield-btn:hover, .zv-shield-btn.open {
      background: #1e1d1b;
      border-color: #e0a43b;
      color: #f0ede6;
      transform: scale(1.04);
    }
    .zv-shield-btn.has-step2 {
      border-color: #34a875;
      color: #54c995;
    }
    .zv-picker {
      position: fixed;
      width: 348px;
      max-height: 360px;
      overflow-y: auto;
      background: #151515;
      border: 1px solid #3e3c38;
      border-radius: 10px;
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.72);
      color: #f0ede6;
      pointer-events: auto;
      padding: 8px;
    }
    .zv-picker-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 6px 8px 8px;
      border-bottom: 1px solid #2b2a28;
      margin-bottom: 6px;
      font-size: 12.5px;
      font-weight: 600;
      color: #a8a399;
    }
    .zv-picker-title {
      display: flex;
      align-items: center;
      gap: 6px;
      color: #f0ede6;
    }
    .zv-picker-title svg { color: #f0ede6; }
    .zv-item {
      width: 100%;
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: 3px;
      padding: 10px 12px;
      margin: 2px 0;
      border: 1px solid transparent;
      border-radius: 8px;
      background: transparent;
      color: #f0ede6;
      text-align: left;
      cursor: pointer;
      transition: background 110ms ease, border-color 110ms ease;
    }
    .zv-item:hover {
      background: #1f1e1c;
      border-color: #3e3c38;
    }
    .zv-item.step2 {
      background: rgba(52, 168, 117, 0.12);
      border-color: rgba(52, 168, 117, 0.45);
    }
    .zv-item-top {
      width: 100%;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
      font-size: 14px;
      font-weight: 600;
    }
    .zv-item-sub {
      font-size: 12.5px;
      color: #a8a399;
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .zv-badge {
      font-size: 9.5px;
      font-weight: 600;
      padding: 1px 6px;
      border-radius: 6px;
      background: rgba(224, 164, 59, 0.14);
      color: #eab554;
      border: 1px solid rgba(224, 164, 59, 0.4);
      flex-shrink: 0;
    }
    .zv-badge-step2 {
      background: rgba(52, 168, 117, 0.16);
      color: #54c995;
      border-color: rgba(52, 168, 117, 0.45);
    }
    .zv-empty {
      padding: 10px 8px;
      font-size: 12px;
      color: #a8a399;
      text-align: center;
      line-height: 1.4;
    }
    .zv-action-btn {
      margin-top: 6px;
      width: 100%;
      padding: 6px 10px;
      border-radius: 8px;
      border: 1px solid #3e3c38;
      background: #1c1b19;
      color: #f0ede6;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }
    .zv-action-btn:hover { background: #242320; border-color: #e0a43b; color: #eab554; }
    @keyframes zv-banner-enter {
      from { opacity: 0; transform: translateY(-10px) scale(0.985); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }
    .zv-banner {
      position: fixed;
      top: 20px;
      right: 20px;
      width: 420px;
      max-width: calc(100vw - 24px);
      background: #151515;
      border: 1px solid #3e3c38;
      border-radius: 12px;
      padding: 18px;
      color: #f0ede6;
      box-shadow:
        inset 0 1px 0 rgba(240, 237, 230, 0.06),
        0 0 0 1px rgba(0, 0, 0, 0.45),
        0 20px 48px rgba(0, 0, 0, 0.72);
      pointer-events: auto;
      animation: zv-banner-enter 190ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .zv-banner-head {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 14px;
    }
    .zv-banner-title-wrap {
      flex: 1;
      min-width: 0;
      display: flex;
      flex-direction: column;
      gap: 3px;
    }
    .zv-banner-title {
      font-size: 16px;
      font-weight: 650;
      line-height: 1.3;
      color: #f0ede6;
    }
    .zv-banner-sub {
      font-size: 13px;
      color: #a8a399;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .zv-banner-close {
      flex-shrink: 0;
      width: 32px;
      height: 32px;
      border: 1px solid transparent;
      border-radius: 8px;
      background: transparent;
      color: #a8a399;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 0;
      cursor: pointer;
      transition: background 120ms ease, color 120ms ease, border-color 120ms ease;
    }
    .zv-banner-close:hover {
      background: #232220;
      border-color: #2b2a28;
      color: #f0ede6;
    }
    .zv-banner-cred {
      background: #0e0e0e;
      border: 1px solid #2b2a28;
      border-radius: 10px;
      padding: 12px 14px;
      margin-bottom: 14px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .zv-banner-cred-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      font-size: 13.5px;
    }
    .zv-banner-cred-label {
      color: #726d64;
      font-size: 12.5px;
      flex-shrink: 0;
    }
    .zv-banner-cred-value {
      color: #f0ede6;
      font-weight: 600;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      text-align: right;
    }
    .zv-banner-cred-dots {
      color: #a8a399;
      letter-spacing: 0.14em;
      font-size: 11px;
    }
    .zv-banner-pill {
      display: inline-flex;
      align-items: center;
      font-size: 10px;
      font-weight: 700;
      padding: 2px 7px;
      border-radius: 6px;
      background: rgba(224, 164, 59, 0.14);
      color: #eab554;
      border: 1px solid rgba(224, 164, 59, 0.38);
    }
    .zv-banner-pill.update {
      background: rgba(224, 164, 59, 0.2);
      color: #f0c26c;
      border-color: rgba(224, 164, 59, 0.5);
    }
    .zv-banner-notice {
      font-size: 11.5px;
      line-height: 1.4;
      color: #f0ede6;
      background: rgba(224, 164, 59, 0.1);
      border: 1px solid rgba(224, 164, 59, 0.35);
      border-radius: 8px;
      padding: 8px 10px;
      margin-bottom: 10px;
    }
    .zv-banner-notice.error {
      color: #f5b5b0;
      background: rgba(217, 79, 71, 0.12);
      border-color: rgba(217, 79, 71, 0.38);
    }
    .zv-banner-actions {
      display: flex;
      gap: 8px;
      justify-content: flex-end;
    }
    .zv-btn {
      padding: 10px 18px;
      border-radius: 8px;
      font-family: inherit;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid #3e3c38;
      background: #1c1b19;
      color: #f0ede6;
      transition: background 120ms ease, border-color 120ms ease, transform 120ms ease;
    }
    .zv-btn:hover { background: #242320; border-color: #54514b; }
    .zv-btn:disabled { opacity: 0.65; cursor: default; }
    .zv-btn-primary {
      background: #e0a43b;
      border-color: #e0a43b;
      color: #11100c;
      font-weight: 700;
    }
    .zv-btn-primary:hover {
      background: #eab554;
      border-color: #eab554;
    }
    .zv-btn-primary:active { transform: scale(0.98); }
    .zv-toast {
      position: fixed;
      bottom: 22px;
      right: 22px;
      background: #151515;
      border: 1px solid #3e3c38;
      border-left: 3px solid #34a875;
      border-radius: 10px;
      padding: 12px 16px;
      font-size: 14px;
      color: #f0ede6;
      box-shadow: 0 12px 32px rgba(0, 0, 0, 0.65);
      pointer-events: auto;
    }
    .zv-toast.error { border-left-color: #d94f47; }

    /* Top-center floating login pill */
    @keyframes zv-pill-enter {
      from { opacity: 0; transform: translateY(-10px) scale(0.985); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }
    @keyframes zv-drawer-enter {
      from { opacity: 0; transform: translateY(-6px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .zv-pill-shell {
      display: flex;
      flex-direction: column;
      align-items: center;
      pointer-events: none;
      animation: zv-pill-enter 190ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .zv-pill-card {
      position: relative;
      z-index: 2;
      display: flex;
      align-items: center;
      gap: 14px;
      min-width: 460px;
      max-width: calc(100vw - 32px);
      padding: 12px 14px;
      border-radius: 12px;
      background: #151515;
      border: 1px solid #3e3c38;
      box-shadow:
        inset 0 1px 0 rgba(240, 237, 230, 0.06),
        0 0 0 1px rgba(0, 0, 0, 0.45),
        0 18px 42px rgba(0, 0, 0, 0.72);
      color: #f0ede6;
      pointer-events: auto;
    }
    .zv-pill-card.compact {
      min-width: 0;
      padding: 7px 10px 7px 12px;
      gap: 10px;
    }
    @media (max-width: 440px) {
      .zv-pill-card {
        min-width: 0;
        width: calc(100vw - 24px);
      }
    }
    .zv-pill-avatar {
      position: relative;
      flex-shrink: 0;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .zv-pill-avatar-circle {
      border-radius: 8px;
      overflow: hidden;
      display: flex;
      align-items: center;
      justify-content: center;
      border: 1px solid rgba(240, 237, 230, 0.14);
    }
    .zv-pill-favicon {
      width: 100%;
      height: 100%;
      object-fit: cover;
      display: block;
    }
    .zv-pill-mono {
      font-size: 13px;
      font-weight: 700;
      letter-spacing: 0.02em;
      line-height: 1;
      user-select: none;
    }
    .zv-pill-avatar-sm .zv-pill-mono {
      font-size: 11px;
    }
    .zv-pill-mini-badge {
      position: absolute;
      right: -3px;
      bottom: -3px;
      width: 16px;
      height: 16px;
      border-radius: 9999px;
      background: #e0a43b;
      color: #11100c;
      border: 2px solid #151515;
      display: flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 2px 6px rgba(0, 0, 0, 0.55);
    }
    .zv-pill-lock-icon {
      width: 36px;
      height: 36px;
      border-radius: 10px;
      background: #0e0e0e;
      border: 1px solid #3e3c38;
      color: #f0ede6;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }
    .zv-pill-meta {
      flex: 1;
      min-width: 0;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .zv-pill-title-row {
      display: flex;
      align-items: center;
      gap: 7px;
      min-width: 0;
    }
    .zv-pill-title {
      font-size: 16px;
      font-weight: 650;
      color: #f0ede6;
      line-height: 1.25;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .zv-pill-lock-text {
      font-size: 14.5px;
      font-weight: 600;
      color: #f0ede6;
      white-space: nowrap;
    }
    .zv-pill-sub {
      font-size: 14px;
      color: #a8a399;
      line-height: 1.25;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .zv-pill-chip {
      flex-shrink: 0;
      font-size: 9.5px;
      font-weight: 700;
      padding: 1px 6px;
      border-radius: 6px;
      background: rgba(224, 164, 59, 0.14);
      color: #eab554;
      border: 1px solid rgba(224, 164, 59, 0.38);
    }
    .zv-pill-chip-step2 {
      background: rgba(52, 168, 117, 0.16);
      color: #54c995;
      border-color: rgba(52, 168, 117, 0.45);
    }
    .zv-pill-primary-btn {
      flex-shrink: 0;
      border: 1px solid #e0a43b;
      border-radius: 8px;
      padding: 10px 20px;
      background: #e0a43b;
      color: #11100c;
      font-family: inherit;
      font-size: 14.5px;
      font-weight: 700;
      line-height: 1.1;
      white-space: nowrap;
      cursor: pointer;
      transition: background 140ms ease, border-color 140ms ease, transform 120ms ease;
    }
    .zv-pill-primary-btn:hover {
      background: #eab554;
      border-color: #eab554;
    }
    .zv-pill-primary-btn:active {
      transform: scale(0.98);
    }
    .zv-pill-primary-btn:disabled {
      opacity: 0.72;
      cursor: default;
    }
    .zv-pill-close-btn {
      flex-shrink: 0;
      width: 34px;
      height: 34px;
      border: 1px solid transparent;
      border-radius: 8px;
      background: transparent;
      color: #a8a399;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 0;
      cursor: pointer;
      transition: background 120ms ease, color 120ms ease, border-color 120ms ease;
    }
    .zv-pill-close-btn:hover {
      background: #232220;
      border-color: #2b2a28;
      color: #f0ede6;
    }
    .zv-pill-chin {
      position: relative;
      z-index: 1;
      margin-top: -1px;
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 6px 18px 7px;
      background: #151515;
      border: 1px solid #3e3c38;
      border-top: none;
      border-radius: 0 0 10px 10px;
      color: #a8a399;
      font-family: inherit;
      font-size: 13px;
      font-weight: 500;
      line-height: 1.2;
      cursor: pointer;
      pointer-events: auto;
      box-shadow: 0 10px 24px rgba(0, 0, 0, 0.55);
      transition: color 130ms ease, background 130ms ease;
    }
    .zv-pill-chin::before,
    .zv-pill-chin::after {
      content: "";
      position: absolute;
      top: 0;
      width: 10px;
      height: 10px;
      pointer-events: none;
    }
    .zv-pill-chin::before {
      left: -10px;
      background: radial-gradient(circle at 0 100%, transparent 9px, #3e3c38 9px, #3e3c38 10px, #151515 10px);
    }
    .zv-pill-chin::after {
      right: -10px;
      background: radial-gradient(circle at 100% 100%, transparent 9px, #3e3c38 9px, #3e3c38 10px, #151515 10px);
    }
    .zv-pill-chin:hover,
    .zv-pill-chin.expanded {
      color: #f0ede6;
    }
    .zv-pill-chin svg {
      transition: transform 160ms ease;
      flex-shrink: 0;
    }
    .zv-pill-chin.expanded svg {
      transform: rotate(180deg);
    }
    .zv-pill-drawer {
      width: 460px;
      max-width: calc(100vw - 32px);
      margin-top: 8px;
      padding: 12px;
      background: #151515;
      border: 1px solid #3e3c38;
      border-radius: 12px;
      box-shadow:
        inset 0 1px 0 rgba(240, 237, 230, 0.04),
        0 22px 48px rgba(0, 0, 0, 0.72);
      pointer-events: auto;
      color: #f0ede6;
      animation: zv-drawer-enter 160ms cubic-bezier(0.22, 1, 0.36, 1);
    }
    .zv-pill-search-wrap {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 7px 10px;
      border-radius: 8px;
      background: #0e0e0e;
      border: 1px solid #2b2a28;
      margin-bottom: 8px;
      color: #726d64;
    }
    .zv-pill-search-wrap:focus-within {
      border-color: #e0a43b;
      color: #e0a43b;
    }
    .zv-pill-search-input {
      flex: 1;
      min-width: 0;
      border: none;
      outline: none;
      background: transparent;
      color: #f0ede6;
      font-family: inherit;
      font-size: 14px;
    }
    .zv-pill-search-input::placeholder {
      color: #726d64;
    }
    .zv-pill-list {
      max-height: 230px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 3px;
    }
    .zv-pill-row {
      width: 100%;
      display: flex;
      align-items: center;
      gap: 12px;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid transparent;
      background: transparent;
      color: #f0ede6;
      text-align: left;
      font-family: inherit;
      cursor: pointer;
      transition: background 110ms ease, border-color 110ms ease;
    }
    .zv-pill-row:hover {
      background: #1f1e1c;
      border-color: #3e3c38;
    }
    .zv-pill-row-meta {
      flex: 1;
      min-width: 0;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .zv-pill-row-title {
      font-size: 14px;
      font-weight: 600;
      color: #f0ede6;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .zv-pill-row-sub {
      font-size: 12.5px;
      color: #a8a399;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .zv-pill-row-empty {
      padding: 10px 8px;
      font-size: 12px;
      color: #a8a399;
      text-align: center;
      line-height: 1.4;
    }
  `;

  function ensureShieldUi() {
    if (shieldHost && document.documentElement.contains(shieldHost)) return;
    shieldHost = makeHost('zv-shield-host');
    shieldShadow = shieldHost.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = SHARED_STYLES;
    shieldShadow.appendChild(style);

    shieldBtn = document.createElement('button');
    shieldBtn.type = 'button';
    shieldBtn.className = 'zv-shield-btn';
    shieldBtn.title = 'ZeroVault — Rellenar credenciales';
    shieldBtn.setAttribute('aria-label', 'ZeroVault');
    shieldBtn.appendChild(createSvgVaultDial(15, true));
    shieldBtn.style.display = 'none';

    shieldBtn.addEventListener('mousedown', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
    });
    shieldBtn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (pickerOpen) {
        closePicker();
      } else {
        void openPicker();
      }
    });

    pickerEl = document.createElement('div');
    pickerEl.className = 'zv-picker';
    pickerEl.style.display = 'none';
    pickerEl.addEventListener('mousedown', (ev) => {
      ev.stopPropagation();
    });

    shieldShadow.appendChild(shieldBtn);
    shieldShadow.appendChild(pickerEl);
    (document.body || document.documentElement).appendChild(shieldHost);
  }

  function showToast(message, isError = false) {
    if (!toastHost || !document.documentElement.contains(toastHost)) {
      toastHost = makeHost('zv-toast-host');
      toastShadow = toastHost.attachShadow({ mode: 'closed' });
      const style = document.createElement('style');
      style.textContent = SHARED_STYLES;
      toastShadow.appendChild(style);
      const box = document.createElement('div');
      box.className = 'zv-toast';
      toastShadow.appendChild(box);
      (document.body || document.documentElement).appendChild(toastHost);
    }
    const box = toastShadow.querySelector('.zv-toast');
    box.textContent = message;
    box.classList.toggle('error', isError);
    box.style.display = 'block';
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      box.style.display = 'none';
    }, 3200);
  }

  function positionShield() {
    if (!activeField || !shieldBtn || !document.documentElement.contains(activeField) || !isVisible(activeField)) {
      hideShield();
      return;
    }
    const rect = activeField.getBoundingClientRect();
    const btnSize = 24;
    const top = Math.max(4, Math.min(window.innerHeight - btnSize - 4, rect.top + (rect.height - btnSize) / 2));
    const left = Math.max(4, Math.min(window.innerWidth - btnSize - 4, rect.right - btnSize - 6));

    shieldBtn.style.top = `${Math.round(top)}px`;
    shieldBtn.style.left = `${Math.round(left)}px`;
    shieldBtn.style.display = 'flex';
    shieldBtn.classList.toggle('has-step2', Boolean(pendingStep2 && isPasswordField(activeField)));
    positioned = true;

    if (pickerOpen && pickerEl) {
      const pickerWidth = 284;
      let pTop = rect.bottom + 6;
      if (pTop + 260 > window.innerHeight && rect.top > 220) {
        pTop = Math.max(8, rect.top - 220);
      }
      const pLeft = Math.max(8, Math.min(window.innerWidth - pickerWidth - 8, rect.right - pickerWidth));
      pickerEl.style.top = `${Math.round(pTop)}px`;
      pickerEl.style.left = `${Math.round(pLeft)}px`;
    }
  }

  function hideShield() {
    if (shieldBtn) shieldBtn.style.display = 'none';
    closePicker();
    positioned = false;
  }

  function closePicker() {
    pickerOpen = false;
    if (pickerEl) pickerEl.style.display = 'none';
    if (shieldBtn) shieldBtn.classList.remove('open');
  }

  function clearElement(el) {
    while (el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function focusSubmitControl(referenceEl, pwEl, userEl) {
    const scope = referenceEl?.form || pwEl?.form || userEl?.form || referenceEl?.closest?.('form') || pwEl?.closest?.('form') || document;
    const candidates = Array.from(
      scope.querySelectorAll('button[type="submit"], input[type="submit"], button:not([type])'),
    );
    const submitBtn = candidates.find((el) => {
      if (el.disabled) return false;
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') return false;
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });
    const target = submitBtn || pwEl || userEl;
    if (target && typeof target.focus === 'function') {
      try {
        target.focus({ preventScroll: true });
      } catch {
        target.focus();
      }
    }
  }

  async function fillItem(item, fieldRef, mode = 'all', opts = {}) {
    const { user, pw } = findFormPair(fieldRef || activeField);
    const hasPwTarget = mode === 'password' || (mode === 'all' && Boolean(pw));
    const copyTotp = hasPwTarget && (item?.hasTotp === undefined ? true : Boolean(item.hasTotp));

    const res = await bgSend({
      action: 'get_fill_credential',
      itemId: item.id,
      url: location.href,
      copyTotp,
    });

    if (!res?.ok) {
      if (res?.code === 'VAULT_LOCKED') {
        showToast('Bóveda bloqueada. Abrí ZeroVault.', true);
      } else {
        showToast(res?.message || 'No se pudo rellenar la credencial.', true);
      }
      return false;
    }

    const username = typeof res.username === 'string' ? res.username : '';
    const password = typeof res.password === 'string' ? res.password : '';
    let didFill = false;

    if ((mode === 'all' || mode === 'username') && user && username) {
      setNativeValue(user, username);
      trackedUsername = username;
      didFill = true;
    }
    if ((mode === 'all' || mode === 'password') && pw && password) {
      setNativeValue(pw, password);
      trackedPassword = password;
      didFill = true;
    }

    if (!didFill && mode === 'all' && fieldRef) {
      if (isPasswordField(fieldRef) && password) {
        setNativeValue(fieldRef, password);
        trackedPassword = password;
        didFill = true;
      } else if (username) {
        setNativeValue(fieldRef, username);
        trackedUsername = username;
        didFill = true;
      }
    }

    if (didFill) {
      lastFilled = {
        itemId: item.id,
        title: item.title || '',
        username: username || item.username || '',
        passwordFilled: hasPwTarget && Boolean(pw && password),
        ts: Date.now(),
      };

      if (hasPwTarget && pw) {
        await bgSend({ action: 'clear_pending_step2', origin: ORIGIN });
        pendingStep2 = null;
        pillHiddenForStep1 = false;
        if (res.totpCode) {
          showToast('Clave rellenada · 2FA copiado');
        } else {
          showToast('Credenciales rellenadas');
        }
      } else {
        // Step 1 username-only login: remember item for 2 minutes for step 2 password field
        await bgSend({
          action: 'set_pending_step2',
          origin: ORIGIN,
          itemId: item.id,
          title: item.title || '',
          username: username || item.username || '',
        });
        pendingStep2 = {
          itemId: item.id,
          title: item.title || '',
          username: username || item.username || '',
          origin: ORIGIN,
          ts: Date.now(),
        };
        pillHiddenForStep1 = true;
        showToast('Usuario rellenado · listo para paso 2');
      }

      if (opts.focusSubmit) {
        focusSubmitControl(fieldRef || activeField, pw, user);
      }
      if (opts.fromPill) {
        pillHiddenAfterFill = true;
        hidePill();
      }
    }

    closePicker();
    positionShield();
    return didFill;
  }

  function renderPickerHeader() {
    const header = document.createElement('div');
    header.className = 'zv-picker-header';
    const title = document.createElement('div');
    title.className = 'zv-picker-title';
    title.appendChild(createSvgVaultDial(14, true));
    const span = document.createElement('span');
    span.textContent = 'ZeroVault';
    title.appendChild(span);
    header.appendChild(title);

    const hostLabel = document.createElement('span');
    hostLabel.textContent = location.hostname;
    header.appendChild(hostLabel);
    return header;
  }

  async function openPicker() {
    if (!activeField) return;
    ensureShieldUi();
    pickerOpen = true;
    shieldBtn.classList.add('open');
    clearElement(pickerEl);
    pickerEl.appendChild(renderPickerHeader());

    const loading = document.createElement('div');
    loading.className = 'zv-empty';
    loading.textContent = 'Buscando credenciales...';
    pickerEl.appendChild(loading);
    pickerEl.style.display = 'block';
    positionShield();

    const [matchRes, step2Res] = await Promise.all([
      bgSend({ action: 'get_matches', url: location.href }),
      bgSend({ action: 'get_pending_step2', origin: ORIGIN }),
    ]);

    pendingStep2 = step2Res?.ok && step2Res.entry ? step2Res.entry : null;
    clearElement(pickerEl);
    pickerEl.appendChild(renderPickerHeader());

    if (!matchRes?.ok) {
      const box = document.createElement('div');
      box.className = 'zv-empty';
      if (matchRes?.code === 'VAULT_LOCKED') {
        box.textContent = 'Tu bóveda está bloqueada.';
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'zv-action-btn';
        btn.textContent = 'Abrir ZeroVault';
        btn.addEventListener('click', () => {
          void bgSend({ action: 'focus_app' });
          closePicker();
        });
        box.appendChild(btn);
      } else if (matchRes?.code === 'APP_NOT_RUNNING') {
        box.textContent = 'Abrí ZeroVault en tu escritorio.';
      } else if (matchRes?.code === 'EXTENSION_UNAUTHORIZED') {
        box.textContent = 'Vinculá esta extensión desde el ícono de ZeroVault.';
      } else {
        box.textContent = matchRes?.message || 'Sin conexión con ZeroVault.';
      }
      pickerEl.appendChild(box);
      positionShield();
      return;
    }

    const matches = Array.isArray(matchRes.matches) ? matchRes.matches : [];
    cachedMatches = matches;
    cachedMatchesTs = Date.now();

    if (matches.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'zv-empty';
      empty.textContent = 'No hay inicios de sesión guardados para este sitio.';
      pickerEl.appendChild(empty);
      positionShield();
      return;
    }

    // Prioritize pending 2-step login item on top
    const ordered = [...matches].sort((a, b) => {
      const aStep2 = pendingStep2 && a.id === pendingStep2.itemId ? 1 : 0;
      const bStep2 = pendingStep2 && b.id === pendingStep2.itemId ? 1 : 0;
      return bStep2 - aStep2;
    });

    for (const item of ordered) {
      const isStep2 = Boolean(pendingStep2 && item.id === pendingStep2.itemId);
      const row = document.createElement('button');
      row.type = 'button';
      row.className = isStep2 ? 'zv-item step2' : 'zv-item';

      const top = document.createElement('div');
      top.className = 'zv-item-top';
      const titleSpan = document.createElement('span');
      titleSpan.textContent = item.title || location.hostname;
      top.appendChild(titleSpan);

      if (isStep2) {
        const badge = document.createElement('span');
        badge.className = 'zv-badge zv-badge-step2';
        badge.textContent = 'Paso 2';
        top.appendChild(badge);
      } else if (item.hasTotp) {
        const badge = document.createElement('span');
        badge.className = 'zv-badge';
        badge.textContent = '2FA';
        top.appendChild(badge);
      }

      const sub = document.createElement('div');
      sub.className = 'zv-item-sub';
      sub.textContent = item.username || '(sin usuario)';

      row.appendChild(top);
      row.appendChild(sub);
      row.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        void fillItem(item, activeField, 'all');
      });
      pickerEl.appendChild(row);
    }

    positionShield();
  }

  function dismissBanner(notifyBackground = false) {
    clearTimeout(bannerTimer);
    const prev = activeBannerCapture;
    activeBannerCapture = null;
    if (bannerHost && bannerHost.parentNode) {
      bannerHost.parentNode.removeChild(bannerHost);
    }
    bannerHost = null;
    bannerShadow = null;
    if (notifyBackground && prev) {
      trySessionRemove([SESSION_FALLBACK_KEY]);
      void bgSend({
        type: 'DISMISS_CAPTURED_LOGIN',
        captureId: prev.captureId || null,
        origin: prev.origin || ORIGIN,
      });
    }
  }

  function ensurePillHost() {
    if (pillHost && document.documentElement.contains(pillHost) && pillShadow) return;
    pillHost = document.createElement('div');
    pillHost.id = 'zv-pill-host';
    pillHost.setAttribute('data-zv-ui', '1');
    pillHost.style.all = 'initial';
    pillHost.style.position = 'fixed';
    pillHost.style.top = '14px';
    pillHost.style.left = '50%';
    pillHost.style.transform = 'translateX(-50%)';
    pillHost.style.zIndex = '2147483647';
    pillHost.style.pointerEvents = 'none';

    pillShadow = pillHost.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = SHARED_STYLES;
    pillShadow.appendChild(style);
    (document.body || document.documentElement).appendChild(pillHost);
  }

  function hidePill() {
    clearTimeout(searchTimer);
    pillExpanded = false;
    pillSearchQuery = '';
    pillRenderedKey = '';
    if (pillHost && pillHost.parentNode) {
      pillHost.parentNode.removeChild(pillHost);
    }
    pillHost = null;
    pillShadow = null;
  }

  function dismissPill() {
    pillDismissed = true;
    hidePill();
  }

  function orderMatchesForStep2(matches) {
    return [...matches].sort((a, b) => {
      const aStep2 = pendingStep2 && a.id === pendingStep2.itemId ? 1 : 0;
      const bStep2 = pendingStep2 && b.id === pendingStep2.itemId ? 1 : 0;
      return bStep2 - aStep2;
    });
  }

  function renderPillListItems(listEl, items, emptyMessage) {
    clearElement(listEl);
    if (!Array.isArray(items) || items.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'zv-pill-row-empty';
      empty.textContent = emptyMessage;
      listEl.appendChild(empty);
      return;
    }

    for (const item of items) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'zv-pill-row';

      const titleText = item.title || location.hostname;
      row.appendChild(createAvatarElement(titleText, { size: 28, showBadge: false, faviconUrl: null }));

      const meta = document.createElement('div');
      meta.className = 'zv-pill-row-meta';
      const titleEl = document.createElement('div');
      titleEl.className = 'zv-pill-row-title';
      titleEl.textContent = titleText;
      const subEl = document.createElement('div');
      subEl.className = 'zv-pill-row-sub';
      subEl.textContent = item.username || '(sin usuario)';
      meta.appendChild(titleEl);
      meta.appendChild(subEl);
      row.appendChild(meta);

      if (item.hasTotp) {
        const chip = document.createElement('span');
        chip.className = 'zv-pill-chip';
        chip.textContent = '2FA';
        row.appendChild(chip);
      }

      row.addEventListener('mousedown', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
      });
      row.addEventListener('click', (ev) => {
        ev.preventDefault();
        ev.stopPropagation();
        void fillItem(item, activeField, 'all', { focusSubmit: true, fromPill: true });
      });

      listEl.appendChild(row);
    }
  }

  let lockedPollTimer = null;

  function stopLockedPoll() {
    if (lockedPollTimer) {
      clearInterval(lockedPollTimer);
      lockedPollTimer = null;
    }
  }

  function startLockedPoll() {
    stopLockedPoll();
    let attempts = 0;
    lockedPollTimer = setInterval(() => {
      attempts += 1;
      if (attempts > 24 || pillDismissed || pillState === 'unlocked' || bannerHost) {
        stopLockedPoll();
        return;
      }
      void evaluateLoginPill(true);
    }, 2500);
  }

  function renderLockedPill(reason = 'locked') {
    if (pillDismissed || pillHiddenAfterFill || bannerHost) return;
    const renderKey = `status:${reason}`;
    if (pillHost && pillRenderedKey === renderKey) return;
    pillRenderedKey = renderKey;
    ensurePillHost();
    clearElement(pillShadow);
    const style = document.createElement('style');
    style.textContent = SHARED_STYLES;
    pillShadow.appendChild(style);

    const isClosed = reason === 'closed';
    const shell = document.createElement('div');
    shell.className = 'zv-pill-shell';

    const card = document.createElement('div');
    card.className = 'zv-pill-card';
    card.addEventListener('mousedown', (ev) => ev.stopPropagation());

    const iconWrap = document.createElement('div');
    iconWrap.className = 'zv-pill-lock-icon';
    iconWrap.appendChild(createSvgVaultDial(18, true));

    const meta = document.createElement('div');
    meta.className = 'zv-pill-meta';
    const titleEl = document.createElement('span');
    titleEl.className = 'zv-pill-title';
    titleEl.textContent = isClosed ? 'ZeroVault está cerrado' : 'ZeroVault está bloqueado';
    const subEl = document.createElement('span');
    subEl.className = 'zv-pill-sub';
    subEl.textContent = isClosed
      ? 'Abrí la app para autocompletar este inicio de sesión'
      : 'Desbloqueá tu bóveda para autocompletar aquí';
    meta.appendChild(titleEl);
    meta.appendChild(subEl);

    const openBtn = document.createElement('button');
    openBtn.type = 'button';
    openBtn.className = 'zv-pill-primary-btn';
    openBtn.textContent = isClosed ? 'Abrir' : 'Desbloquear';
    openBtn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      openBtn.textContent = isClosed ? 'Abriendo…' : 'Esperando…';
      void bgSend({ action: 'focus_app' });
      startLockedPoll();
      setTimeout(() => {
        if (openBtn.isConnected) {
          openBtn.textContent = isClosed ? 'Abrir' : 'Desbloquear';
        }
      }, 3000);
    });

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'zv-pill-close-btn';
    closeBtn.title = 'Cerrar';
    closeBtn.setAttribute('aria-label', 'Cerrar');
    closeBtn.appendChild(createSvgClose(16));
    closeBtn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      stopLockedPoll();
      dismissPill();
    });

    card.appendChild(iconWrap);
    card.appendChild(meta);
    card.appendChild(openBtn);
    card.appendChild(closeBtn);
    shell.appendChild(card);
    pillShadow.appendChild(shell);
  }

  function renderUnlockedPill(matches) {
    if (pillDismissed || pillHiddenAfterFill || bannerHost) return;
    if (!Array.isArray(matches) || matches.length === 0) {
      hidePill();
      return;
    }

    const ordered = orderMatchesForStep2(matches);
    const key = `unlocked:${pendingStep2?.itemId || ''}:${ordered.map((m) => `${m.id}:${m.hasTotp ? 1 : 0}:${m.title || ''}:${m.username || ''}`).join('|')}`;
    if (pillHost && pillRenderedKey === key) return;
    pillRenderedKey = key;

    const primary = ordered[0];
    const others = ordered.slice(1);
    const isStep2Primary = Boolean(pendingStep2 && primary.id === pendingStep2.itemId);
    const faviconUrl = getSameOriginFaviconUrl();

    ensurePillHost();
    clearElement(pillShadow);
    const style = document.createElement('style');
    style.textContent = SHARED_STYLES;
    pillShadow.appendChild(style);

    const shell = document.createElement('div');
    shell.className = 'zv-pill-shell';

    const card = document.createElement('div');
    card.className = 'zv-pill-card';
    card.addEventListener('mousedown', (ev) => ev.stopPropagation());

    const primaryTitle = primary.title || location.hostname;
    card.appendChild(createAvatarElement(primaryTitle, { size: 36, showBadge: true, faviconUrl }));

    const meta = document.createElement('div');
    meta.className = 'zv-pill-meta';

    const titleRow = document.createElement('div');
    titleRow.className = 'zv-pill-title-row';
    const titleEl = document.createElement('span');
    titleEl.className = 'zv-pill-title';
    titleEl.textContent = primaryTitle;
    titleRow.appendChild(titleEl);

    if (isStep2Primary) {
      const chip = document.createElement('span');
      chip.className = 'zv-pill-chip zv-pill-chip-step2';
      chip.textContent = 'Paso 2';
      titleRow.appendChild(chip);
    } else if (primary.hasTotp) {
      const chip = document.createElement('span');
      chip.className = 'zv-pill-chip';
      chip.textContent = '2FA';
      titleRow.appendChild(chip);
    }

    const subEl = document.createElement('div');
    subEl.className = 'zv-pill-sub';
    subEl.textContent = primary.username || '(sin usuario)';

    meta.appendChild(titleRow);
    meta.appendChild(subEl);

    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.className = 'zv-pill-primary-btn';
    fillBtn.textContent = 'Iniciar sesión';
    fillBtn.addEventListener('mousedown', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
    });
    fillBtn.addEventListener('click', async (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      fillBtn.disabled = true;
      const ok = await fillItem(primary, activeField, 'all', { focusSubmit: true, fromPill: true });
      if (!ok) fillBtn.disabled = false;
    });

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'zv-pill-close-btn';
    closeBtn.title = 'Cerrar';
    closeBtn.setAttribute('aria-label', 'Cerrar');
    closeBtn.appendChild(createSvgClose(15));
    closeBtn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      dismissPill();
    });

    card.appendChild(meta);
    card.appendChild(fillBtn);
    card.appendChild(closeBtn);
    shell.appendChild(card);

    const chin = document.createElement('button');
    chin.type = 'button';
    chin.className = pillExpanded ? 'zv-pill-chin expanded' : 'zv-pill-chin';
    chin.setAttribute('aria-expanded', pillExpanded ? 'true' : 'false');
    const chinLabel = document.createElement('span');
    chinLabel.textContent = 'Otras credenciales de inicio de sesión';
    chin.appendChild(chinLabel);
    chin.appendChild(createSvgChevronDown(13));

    const drawer = document.createElement('div');
    drawer.className = 'zv-pill-drawer';
    drawer.style.display = pillExpanded ? 'block' : 'none';
    drawer.addEventListener('mousedown', (ev) => ev.stopPropagation());

    const searchWrap = document.createElement('div');
    searchWrap.className = 'zv-pill-search-wrap';
    searchWrap.appendChild(createSvgSearch(14));

    const searchInput = document.createElement('input');
    searchInput.type = 'search';
    searchInput.className = 'zv-pill-search-input';
    searchInput.placeholder = 'Buscar otra credencial...';
    searchInput.value = pillSearchQuery;
    searchInput.autocomplete = 'off';
    searchInput.spellcheck = false;
    searchWrap.appendChild(searchInput);

    const listEl = document.createElement('div');
    listEl.className = 'zv-pill-list';

    renderPillListItems(
      listEl,
      others,
      'No hay otras credenciales para este sitio. Usá el buscador.',
    );

    searchInput.addEventListener('keydown', (ev) => {
      ev.stopPropagation();
      if (ev.key === 'Escape') {
        pillExpanded = false;
        chin.classList.remove('expanded');
        chin.setAttribute('aria-expanded', 'false');
        drawer.style.display = 'none';
      }
    });

    searchInput.addEventListener('input', () => {
      const q = searchInput.value.trim();
      pillSearchQuery = searchInput.value;
      clearTimeout(searchTimer);
      if (!q) {
        renderPillListItems(
          listEl,
          others,
          'No hay otras credenciales para este sitio. Usá el buscador.',
        );
        return;
      }
      const seq = ++pillSearchSeq;
      searchTimer = setTimeout(async () => {
        const loading = document.createElement('div');
        loading.className = 'zv-pill-row-empty';
        loading.textContent = 'Buscando...';
        clearElement(listEl);
        listEl.appendChild(loading);
        const res = await bgSend({ action: 'search_items', query: q });
        if (seq !== pillSearchSeq) return;
        if (!res?.ok) {
          renderPillListItems(listEl, [], res?.message || 'No se pudo buscar en ZeroVault.');
          return;
        }
        const results = Array.isArray(res.items)
          ? res.items
          : Array.isArray(res.matches)
            ? res.matches
            : [];
        renderPillListItems(listEl, results, 'Sin resultados para esa búsqueda.');
      }, 180);
    });

    chin.addEventListener('mousedown', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
    });
    chin.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      pillExpanded = !pillExpanded;
      chin.classList.toggle('expanded', pillExpanded);
      chin.setAttribute('aria-expanded', pillExpanded ? 'true' : 'false');
      drawer.style.display = pillExpanded ? 'block' : 'none';
      if (pillExpanded) {
        setTimeout(() => {
          try {
            searchInput.focus({ preventScroll: true });
          } catch {
            searchInput.focus();
          }
        }, 20);
      }
    });

    drawer.appendChild(searchWrap);
    drawer.appendChild(listEl);
    shell.appendChild(chin);
    shell.appendChild(drawer);
    pillShadow.appendChild(shell);
  }

  function detectLoginForm() {
    const inputs = getCandidateInputs(document);
    const hasPw = inputs.some(isPasswordField);
    const hasUser = inputs.some(isUsernameField);
    return { hasForm: hasPw || hasUser, hasPw, inputs };
  }

  async function evaluateLoginPill(force = false) {
    if (pillDismissed || bannerHost) return;
    const { hasForm, hasPw } = detectLoginForm();
    if (!hasForm) {
      if (pillHost) hidePill();
      return;
    }

    if (pillHiddenAfterFill && !(pillHiddenForStep1 && hasPw && pendingStep2)) {
      return;
    }
    if (pillHiddenForStep1 && hasPw && pendingStep2) {
      pillHiddenAfterFill = false;
    }

    const now = Date.now();
    if (pillCheckInFlight) return;
    if (!force && pillLastCheckTs > 0 && now - pillLastCheckTs < 2500) {
      if (pillHost) return;
      if (pillState === 'unlocked' && cachedMatches.length > 0) {
        renderUnlockedPill(cachedMatches);
        return;
      }
      if (pillState === 'locked') {
        renderLockedPill('locked');
        return;
      }
      if (pillState === 'closed') {
        renderLockedPill('closed');
        return;
      }
      return;
    }

    pillCheckInFlight = true;
    try {
      const [matchRes, step2Res] = await Promise.all([
        bgSend({ action: 'get_matches', url: location.href }),
        bgSend({ action: 'get_pending_step2', origin: ORIGIN }),
      ]);
      pillLastCheckTs = Date.now();
      if (step2Res?.ok) {
        pendingStep2 = step2Res.entry || null;
      }
      if (pillDismissed || pillHiddenAfterFill || bannerHost) return;

      if (!matchRes?.ok) {
        if (matchRes?.code === 'VAULT_LOCKED') {
          pillState = 'locked';
          renderLockedPill('locked');
        } else if (matchRes?.code === 'APP_NOT_RUNNING' || matchRes?.code === 'NATIVE_MESSAGING_ERROR') {
          pillState = 'closed';
          renderLockedPill('closed');
        } else {
          pillState = null;
          stopLockedPoll();
          hidePill();
        }
        return;
      }

      stopLockedPoll();
      const matches = Array.isArray(matchRes.matches) ? matchRes.matches : [];
      cachedMatches = matches;
      cachedMatchesTs = Date.now();
      if (matches.length >= 1) {
        pillState = 'unlocked';
        if (!pillHost || !pillExpanded) {
          renderUnlockedPill(matches);
        }
      } else {
        pillState = null;
        hidePill();
      }
    } finally {
      pillCheckInFlight = false;
    }
  }

  function showSaveBanner(capture) {
    if (!capture || (capture.decision !== 'save' && capture.decision !== 'update')) return;
    const isUpdate = capture.decision === 'update';
    const captureId = capture.captureId || null;
    const existingItemId = capture.existingItemId || null;
    const captureUrl = capture.url || location.href;
    const captureOrigin = capture.origin || ORIGIN;
    const captureHost = capture.hostname || (() => {
      try {
        return new URL(captureUrl).hostname;
      } catch {
        return location.hostname;
      }
    })();
    const captureTitle = capture.title || captureHost || location.hostname;
    const captureUsername = typeof capture.username === 'string' ? capture.username : '';

    if (activeBannerCapture && captureId && activeBannerCapture.captureId === captureId && bannerHost) {
      return;
    }

    dismissBanner(false);
    hidePill();
    activeBannerCapture = {
      captureId,
      origin: captureOrigin,
      decision: capture.decision,
    };

    bannerHost = makeHost('zv-save-banner-host');
    bannerShadow = bannerHost.attachShadow({ mode: 'closed' });

    const style = document.createElement('style');
    style.textContent = SHARED_STYLES;
    bannerShadow.appendChild(style);

    const card = document.createElement('div');
    card.className = 'zv-banner';
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-label', isUpdate ? 'Actualizar contraseña en ZeroVault' : 'Guardar inicio de sesión en ZeroVault');
    card.addEventListener('mousedown', (ev) => ev.stopPropagation());

    const head = document.createElement('div');
    head.className = 'zv-banner-head';
    const faviconUrl = captureOrigin === ORIGIN ? getSameOriginFaviconUrl() : null;
    head.appendChild(createAvatarElement(captureTitle, { size: 34, showBadge: true, faviconUrl }));

    const titleWrap = document.createElement('div');
    titleWrap.className = 'zv-banner-title-wrap';
    const headTitle = document.createElement('div');
    headTitle.className = 'zv-banner-title';
    headTitle.textContent = isUpdate
      ? '¿Actualizar contraseña en ZeroVault?'
      : '¿Guardar inicio de sesión en ZeroVault?';
    const headSub = document.createElement('div');
    headSub.className = 'zv-banner-sub';
    headSub.textContent = captureHost;
    titleWrap.appendChild(headTitle);
    titleWrap.appendChild(headSub);
    head.appendChild(titleWrap);

    const closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'zv-banner-close';
    closeBtn.title = 'Cerrar';
    closeBtn.setAttribute('aria-label', 'Cerrar');
    closeBtn.appendChild(createSvgClose(15));
    closeBtn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      dismissBanner(true);
    });
    head.appendChild(closeBtn);

    const credBox = document.createElement('div');
    credBox.className = 'zv-banner-cred';

    const siteRow = document.createElement('div');
    siteRow.className = 'zv-banner-cred-row';
    const siteLabel = document.createElement('span');
    siteLabel.className = 'zv-banner-cred-label';
    siteLabel.textContent = 'Sitio';
    const modePill = document.createElement('span');
    modePill.className = isUpdate ? 'zv-banner-pill update' : 'zv-banner-pill';
    modePill.textContent = isUpdate ? 'Actualizar' : 'Nuevo';
    siteRow.appendChild(siteLabel);
    siteRow.appendChild(modePill);

    const userRow = document.createElement('div');
    userRow.className = 'zv-banner-cred-row';
    const userLabel = document.createElement('span');
    userLabel.className = 'zv-banner-cred-label';
    userLabel.textContent = 'Usuario';
    const userVal = document.createElement('span');
    userVal.className = 'zv-banner-cred-value';
    userVal.textContent = captureUsername || '(sin usuario)';
    userRow.appendChild(userLabel);
    userRow.appendChild(userVal);

    const pwRow = document.createElement('div');
    pwRow.className = 'zv-banner-cred-row';
    const pwLabel = document.createElement('span');
    pwLabel.className = 'zv-banner-cred-label';
    pwLabel.textContent = 'Contraseña';
    const pwVal = document.createElement('span');
    pwVal.className = 'zv-banner-cred-dots';
    pwVal.textContent = '••••••••••••';
    pwRow.appendChild(pwLabel);
    pwRow.appendChild(pwVal);

    credBox.appendChild(siteRow);
    credBox.appendChild(userRow);
    credBox.appendChild(pwRow);

    const noticeEl = document.createElement('div');
    noticeEl.className = 'zv-banner-notice';
    noticeEl.style.display = 'none';

    const actions = document.createElement('div');
    actions.className = 'zv-banner-actions';

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.className = 'zv-btn';
    dismissBtn.textContent = 'Ahora no';
    dismissBtn.addEventListener('click', (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      dismissBanner(true);
    });

    const primaryLabel = isUpdate ? 'Actualizar' : 'Guardar';
    const primaryBusyLabel = isUpdate ? 'Actualizando...' : 'Guardando...';
    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'zv-btn zv-btn-primary';
    saveBtn.textContent = primaryLabel;
    saveBtn.addEventListener('click', async (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      saveBtn.disabled = true;
      saveBtn.textContent = primaryBusyLabel;
      noticeEl.style.display = 'none';
      noticeEl.classList.remove('error');

      const res = await bgSend({
        type: isUpdate ? 'UPDATE_CAPTURED_LOGIN' : 'SAVE_CAPTURED_LOGIN',
        payload: {
          captureId,
          url: captureUrl,
          origin: captureOrigin,
          title: captureTitle,
          username: captureUsername,
          ...(isUpdate && existingItemId ? { existingItemId } : {}),
        },
      });

      if (res?.ok) {
        trySessionRemove([SESSION_FALLBACK_KEY]);
        dismissBanner(false);
        cachedMatchesTs = 0;
        showToast(isUpdate ? 'Contraseña actualizada en ZeroVault' : 'Inicio de sesión guardado en ZeroVault');
        return;
      }

      if (res?.unsupported) {
        noticeEl.textContent = res.message || 'Confirmá el guardado desde ZeroVault en tu escritorio.';
        noticeEl.style.display = 'block';
        clearElement(actions);
        const closeFallbackBtn = document.createElement('button');
        closeFallbackBtn.type = 'button';
        closeFallbackBtn.className = 'zv-btn';
        closeFallbackBtn.textContent = 'Cerrar';
        closeFallbackBtn.addEventListener('click', () => dismissBanner(true));

        const openDesktopBtn = document.createElement('button');
        openDesktopBtn.type = 'button';
        openDesktopBtn.className = 'zv-btn zv-btn-primary';
        openDesktopBtn.textContent = 'Abrir ZeroVault';
        openDesktopBtn.addEventListener('click', () => {
          void bgSend({ action: 'focus_app' });
          dismissBanner(true);
        });
        actions.appendChild(closeFallbackBtn);
        actions.appendChild(openDesktopBtn);
        return;
      }

      if (res?.code === 'VAULT_LOCKED') {
        noticeEl.textContent = 'Tu bóveda está bloqueada. Desbloqueá ZeroVault y volvé a tocar ' + primaryLabel + '.';
        noticeEl.classList.add('error');
        noticeEl.style.display = 'block';
        void bgSend({ action: 'focus_app' });
        saveBtn.disabled = false;
        saveBtn.textContent = primaryLabel;
        return;
      }

      noticeEl.textContent = res?.message || 'No se pudo guardar en ZeroVault.';
      noticeEl.classList.add('error');
      noticeEl.style.display = 'block';
      saveBtn.disabled = false;
      saveBtn.textContent = primaryLabel;
    });

    actions.appendChild(dismissBtn);
    actions.appendChild(saveBtn);
    card.appendChild(head);
    card.appendChild(credBox);
    card.appendChild(noticeEl);
    card.appendChild(actions);
    bannerShadow.appendChild(card);

    (document.body || document.documentElement).appendChild(bannerHost);
    bannerTimer = setTimeout(() => {
      dismissBanner(true);
    }, 45_000);
  }

  function isOwnUiEvent(ev) {
    const path = typeof ev.composedPath === 'function' ? ev.composedPath() : [];
    return (
      (shieldHost && path.includes(shieldHost)) ||
      (pillHost && path.includes(pillHost)) ||
      (bannerHost && path.includes(bannerHost)) ||
      (toastHost && path.includes(toastHost))
    );
  }

  function buttonSignalString(el) {
    return [
      el.textContent || '',
      el.getAttribute('aria-label') || '',
      el.getAttribute('title') || '',
      el.getAttribute('value') || '',
      el.getAttribute('name') || '',
      el.id || '',
      el.getAttribute('data-testid') || '',
    ].join(' ').trim();
  }

  function findLoginSubmitButton(target) {
    if (!(target instanceof HTMLElement)) return null;
    const clickable = target.closest('button, input[type="submit"], input[type="button"], input[type="image"], [role="button"], a');
    if (!clickable || !(clickable instanceof HTMLElement)) return null;
    if (clickable.hasAttribute('disabled') || clickable.getAttribute('aria-disabled') === 'true') return null;

    const signals = buttonSignalString(clickable);
    if (NON_SUBMIT_BTN_RE.test(signals)) return null;

    if (clickable.matches('input[type="submit"], input[type="image"], button[type="submit"]')) {
      return clickable;
    }
    if (clickable.tagName === 'BUTTON' && !clickable.hasAttribute('type') && clickable.closest('form')) {
      return clickable;
    }
    if (LOGIN_BTN_HINT_RE.test(signals)) {
      return clickable;
    }
    return null;
  }

  function pickPasswordInputInScope(scope) {
    const allPw = Array.from(scope.querySelectorAll('input[type="password"]'));
    const visibleNonEmpty = allPw.filter((el) => isPasswordField(el) && el.value.length > 0);
    if (visibleNonEmpty.length > 0) {
      const newPw = visibleNonEmpty.find((el) => {
        const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
        return ac.includes('new-password') || NEW_PW_HINT_RE.test(fieldHintString(el));
      });
      return newPw || visibleNonEmpty[visibleNonEmpty.length - 1];
    }
    const anyNonEmpty = allPw.filter((el) => !el.disabled && el.value.length > 0);
    if (anyNonEmpty.length > 0) {
      return anyNonEmpty[anyNonEmpty.length - 1];
    }
    return null;
  }

  function extractSubmittedCredentials(scopeEl) {
    const scope = scopeEl instanceof HTMLFormElement
      ? scopeEl
      : (scopeEl?.form || scopeEl?.closest?.('form') || document);

    let pwEl = pickPasswordInputInScope(scope);
    if (!pwEl && scope !== document) {
      pwEl = pickPasswordInputInScope(document);
    }

    const hasAnyPasswordInput = Boolean(
      pwEl ||
      scope.querySelector('input[type="password"]') ||
      document.querySelector('input[type="password"]'),
    );

    const password = pwEl?.value || (hasAnyPasswordInput ? trackedPassword : '');
    if (!password || password.length === 0) {
      // Track step-1 username if this is a username-only submission before password step
      const { user } = findFormPair(scopeEl || activeField);
      const step1User = (user?.value || trackedUsername || '').trim();
      if (!hasAnyPasswordInput && step1User.length > 0) {
        void bgSend({
          type: 'TRACK_LOGIN_USERNAME',
          origin: ORIGIN,
          username: step1User,
        });
      }
      return null;
    }

    const { user } = findFormPair(pwEl || scopeEl || activeField);
    let username = (user?.value || '').trim();

    if (!username) {
      const scopeInputs = Array.from(scope.querySelectorAll('input'));
      const hiddenOrReadonlyUser = scopeInputs.find((el) => {
        const t = (el.type || 'text').toLowerCase();
        if (t === 'password' || t === 'submit' || t === 'button' || t === 'checkbox' || t === 'radio' || t === 'file') {
          return false;
        }
        const val = (el.value || '').trim();
        if (val.length === 0 || val.length > 120 || /[\r\n]/.test(val)) return false;
        const hints = fieldHintString(el);
        return USER_HINT_RE.test(hints) && !SKIP_HINT_RE.test(hints);
      });
      if (hiddenOrReadonlyUser) {
        username = hiddenOrReadonlyUser.value.trim();
      }
    }

    if (!username) {
      username = (trackedUsername || pendingStep2?.username || lastFilled?.username || '').trim();
    }

    return {
      url: location.href,
      origin: ORIGIN,
      title: (document.title || '').trim().slice(0, 80) || location.hostname,
      username,
      password,
      userEl: user,
    };
  }

  function isDuplicateSubmission(origin, username, password) {
    if (!lastSubmittedCred) return false;
    if (Date.now() - lastSubmittedCred.ts > SUBMIT_DEDUPE_MS) return false;
    return (
      lastSubmittedCred.origin === origin &&
      lastSubmittedCred.username === username &&
      lastSubmittedCred.password === password
    );
  }

  function rememberSubmittedForDedupe(origin, username, password) {
    if (lastSubmittedCred) {
      lastSubmittedCred.password = '';
    }
    lastSubmittedCred = { origin, username, password, ts: Date.now() };
    clearTimeout(lastSubmittedClearTimer);
    lastSubmittedClearTimer = setTimeout(() => {
      if (lastSubmittedCred) {
        lastSubmittedCred.password = '';
        lastSubmittedCred = null;
      }
    }, SUBMIT_DEDUPE_MS + 200);
  }

  function handleCredentialCapture(scopeEl) {
    const captured = extractSubmittedCredentials(scopeEl);
    if (!captured || captured.password.length === 0) return;

    // Skip if ZeroVault just filled this exact credential without any edits
    if (
      lastFilled &&
      lastFilled.passwordFilled &&
      Date.now() - lastFilled.ts < 60_000 &&
      captured.password === trackedPassword &&
      !userDirty(captured.userEl, lastFilled.username)
    ) {
      return;
    }

    if (isDuplicateSubmission(captured.origin, captured.username, captured.password)) {
      return;
    }
    rememberSubmittedForDedupe(captured.origin, captured.username, captured.password);

    const payload = {
      url: captured.url,
      origin: captured.origin,
      title: captured.title,
      username: captured.username,
      password: captured.password,
    };

    // Optional short-lived fallback in chrome.storage.session when accessible from content script
    trySessionSet({
      [SESSION_FALLBACK_KEY]: {
        ...payload,
        ts: Date.now(),
      },
    });

    // Dispatch immediately before potential page navigation/redirect
    void bgSend({
      type: 'LOGIN_FORM_SUBMITTED',
      payload,
    }).then((res) => {
      if (res?.ok) {
        trySessionRemove([SESSION_FALLBACK_KEY]);
        if ((res.decision === 'save' || res.decision === 'update') && res.capture) {
          showSaveBanner(res.capture);
        }
      }
    });
  }

  async function checkPendingCapturedLogin() {
    // Process optional content-side session fallback first if a redirect cut off the submit message
    const sessionData = await trySessionGet([SESSION_FALLBACK_KEY]);
    const fallback = sessionData[SESSION_FALLBACK_KEY];
    if (
      fallback &&
      typeof fallback === 'object' &&
      typeof fallback.password === 'string' &&
      fallback.password.length > 0 &&
      typeof fallback.ts === 'number' &&
      Date.now() - fallback.ts <= SESSION_FALLBACK_TTL_MS
    ) {
      trySessionRemove([SESSION_FALLBACK_KEY]);
      const submittedRes = await bgSend({
        type: 'LOGIN_FORM_SUBMITTED',
        payload: {
          url: fallback.url || location.href,
          origin: fallback.origin || ORIGIN,
          title: fallback.title || document.title || location.hostname,
          username: fallback.username || '',
          password: fallback.password,
        },
      });
      if (submittedRes?.ok && (submittedRes.decision === 'save' || submittedRes.decision === 'update') && submittedRes.capture) {
        showSaveBanner(submittedRes.capture);
        return;
      }
    } else if (fallback) {
      trySessionRemove([SESSION_FALLBACK_KEY]);
    }

    const res = await bgSend({
      type: 'GET_PENDING_CAPTURED_LOGIN',
      origin: ORIGIN,
      url: location.href,
    });
    if (res?.ok && res.capture && (res.capture.decision === 'save' || res.capture.decision === 'update')) {
      showSaveBanner(res.capture);
    }
  }

  function userDirty(userEl, expectedUsername) {
    if (!userEl) return false;
    return userEl.value.trim().toLowerCase() !== String(expectedUsername || '').trim().toLowerCase();
  }

  async function checkStep2OnPasswordAppear() {
    const inputs = getCandidateInputs(document);
    const hasPw = inputs.some(isPasswordField);
    if (!hasPw) return;
    const res = await bgSend({ action: 'get_pending_step2', origin: ORIGIN });
    if (res?.ok && res.entry) {
      pendingStep2 = res.entry;
      const pw = inputs.find(isPasswordField);
      if (pw && !activeField) {
        activeField = pw;
        ensureShieldUi();
        positionShield();
      }
      if (pw && activeField === pw && !pickerOpen) {
        void openPicker();
      }
    }
  }

  function scheduleDomScan() {
    clearTimeout(scanTimer);
    scanTimer = setTimeout(() => {
      if (location.href !== lastObservedHref) {
        lastObservedHref = location.href;
        void checkPendingCapturedLogin();
      }
      if (activeField && (!document.documentElement.contains(activeField) || !isVisible(activeField))) {
        activeField = null;
        hideShield();
      }
      void checkStep2OnPasswordAppear();
      void evaluateLoginPill(false);
    }, 250);
  }

  // Event listeners
  document.addEventListener('focusin', (ev) => {
    const target = ev.target;
    if (!(target instanceof HTMLInputElement)) return;
    if (isLoginField(target)) {
      activeField = target;
      ensureShieldUi();
      positionShield();
      if (isPasswordField(target) && pendingStep2 && !pickerOpen) {
        void openPicker();
      }
    }
  }, true);

  document.addEventListener('input', (ev) => {
    const target = ev.target;
    if (!(target instanceof HTMLInputElement)) return;
    if (isPasswordField(target)) {
      trackedPassword = target.value;
      if (lastFilled && lastFilled.passwordFilled && (ev.isTrusted || Date.now() - lastFilled.ts > 500)) {
        lastFilled.passwordFilled = false;
      }
    } else if (isUsernameField(target)) {
      trackedUsername = target.value;
    }
  }, true);

  document.addEventListener('submit', (ev) => {
    if (!ev.isTrusted) return;
    const form = ev.target instanceof HTMLFormElement ? ev.target : null;
    handleCredentialCapture(form);
  }, true);

  document.addEventListener('click', (ev) => {
    if (!ev.isTrusted) return;
    const target = ev.target;
    if (pickerOpen && shieldHost && !ev.composedPath().includes(shieldHost)) {
      closePicker();
    }
    if (pillExpanded && pillHost && !ev.composedPath().includes(pillHost)) {
      pillExpanded = false;
      const chin = pillShadow?.querySelector('.zv-pill-chin');
      const drawer = pillShadow?.querySelector('.zv-pill-drawer');
      if (chin) {
        chin.classList.remove('expanded');
        chin.setAttribute('aria-expanded', 'false');
      }
      if (drawer) drawer.style.display = 'none';
    }
    if (!isOwnUiEvent(ev) && target instanceof HTMLElement) {
      const btn = findLoginSubmitButton(target);
      if (btn) {
        const form = btn.closest('form');
        handleCredentialCapture(form || btn);
      }
    }
  }, true);

  document.addEventListener('keydown', (ev) => {
    if (!ev.isTrusted) return;
    if (ev.key === 'Escape') {
      if (bannerHost) {
        dismissBanner(true);
        return;
      }
      if (pillExpanded) {
        pillExpanded = false;
        const chin = pillShadow?.querySelector('.zv-pill-chin');
        const drawer = pillShadow?.querySelector('.zv-pill-drawer');
        if (chin) {
          chin.classList.remove('expanded');
          chin.setAttribute('aria-expanded', 'false');
        }
        if (drawer) drawer.style.display = 'none';
        return;
      }
      if (pickerOpen) {
        closePicker();
      }
    }
    if (ev.key === 'Enter' && ev.target instanceof HTMLInputElement && isPasswordField(ev.target)) {
      trackedPassword = ev.target.value;
      if (ev.target.value.length > 0) {
        handleCredentialCapture(ev.target.form || ev.target);
      }
    }
  }, true);

  window.addEventListener('scroll', () => {
    if (positioned) positionShield();
  }, { passive: true, capture: true });

  window.addEventListener('resize', () => {
    if (positioned) positionShield();
  }, { passive: true });

  // Handle popup-triggered fill requests
  if (ext.runtime?.onMessage) {
    ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (ext.runtime.id && sender?.id && sender.id !== ext.runtime.id) return false;
      if (msg?.type === 'PENDING_CAPTURED_LOGIN_READY' && msg.capture) {
        showSaveBanner(msg.capture);
        sendResponse({ ok: true });
        return false;
      }
      if (msg?.action === 'zv_fill_from_popup' && msg.item) {
        const mode = msg.mode === 'username' || msg.mode === 'password' ? msg.mode : 'all';
        fillItem(msg.item, activeField, mode).then(
          (filled) => sendResponse({ ok: filled }),
          () => sendResponse({ ok: false }),
        );
        return true;
      }
      return false;
    });
  }

  const observer = new MutationObserver(() => scheduleDomScan());
  observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['type', 'style', 'class', 'hidden'],
  });

  function injectWebAuthnScript() {
    if (globalThis.__zvWebAuthnInjected) return;
    globalThis.__zvWebAuthnInjected = true;
    try {
      if (document.querySelector('script[data-zv-webauthn="1"]')) return;
      const script = document.createElement('script');
      script.src = ext.runtime.getURL('page_webauthn.js');
      script.async = false;
      script.dataset.zvWebauthn = '1';
      script.addEventListener('load', () => script.remove(), { once: true });
      script.addEventListener('error', () => script.remove(), { once: true });
      (document.head || document.documentElement).appendChild(script);
    } catch {
      // Ignore injection failures on restricted pages
    }
  }

  window.addEventListener('message', async (event) => {
    if (event.source !== window) return;
    const data = event.data;
    if (!data || typeof data !== 'object') return;
    if (data.__zvWebAuthn !== true || data.direction !== 'request') return;
    if (typeof data.nonce !== 'string' || data.nonce.length === 0 || data.nonce.length > 128) return;
    if (data.action !== 'webauthn_create' && data.action !== 'webauthn_get') return;

    const rawPayload = data.payload && typeof data.payload === 'object' ? data.payload : {};
    const sanitizedPayload = { ...rawPayload };
    delete sanitizedPayload.origin;

    const res = await bgSend({
      action: data.action,
      origin: ORIGIN,
      payload: sanitizedPayload,
    });

    if (ORIGIN === 'null') return;
    const targetOrigin = ORIGIN;
    const reply = res && typeof res === 'object'
      ? res
      : { ok: false, fallback: true, code: 'BRIDGE_ERROR', message: 'Respuesta inválida del puente.' };

    try {
      window.postMessage(
        {
          ...reply,
          __zvWebAuthn: true,
          direction: 'response',
          nonce: data.nonce,
        },
        targetOrigin,
      );
    } catch {
      // Window may have navigated away while awaiting response
    }
  });

  injectWebAuthnScript();
  void checkPendingCapturedLogin();
  setTimeout(() => {
    void checkPendingCapturedLogin();
  }, 900);
  window.addEventListener('load', () => void checkPendingCapturedLogin());
  window.addEventListener('pageshow', () => void checkPendingCapturedLogin());
  window.addEventListener('popstate', () => void checkPendingCapturedLogin());
  window.addEventListener('hashchange', () => void checkPendingCapturedLogin());
  window.addEventListener('focus', () => {
    if (pillState === 'locked' || pillState === 'closed') {
      void evaluateLoginPill(true);
    }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && (pillState === 'locked' || pillState === 'closed')) {
      void evaluateLoginPill(true);
    }
  });
  scheduleDomScan();
})();
