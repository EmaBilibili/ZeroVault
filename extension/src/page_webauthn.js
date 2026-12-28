(() => {
  'use strict';

  if (globalThis.__zvWebAuthnPatched) return;
  if (location.protocol !== 'http:' && location.protocol !== 'https:') return;

  const creds = globalThis.navigator?.credentials;
  if (!creds || typeof creds.create !== 'function' || typeof creds.get !== 'function') {
    return;
  }

  globalThis.__zvWebAuthnPatched = true;

  const origCreate = creds.create.bind(creds);
  const origGet = creds.get.bind(creds);
  const DEFAULT_TIMEOUT_MS = 125_000;
  const MIN_TIMEOUT_MS = 5_000;
  const MAX_TIMEOUT_MS = 300_000;

  /**
   * Converts an ArrayBuffer, TypedArray/DataView, or UTF-8 string to unpadded base64url.
   * @param {ArrayBuffer | ArrayBufferView | string | null | undefined} input
   * @returns {string}
   */
  function toBase64Url(input) {
    if (input == null) return '';
    if (typeof input === 'string') return input;

    let bytes;
    if (
      input instanceof ArrayBuffer ||
      Object.prototype.toString.call(input) === '[object ArrayBuffer]'
    ) {
      bytes = new Uint8Array(input);
    } else if (ArrayBuffer.isView(input)) {
      bytes = new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    } else {
      throw new TypeError('Unsupported binary buffer type for WebAuthn encoding.');
    }

    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      const slice = bytes.subarray(i, i + chunkSize);
      binary += String.fromCharCode(...slice);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  /**
   * Converts a base64url string (padded or unpadded) into a fresh ArrayBuffer.
   * @param {string} b64url
   * @returns {ArrayBuffer}
   */
  function fromBase64Url(b64url) {
    if (typeof b64url !== 'string' || b64url.length === 0) {
      return new ArrayBuffer(0);
    }
    let b64 = b64url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4;
    if (pad === 2) b64 += '==';
    else if (pad === 3) b64 += '=';
    else if (pad === 1) throw new Error('Invalid base64url string length.');

    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  /**
   * Generates a per-request random nonce for postMessage correlation.
   * @returns {string}
   */
  function randomNonce() {
    if (globalThis.crypto && typeof globalThis.crypto.randomUUID === 'function') {
      return globalThis.crypto.randomUUID();
    }
    const buf = new Uint8Array(16);
    globalThis.crypto.getRandomValues(buf);
    let hex = '';
    for (let i = 0; i < buf.length; i += 1) {
      hex += buf[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  /**
   * Minimal CBOR reader to extract the `authData` byte string from a WebAuthn
   * `attestationObject` without external dependencies.
   * @param {ArrayBuffer} buffer
   * @returns {ArrayBuffer}
   */
  function extractAuthDataFromAttestation(buffer) {
    const view = new DataView(buffer);
    const bytes = new Uint8Array(buffer);
    let offset = 0;

    function readLength(addInfo) {
      if (addInfo < 24) return addInfo;
      if (addInfo === 24) {
        const v = view.getUint8(offset);
        offset += 1;
        return v;
      }
      if (addInfo === 25) {
        const v = view.getUint16(offset, false);
        offset += 2;
        return v;
      }
      if (addInfo === 26) {
        const v = view.getUint32(offset, false);
        offset += 4;
        return v;
      }
      if (addInfo === 27) {
        const hi = view.getUint32(offset, false);
        const lo = view.getUint32(offset + 4, false);
        offset += 8;
        return hi * 0x100000000 + lo;
      }
      throw new Error('Unsupported CBOR length encoding.');
    }

    function skipItem() {
      const initial = view.getUint8(offset);
      offset += 1;
      const major = initial >> 5;
      const addInfo = initial & 0x1f;
      if (major === 0 || major === 1) {
        readLength(addInfo);
      } else if (major === 2 || major === 3) {
        offset += readLength(addInfo);
      } else if (major === 4) {
        const count = readLength(addInfo);
        for (let i = 0; i < count; i += 1) skipItem();
      } else if (major === 5) {
        const count = readLength(addInfo);
        for (let i = 0; i < count * 2; i += 1) skipItem();
      } else if (major === 6) {
        readLength(addInfo);
        skipItem();
      } else if (major === 7) {
        if (addInfo === 24) offset += 1;
        else if (addInfo === 25) offset += 2;
        else if (addInfo === 26) offset += 4;
        else if (addInfo === 27) offset += 8;
      }
    }

    function readText() {
      const initial = view.getUint8(offset);
      offset += 1;
      const major = initial >> 5;
      const addInfo = initial & 0x1f;
      if (major !== 3) throw new Error('Expected CBOR text key.');
      const len = readLength(addInfo);
      const slice = bytes.subarray(offset, offset + len);
      offset += len;
      return new TextDecoder().decode(slice);
    }

    function readBytes() {
      const initial = view.getUint8(offset);
      offset += 1;
      const major = initial >> 5;
      const addInfo = initial & 0x1f;
      if (major !== 2) throw new Error('Expected CBOR byte string.');
      const len = readLength(addInfo);
      const copy = new Uint8Array(len);
      copy.set(bytes.subarray(offset, offset + len));
      offset += len;
      return copy.buffer;
    }

    try {
      const initial = view.getUint8(offset);
      offset += 1;
      if ((initial >> 5) !== 5) return new ArrayBuffer(0);
      const mapLen = readLength(initial & 0x1f);
      for (let i = 0; i < mapLen; i += 1) {
        const key = readText();
        if (key === 'authData') {
          return readBytes();
        }
        skipItem();
      }
    } catch {
      return new ArrayBuffer(0);
    }
    return new ArrayBuffer(0);
  }

  function serializeDescriptorList(list) {
    if (!Array.isArray(list)) return undefined;
    return list.map((item) => ({
      type: typeof item?.type === 'string' ? item.type : 'public-key',
      id: toBase64Url(item?.id),
      ...(Array.isArray(item?.transports) ? { transports: item.transports.slice() } : {}),
    }));
  }

  function serializeCreateOptions(pk) {
    const out = {
      rp: {
        id: typeof pk.rp?.id === 'string' && pk.rp.id.length > 0 ? pk.rp.id : location.hostname,
        name: typeof pk.rp?.name === 'string' && pk.rp.name.length > 0
          ? pk.rp.name
          : (pk.rp?.id || location.hostname),
      },
      user: {
        id: toBase64Url(pk.user?.id),
        name: typeof pk.user?.name === 'string' ? pk.user.name : '',
        displayName: typeof pk.user?.displayName === 'string'
          ? pk.user.displayName
          : (typeof pk.user?.name === 'string' ? pk.user.name : ''),
      },
      challenge: toBase64Url(pk.challenge),
      pubKeyCredParams: Array.isArray(pk.pubKeyCredParams)
        ? pk.pubKeyCredParams.map((p) => ({
          type: typeof p?.type === 'string' ? p.type : 'public-key',
          alg: Number(p?.alg),
        }))
        : [],
    };
    const excludeCredentials = serializeDescriptorList(pk.excludeCredentials);
    if (excludeCredentials) out.excludeCredentials = excludeCredentials;
    if (pk.authenticatorSelection && typeof pk.authenticatorSelection === 'object') {
      out.authenticatorSelection = {
        ...(pk.authenticatorSelection.authenticatorAttachment
          ? { authenticatorAttachment: String(pk.authenticatorSelection.authenticatorAttachment) }
          : {}),
        ...(pk.authenticatorSelection.residentKey
          ? { residentKey: String(pk.authenticatorSelection.residentKey) }
          : {}),
        ...(typeof pk.authenticatorSelection.requireResidentKey === 'boolean'
          ? { requireResidentKey: pk.authenticatorSelection.requireResidentKey }
          : {}),
        ...(pk.authenticatorSelection.userVerification
          ? { userVerification: String(pk.authenticatorSelection.userVerification) }
          : {}),
      };
    }
    if (typeof pk.attestation === 'string') out.attestation = pk.attestation;
    if (typeof pk.timeout === 'number' && Number.isFinite(pk.timeout)) out.timeout = pk.timeout;
    return out;
  }

  function serializeGetOptions(pk) {
    const out = {
      rpId: typeof pk.rpId === 'string' && pk.rpId.length > 0 ? pk.rpId : location.hostname,
      challenge: toBase64Url(pk.challenge),
    };
    const allowCredentials = serializeDescriptorList(pk.allowCredentials);
    if (allowCredentials) out.allowCredentials = allowCredentials;
    if (typeof pk.userVerification === 'string') out.userVerification = pk.userVerification;
    if (typeof pk.timeout === 'number' && Number.isFinite(pk.timeout)) out.timeout = pk.timeout;
    return out;
  }

  function computeTimeoutMs(pk) {
    if (typeof pk?.timeout === 'number' && Number.isFinite(pk.timeout) && pk.timeout > 0) {
      return Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, pk.timeout + 5_000));
    }
    return DEFAULT_TIMEOUT_MS;
  }

  function buildCreateCredential(res) {
    const rawIdB64 = typeof res.rawIdB64url === 'string' && res.rawIdB64url.length > 0
      ? res.rawIdB64url
      : String(res.id || '');
    const rawId = fromBase64Url(rawIdB64);
    const clientDataJSON = fromBase64Url(res.clientDataJsonB64url);
    const attestationObject = fromBase64Url(res.attestationObjectB64url);
    const publicKey = typeof res.publicKeySpkiB64url === 'string' && res.publicKeySpkiB64url.length > 0
      ? fromBase64Url(res.publicKeySpkiB64url)
      : null;
    const authenticatorData = typeof res.authenticatorDataB64url === 'string' && res.authenticatorDataB64url.length > 0
      ? fromBase64Url(res.authenticatorDataB64url)
      : extractAuthDataFromAttestation(attestationObject);
    const publicKeyAlgorithm = typeof res.algorithm === 'number' ? res.algorithm : -7;
    const credId = typeof res.id === 'string' && res.id.length > 0 ? res.id : rawIdB64;

    const response = {
      clientDataJSON,
      attestationObject,
      getTransports: () => ['internal'],
      getAuthenticatorData: () => authenticatorData,
      getPublicKey: () => publicKey,
      getPublicKeyAlgorithm: () => publicKeyAlgorithm,
    };

    return {
      id: credId,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: credId,
        rawId: rawIdB64,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: res.clientDataJsonB64url,
          attestationObject: res.attestationObjectB64url,
          transports: ['internal'],
          ...(authenticatorData.byteLength > 0
            ? { authenticatorData: toBase64Url(authenticatorData) }
            : {}),
          ...(publicKey ? { publicKey: res.publicKeySpkiB64url } : {}),
          publicKeyAlgorithm,
        },
      }),
    };
  }

  function buildGetCredential(res) {
    const rawIdB64 = typeof res.rawIdB64url === 'string' && res.rawIdB64url.length > 0
      ? res.rawIdB64url
      : String(res.id || '');
    const rawId = fromBase64Url(rawIdB64);
    const clientDataJSON = fromBase64Url(res.clientDataJsonB64url);
    const authenticatorData = fromBase64Url(res.authenticatorDataB64url);
    const signature = fromBase64Url(res.signatureB64url);
    const userHandle = typeof res.userHandleB64url === 'string' && res.userHandleB64url.length > 0
      ? fromBase64Url(res.userHandleB64url)
      : null;
    const credId = typeof res.id === 'string' && res.id.length > 0 ? res.id : rawIdB64;

    const response = {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle,
    };

    return {
      id: credId,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: credId,
        rawId: rawIdB64,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: res.clientDataJsonB64url,
          authenticatorData: res.authenticatorDataB64url,
          signature: res.signatureB64url,
          ...(userHandle ? { userHandle: res.userHandleB64url } : {}),
        },
      }),
    };
  }

  function sendBridgeRequest(action, payload, timeoutMs, signal) {
    return new Promise((resolve) => {
      if (signal?.aborted) {
        resolve({ ok: false, code: 'ABORTED', message: 'Operación cancelada.' });
        return;
      }

      const nonce = randomNonce();
      const targetOrigin = location.origin === 'null' ? '*' : location.origin;
      let settled = false;
      let timer = null;

      function cleanup() {
        window.removeEventListener('message', onMessage);
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
        }
        if (signal && typeof signal.removeEventListener === 'function') {
          signal.removeEventListener('abort', onAbort);
        }
      }

      function finish(reply) {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(reply && typeof reply === 'object' ? reply : { ok: false, fallback: true, code: 'TIMEOUT' });
      }

      function onAbort() {
        finish({ ok: false, code: 'ABORTED', message: 'Operación cancelada.' });
      }

      function onMessage(event) {
        if (event.source !== window) return;
        const data = event.data;
        if (!data || typeof data !== 'object') return;
        if (data.__zvWebAuthn !== true || data.direction !== 'response') return;
        if (data.nonce !== nonce) return;
        finish(data);
      }

      window.addEventListener('message', onMessage);
      if (signal && typeof signal.addEventListener === 'function') {
        signal.addEventListener('abort', onAbort, { once: true });
      }

      timer = setTimeout(() => {
        finish({ ok: false, fallback: true, code: 'PASSKEY_TIMEOUT', message: 'Tiempo de espera agotado.' });
      }, timeoutMs);

      try {
        window.postMessage(
          {
            __zvWebAuthn: true,
            direction: 'request',
            nonce,
            action,
            payload,
          },
          targetOrigin,
        );
      } catch {
        finish({ ok: false, fallback: true, code: 'BRIDGE_ERROR' });
      }
    });
  }

  function shouldFallback(reply) {
    if (!reply || typeof reply !== 'object') return true;
    if (reply.fallback === true || reply.status === 'fallback') return true;
    const code = String(reply.code || '');
    if (code === 'PASSKEY_REJECTED' || reply.status === 'rejected') return false;
    return true;
  }

  function makeDomError(name, message) {
    if (typeof DOMException === 'function') {
      return new DOMException(message, name);
    }
    const err = new Error(message);
    err.name = name;
    return err;
  }

  creds.create = async function zvCredentialsCreate(options) {
    if (!options || !options.publicKey) {
      return origCreate(options);
    }

    let serialized;
    try {
      serialized = serializeCreateOptions(options.publicKey);
    } catch {
      return origCreate(options);
    }

    const reply = await sendBridgeRequest(
      'webauthn_create',
      serialized,
      computeTimeoutMs(options.publicKey),
      options.signal,
    );

    if (reply.code === 'ABORTED') {
      throw makeDomError('AbortError', reply.message || 'The operation was aborted.');
    }

    if (reply.ok === true && reply.result && typeof reply.result === 'object') {
      try {
        return buildCreateCredential(reply.result);
      } catch {
        return origCreate(options);
      }
    }

    if (!shouldFallback(reply)) {
      throw makeDomError(
        'NotAllowedError',
        reply.message || 'La solicitud de Passkey fue rechazada.',
      );
    }

    return origCreate(options);
  };

  creds.get = async function zvCredentialsGet(options) {
    if (!options || !options.publicKey) {
      return origGet(options);
    }

    let serialized;
    try {
      serialized = serializeGetOptions(options.publicKey);
    } catch {
      return origGet(options);
    }

    const reply = await sendBridgeRequest(
      'webauthn_get',
      serialized,
      computeTimeoutMs(options.publicKey),
      options.signal,
    );

    if (reply.code === 'ABORTED') {
      throw makeDomError('AbortError', reply.message || 'The operation was aborted.');
    }

    if (reply.ok === true && reply.result && typeof reply.result === 'object') {
      try {
        return buildGetCredential(reply.result);
      } catch {
        return origGet(options);
      }
    }

    if (!shouldFallback(reply)) {
      throw makeDomError(
        'NotAllowedError',
        reply.message || 'La solicitud de Passkey fue rechazada.',
      );
    }

    return origGet(options);
  };
})();
