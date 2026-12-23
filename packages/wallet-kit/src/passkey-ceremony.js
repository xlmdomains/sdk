/**
 * Shared passkey ceremony transport for `https://id.xlm.domains` CAP-51 hardware passkeys.
 * Uses inline WebAuthn Level 3 Related Origin Requests (`navigator.credentials`) on
 * modern browsers for 1-tap native biometrics (no popup window), falling back cleanly
 * to the exact-origin `id.xlm.domains` popup ceremony when ROR is unavailable.
 */

export const ID_AIRLOCK_ORIGIN = 'https://id.xlm.domains';
export const ID_AIRLOCK_RP_ID = 'id.xlm.domains';

export const ROR_ELIGIBLE_ORIGINS = new Set([
  'https://xlm.domains',
  'https://www.xlm.domains',
  'https://id.xlm.domains',
]);

export const PRF_ALLOWED_ORIGINS = new Set([
  'https://xlm.domains',
  'https://www.xlm.domains',
  'https://id.xlm.domains',
]);

export function isPrfAllowedOrigin(rawOrigin) {
  if (typeof rawOrigin !== 'string' || !rawOrigin) return false;
  try {
    const parsed = new URL(rawOrigin);
    if (parsed.origin !== rawOrigin) return false;
    if (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')) {
      return true;
    }
    return PRF_ALLOWED_ORIGINS.has(parsed.origin);
  } catch {
    return false;
  }
}

const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const textEncoder = new TextEncoder();

export function getIdAirlockOrigin() {
  if (typeof window !== 'undefined') {
    const host = window.location?.hostname || '';
    const isLocal = host === 'localhost' || host === '127.0.0.1';
    if (isLocal && typeof window.__XLM_ID_AIRLOCK_ORIGIN__ === 'string' && window.__XLM_ID_AIRLOCK_ORIGIN__) {
      const parsed = new URL(window.__XLM_ID_AIRLOCK_ORIGIN__);
      if (parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1')) {
        return parsed.origin;
      }
    }
  }
  return ID_AIRLOCK_ORIGIN;
}

function generateCeremonyId() {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(input) {
  if (typeof input !== 'string' || !/^[A-Za-z0-9_-]+$/.test(input)) {
    throw new Error('Invalid base64url payload');
  }
  const padded = input + '='.repeat((4 - (input.length % 4)) % 4);
  const bin = atob(padded.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBigInt(bytes) {
  return BigInt(`0x${bytesToHex(bytes) || '0'}`);
}

function assertValidP256Uncompressed(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 65 || bytes[0] !== 0x04) {
    throw new Error('Expected 65-byte uncompressed NIST P-256 public key');
  }
  const x = bytesToBigInt(bytes.subarray(1, 33));
  const y = bytesToBigInt(bytes.subarray(33, 65));
  if (x <= 0n || x >= P256_P || y <= 0n || y >= P256_P) {
    throw new Error('P-256 coordinates out of field range');
  }
  const lhs = (y * y) % P256_P;
  const x3 = (((x * x) % P256_P) * x) % P256_P;
  const threeX = (3n * x) % P256_P;
  const rhs = (x3 - threeX + P256_B + 3n * P256_P) % P256_P;
  if (lhs !== rhs) {
    throw new Error('Public key is not on NIST P-256 curve');
  }
  return bytes;
}

function decodeCborValue(bytes, offset, depth = 0) {
  if (depth > 8) throw new Error('CBOR nesting limit exceeded');
  if (offset >= bytes.length) throw new Error('Unexpected end of CBOR');
  const initial = bytes[offset++];
  const major = initial >> 5;
  const additional = initial & 0x1f;

  function readUint(add) {
    if (add < 24) return add;
    if (add === 24) {
      if (offset + 1 > bytes.length) throw new Error('CBOR uint8 truncated');
      return bytes[offset++];
    }
    if (add === 25) {
      if (offset + 2 > bytes.length) throw new Error('CBOR uint16 truncated');
      const v = (bytes[offset] << 8) | bytes[offset + 1];
      offset += 2;
      return v;
    }
    if (add === 26) {
      if (offset + 4 > bytes.length) throw new Error('CBOR uint32 truncated');
      const v =
        (bytes[offset] * 0x1000000) +
        (bytes[offset + 1] << 16) +
        (bytes[offset + 2] << 8) +
        bytes[offset + 3];
      offset += 4;
      return v;
    }
    throw new Error(`Unsupported CBOR length info ${add}`);
  }

  if (major === 0) return { value: readUint(additional), offset };
  if (major === 1) return { value: -1 - readUint(additional), offset };
  if (major === 2) {
    const len = readUint(additional);
    if (offset + len > bytes.length) throw new Error('CBOR byte string truncated');
    return { value: bytes.subarray(offset, offset + len), offset: offset + len };
  }
  if (major === 3) {
    const len = readUint(additional);
    if (offset + len > bytes.length) throw new Error('CBOR text string truncated');
    return { value: new TextDecoder().decode(bytes.subarray(offset, offset + len)), offset: offset + len };
  }
  if (major === 4) {
    const len = readUint(additional);
    const arr = [];
    for (let i = 0; i < len; i++) {
      const item = decodeCborValue(bytes, offset, depth + 1);
      arr.push(item.value);
      offset = item.offset;
    }
    return { value: arr, offset };
  }
  if (major === 5) {
    const len = readUint(additional);
    const map = new Map();
    for (let i = 0; i < len; i++) {
      const k = decodeCborValue(bytes, offset, depth + 1);
      const v = decodeCborValue(bytes, k.offset, depth + 1);
      if (map.has(k.value)) throw new Error('Duplicate CBOR map key');
      map.set(k.value, v.value);
      offset = v.offset;
    }
    return { value: map, offset };
  }
  if (major === 7) {
    if (additional === 20) return { value: false, offset };
    if (additional === 21) return { value: true, offset };
    if (additional === 22) return { value: null, offset };
  }
  throw new Error(`Unsupported CBOR major type ${major}`);
}

async function extractP256FromCredential(response) {
  if (typeof response.getPublicKey === 'function') {
    const alg = typeof response.getPublicKeyAlgorithm === 'function' ? response.getPublicKeyAlgorithm() : -7;
    if (alg !== -7) {
      throw new Error(`Unsupported passkey algorithm (${alg}); CAP-51 requires ES256 (P-256)`);
    }
    const spki = response.getPublicKey();
    if (spki) {
      const imported = await crypto.subtle.importKey(
        'spki',
        spki,
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['verify']
      );
      const raw = new Uint8Array(await crypto.subtle.exportKey('raw', imported));
      return assertValidP256Uncompressed(raw);
    }
  }

  const attBytes = new Uint8Array(response.attestationObject);
  const attDecoded = decodeCborValue(attBytes, 0);
  if (attDecoded.offset !== attBytes.length || !(attDecoded.value instanceof Map)) {
    throw new Error('Malformed attestationObject CBOR');
  }
  const authData = attDecoded.value.get('authData');
  if (!(authData instanceof Uint8Array) || authData.length < 55) {
    throw new Error('Missing attested credential data in attestationObject');
  }
  const credIdLen = (authData[53] << 8) | authData[54];
  const coseOffset = 55 + credIdLen;
  if (coseOffset >= authData.length) {
    throw new Error('Missing COSE public key bytes in authData');
  }
  const coseSlice = authData.subarray(coseOffset);
  const coseDecoded = decodeCborValue(coseSlice, 0);
  if (coseDecoded.offset !== coseSlice.length || !(coseDecoded.value instanceof Map)) {
    throw new Error('Malformed COSE public key in attestationObject');
  }
  const cose = coseDecoded.value;
  if (cose.get(1) !== 2 || cose.get(3) !== -7 || cose.get(-1) !== 1) {
    throw new Error('Passkey must be an ES256 (NIST P-256) EC2 key');
  }
  const x = cose.get(-2);
  const y = cose.get(-3);
  if (!(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) {
    throw new Error('Invalid P-256 coordinates in COSE key');
  }
  const uncompressed = new Uint8Array(65);
  uncompressed[0] = 0x04;
  uncompressed.set(x, 1);
  uncompressed.set(y, 33);
  return assertValidP256Uncompressed(uncompressed);
}

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export function resolveInlineRpId() {
  if (typeof window === 'undefined' || typeof PublicKeyCredential === 'undefined' || !navigator?.credentials) {
    return null;
  }
  if (window.__XLM_ID_FORCE_POPUP__) {
    return null;
  }
  const origin = window.location?.origin || '';
  const host = window.location?.hostname || '';
  const isLocal = host === 'localhost' || host === '127.0.0.1';
  if (isLocal) {
    return window.__XLM_ID_AIRLOCK_ORIGIN__ ? null : host;
  }
  if (ROR_ELIGIBLE_ORIGINS.has(origin)) {
    return ID_AIRLOCK_RP_ID;
  }
  return null;
}

function toValidPrf32Bytes(raw) {
  if (!raw) return null;
  let view = null;
  if (raw instanceof Uint8Array) {
    view = new Uint8Array(raw);
  } else if (raw instanceof ArrayBuffer) {
    view = new Uint8Array(raw);
  } else if (ArrayBuffer.isView(raw)) {
    view = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  } else if (Array.isArray(raw) && raw.length === 32) {
    view = Uint8Array.from(raw);
  }
  if (!view || view.length !== 32) return null;
  let nonZero = false;
  for (let i = 0; i < 32; i++) {
    if (view[i] !== 0) {
      nonZero = true;
      break;
    }
  }
  if (!nonZero) {
    view.fill(0);
    return null;
  }
  const copy = new Uint8Array(32);
  copy.set(view);
  return copy;
}

async function tryInlinePasskeyCeremony({
  action,
  challengeB64u,
  domain = '',
  userLabel = '',
  allowCredentialIds = [],
  timeoutMs = 90_000,
  rpId = ID_AIRLOCK_RP_ID,
  prfSaltB64u = '',
}) {
  const challengeBytes = base64UrlToBytes(challengeB64u);
  const cleanDomain = String(domain || 'Passkey Account').slice(0, 80);
  const cleanLabel = String(userLabel || cleanDomain || 'xlm-user').slice(0, 80);
  const cleanAllowIds = Array.isArray(allowCredentialIds)
    ? allowCredentialIds.filter((v) => typeof v === 'string' && v.length > 0).slice(0, 16)
    : [];
  const effectiveTimeout = Math.max(15_000, Math.min(120_000, Number(timeoutMs) || 90_000));
  const prfSaltBytes = prfSaltB64u ? base64UrlToBytes(prfSaltB64u) : null;
  if (prfSaltBytes && prfSaltBytes.length !== 32) {
    prfSaltBytes.fill(0);
    throw new Error('prfSaltB64u must decode to exactly 32 bytes.');
  }

  try {
    if (action === 'enroll') {
      const userId = crypto.getRandomValues(new Uint8Array(32));
      const excludeCredentials = cleanAllowIds.map((id) => ({
        type: 'public-key',
        id: base64UrlToBytes(id),
      }));
      const credential = await navigator.credentials.create({
        publicKey: {
          challenge: challengeBytes,
          rp: { id: rpId, name: '.xlm ID' },
          user: {
            id: userId,
            name: cleanLabel,
            displayName: cleanDomain,
          },
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
          authenticatorSelection: {
            residentKey: 'required',
            requireResidentKey: true,
            userVerification: 'required',
          },
          extensions: { prf: {} },
          timeout: effectiveTimeout,
          attestation: 'none',
          ...(excludeCredentials.length > 0 ? { excludeCredentials } : {}),
        },
      });
      if (!credential || !credential.response) {
        throw new Error('Passkey creation returned no credential.');
      }
      const resp = credential.response;
      if (typeof resp.getAuthenticatorData === 'function') {
        const authBuf = resp.getAuthenticatorData();
        if (authBuf) {
          const authBytes = new Uint8Array(authBuf);
          if (authBytes.length < 37 || (authBytes[32] & 0x05) !== 0x05) {
            throw new Error('Passkey registration missing required user verification.');
          }
        }
      }
      const pub65 = await extractP256FromCredential(resp);
      const rpIdHashHex = await sha256Hex(textEncoder.encode(rpId));
      const transports = typeof resp.getTransports === 'function' ? resp.getTransports() : [];
      const extRes = typeof credential.getClientExtensionResults === 'function' ? credential.getClientExtensionResults() : null;
      return {
        ok: true,
        action: 'enroll',
        rpId,
        rpIdHashHex,
        credentialIdB64u: bytesToBase64Url(new Uint8Array(credential.rawId)),
        publicKeyUncompressedHex: bytesToHex(pub65),
        attestationObjectB64u: bytesToBase64Url(new Uint8Array(resp.attestationObject)),
        clientDataJsonB64u: bytesToBase64Url(new Uint8Array(resp.clientDataJSON)),
        transports,
        prfEnabled: Boolean(extRes?.prf?.enabled),
      };
    }

    const allowCredentials = cleanAllowIds.map((id) => ({
      type: 'public-key',
      id: base64UrlToBytes(id),
    }));
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: challengeBytes,
        rpId,
        userVerification: 'required',
        timeout: effectiveTimeout,
        ...(allowCredentials.length > 0 ? { allowCredentials } : {}),
        ...(prfSaltBytes ? { extensions: { prf: { eval: { first: prfSaltBytes } } } } : {}),
      },
    });
    if (!assertion || !assertion.response) {
      throw new Error('Passkey sign-in returned no response.');
    }
    const resp = assertion.response;
    const authData = new Uint8Array(resp.authenticatorData);
    if (authData.length < 37 || (authData[32] & 0x05) !== 0x05) {
      throw new Error('Passkey response missing required user verification.');
    }
    const extRes = typeof assertion.getClientExtensionResults === 'function' ? assertion.getClientExtensionResults() : null;
    const prfOutputBytes = prfSaltBytes ? toValidPrf32Bytes(extRes?.prf?.results?.first) : null;
    return {
      ok: true,
      action: 'assert',
      rpId,
      credentialIdB64u: bytesToBase64Url(new Uint8Array(assertion.rawId)),
      authenticatorDataB64u: bytesToBase64Url(authData),
      clientDataJsonB64u: bytesToBase64Url(new Uint8Array(resp.clientDataJSON)),
      signatureDerB64u: bytesToBase64Url(new Uint8Array(resp.signature)),
      ...(prfSaltBytes ? { prfEnabled: Boolean(prfOutputBytes), prfOutputBytes } : {}),
    };
  } finally {
    if (prfSaltBytes) prfSaltBytes.fill(0);
  }
}

function openPopupPasskeyCeremony({
  action,
  challengeB64u,
  domain = '',
  userLabel = '',
  allowCredentialIds = [],
  timeoutMs = 120_000,
  prfSaltB64u = '',
}) {
  const airlockOrigin = getIdAirlockOrigin();
  const ceremonyId = generateCeremonyId();
  const targetUrl = `${airlockOrigin}/?origin=${encodeURIComponent(window.location.origin)}&cid=${encodeURIComponent(ceremonyId)}`;

  const width = 480;
  const height = 640;
  const left = Math.max(0, Math.round((window.screenX || 0) + ((window.outerWidth || 1024) - width) / 2));
  const top = Math.max(0, Math.round((window.screenY || 0) + ((window.outerHeight || 768) - height) / 2));
  const features = `popup=yes,width=${width},height=${height},left=${left},top=${top},resizable=yes,scrollbars=yes`;

  const popup = window.open(targetUrl, `xlm_id_${ceremonyId}`, features);
  if (!popup) {
    return Promise.reject(new Error(`Passkey popup was blocked. Allow popups for ${new URL(airlockOrigin).host} and try again.`));
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    let requestSent = false;
    let closePoll = null;
    let timer = null;

    const cleanup = () => {
      window.removeEventListener('message', onMessage);
      if (closePoll) clearInterval(closePoll);
      if (timer) clearTimeout(timer);
    };

    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        if (!popup.closed) popup.close();
      } catch {
        // Ignore cross-origin close restrictions
      }
      if (err) reject(err);
      else resolve(data);
    };

    const onMessage = (event) => {
      if (event.origin !== airlockOrigin || event.source !== popup) return;
      const msg = event.data;
      if (!msg || typeof msg !== 'object' || msg.ceremonyId !== ceremonyId) return;

      if (msg.type === 'xlm-id:ready' && !requestSent) {
        requestSent = true;
        try {
          popup.postMessage(
            {
              type: 'xlm-id:request',
              ceremonyId,
              action,
              challengeB64u,
              domain: String(domain || ''),
              userLabel: String(userLabel || domain || ''),
              allowCredentialIds: Array.isArray(allowCredentialIds) ? allowCredentialIds : [],
              ...(prfSaltB64u ? { prfSaltB64u } : {}),
            },
            airlockOrigin
          );
        } catch (postErr) {
          finish(new Error(`Failed to dispatch passkey request: ${postErr?.message || 'postMessage error'}`));
        }
        return;
      }

      if (msg.type === 'xlm-id:result') {
        if (msg.ok) {
          const out = { ...msg };
          if (msg.prfOutputBuffer instanceof ArrayBuffer) {
            const tmpView = new Uint8Array(msg.prfOutputBuffer);
            out.prfOutputBytes = toValidPrf32Bytes(tmpView);
            tmpView.fill(0);
            delete out.prfOutputBuffer;
          } else if (out.prfOutputBuffer !== undefined) {
            delete out.prfOutputBuffer;
          }
          finish(null, out);
        } else {
          finish(new Error(msg.error || 'Passkey ceremony cancelled or failed.'));
        }
      }
    };

    window.addEventListener('message', onMessage);

    closePoll = setInterval(() => {
      try {
        if (popup.closed) {
          finish(new Error('Passkey ceremony window was closed before completion.'));
        }
      } catch {
        // Ignore transient window state read errors
      }
    }, 350);

    timer = setTimeout(() => {
      finish(new Error('Passkey ceremony timed out. Please try again.'));
    }, timeoutMs);
  });
}

/**
 * Trigger an OS passkey ceremony (inline Related Origin Request first, popup fallback if needed).
 * @param {{
 *   action: 'enroll' | 'assert',
 *   challengeB64u: string,
 *   domain?: string,
 *   userLabel?: string,
 *   allowCredentialIds?: string[],
 *   timeoutMs?: number,
 *   prfSaltB64u?: string,
 *   forcePopup?: boolean,
 * }} opts
 * @returns {Promise<object>}
 */
export async function openPasskeyCeremony({
  action,
  challengeB64u,
  domain = '',
  userLabel = '',
  allowCredentialIds = [],
  timeoutMs = 120_000,
  prfSaltB64u = '',
  forcePopup = false,
} = {}) {
  if (typeof window === 'undefined') {
    throw new Error('Passkey ceremony requires a browser environment.');
  }
  if (action !== 'enroll' && action !== 'assert') {
    throw new Error('Invalid passkey ceremony action.');
  }
  if (typeof challengeB64u !== 'string' || !/^[A-Za-z0-9_-]{16,256}$/.test(challengeB64u)) {
    throw new Error('challengeB64u must be a valid base64url challenge.');
  }
  if (prfSaltB64u) {
    if (action !== 'assert') {
      throw new Error('WebAuthn PRF salt evaluation is only supported on assert ceremonies.');
    }
    if (!isPrfAllowedOrigin(window.location?.origin || '')) {
      throw new Error('WebAuthn PRF is not permitted for this origin.');
    }
    if (typeof prfSaltB64u !== 'string' || !/^[A-Za-z0-9_-]{43,44}$/.test(prfSaltB64u)) {
      throw new Error('prfSaltB64u must be a valid 32-byte base64url string.');
    }
    const decoded = base64UrlToBytes(prfSaltB64u);
    const decodedLen = decoded.length;
    decoded.fill(0);
    if (decodedLen !== 32) {
      throw new Error('prfSaltB64u must decode to exactly 32 bytes.');
    }
  }

  const inlineRpId = forcePopup ? null : resolveInlineRpId();
  if (inlineRpId) {
    try {
      return await tryInlinePasskeyCeremony({
        action,
        challengeB64u,
        domain,
        userLabel,
        allowCredentialIds,
        timeoutMs,
        rpId: inlineRpId,
        prfSaltB64u,
      });
    } catch (err) {
      if (err?.name === 'NotAllowedError' || err?.name === 'AbortError') {
        throw new Error('Passkey prompt was cancelled.');
      }
      const isOriginFallback = err?.name === 'SecurityError'
        || /related origin|not allowed for this origin|relying party/i.test(String(err?.message || ''));
      if (!isOriginFallback) {
        throw err;
      }
    }
  }

  return await openPopupPasskeyCeremony({
    action,
    challengeB64u,
    domain,
    userLabel,
    allowCredentialIds,
    timeoutMs,
    prfSaltB64u,
  });
}
