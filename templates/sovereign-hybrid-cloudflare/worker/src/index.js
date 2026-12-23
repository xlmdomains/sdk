/**
 * Sovereign Hybrid Merchant Cloudflare Worker (v1.0.3)
 *
 * Bridges an immutable, yield-endowed ICP Certified Asset Canister (public storefront)
 * with private Web2 secrets, raw-body webhooks, D1 atomic storage, edge-gated /admin
 * protection (@xlmdomains/auth + WebAuthn Passkeys), Zero-PII @xlmdomains/checkout,
 * HTTP x402 v2 machine commerce, and scheduled() Cloudflare Cron reconciliation.
 */
import { createEdgeAuthHandlers } from '@xlmdomains/auth/middleware';
import {
  createPasskeyAuthenticationOptions,
  createPasskeyRegistrationOptions,
  verifyOnChainDomainOwner,
  verifyPasskeyAuthentication,
  verifyPasskeyRegistration,
} from '@xlmdomains/auth/passkey';
import { createEdgeCheckoutHandlers } from '@xlmdomains/checkout/middleware';
import { createMerchantDiscoveryHandlers } from '@xlmdomains/checkout/discovery';
import { getCanisterHealth } from '@xlmdomains/checkout/telemetry';
import { reconcilePendingSodaxOrders } from '@xlmdomains/checkout/reconciler';
import {
  formatStroopsToDecimal,
  parseAmountToStroops,
  verifyCheckoutSessionToken,
} from '@xlmdomains/checkout/shared';

const ADMIN_SESSION_COOKIE = '__Host-merchant_admin';
const PASSKEY_REG_COOKIE = '__Host-merchant_pk_reg';
const PASSKEY_LOGIN_COOKIE = '__Host-merchant_pk_login';
const CANISTER_ID_REGEX = /^[a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5}-[a-z0-9]{5}-cai$/;
const STRIPE_TOLERANCE_SECONDS = 300;
const ADMIN_SESSION_IDLE_SEC = 900; // 15-minute idle timeout
const ADMIN_SESSION_HARD_SEC = 7200; // 2-hour hard cap
const PASSKEY_CHALLENGE_TTL_SEC = 300;
const encoder = new TextEncoder();

// Authoritative server-side SKU catalog (USD cents). Never trust client-supplied prices.
const CATALOG_PRICES_CENTS = Object.freeze({
  'starter-pack': { name: 'Starter Pack', unitAmountCents: 2500 },
  'pro-pack': { name: 'Pro Pack', unitAmountCents: 7500 },
});

function resolveSafeSameOriginUrl(rawPath, fallbackPath, origin) {
  if (
    typeof rawPath !== 'string'
    || !rawPath.startsWith('/')
    || rawPath.startsWith('//')
    || rawPath.includes('\\')
  ) {
    return `${origin}${fallbackPath}`;
  }
  try {
    const resolved = new URL(rawPath, origin);
    return resolved.origin === origin ? `${origin}${rawPath}` : `${origin}${fallbackPath}`;
  } catch {
    return `${origin}${fallbackPath}`;
  }
}

function baseSecurityHeaders(extra = {}) {
  return {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'X-Frame-Options': 'SAMEORIGIN',
    ...extra,
  };
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(
    JSON.stringify(payload, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)),
    {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...baseSecurityHeaders(extraHeaders),
    },
  });
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (normA.length === 0 || normA.length !== normB.length) return false;
  let diff = 0;
  for (let i = 0; i < normA.length; i++) {
    diff |= normA.charCodeAt(i) ^ normB.charCodeAt(i);
  }
  return diff === 0;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

function parseCookies(cookieHeader) {
  const out = Object.create(null);
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = v;
  }
  return out;
}

function formatCookie(name, value, maxAgeSec, { sameSite = 'Strict' } = {}) {
  return `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=${sameSite}; Max-Age=${maxAgeSec}`;
}

function b64UrlEncodeUtf8(str) {
  const bytes = encoder.encode(str);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64UrlDecodeUtf8(str) {
  const clean = String(str || '');
  if (!/^[A-Za-z0-9_-]+$/.test(clean) || clean.length % 4 === 1) return null;
  const padded = clean.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((clean.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

function randomCspNonce() {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function htmlSecurityHeaders(nonce) {
  return baseSecurityHeaders({
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': [
      "default-src 'none'",
      `script-src 'nonce-${nonce}' 'strict-dynamic'`,
      `style-src 'nonce-${nonce}'`,
      "img-src 'self' data:",
      "connect-src 'self'",
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join('; '),
  });
}

function withCorsHeaders(res, cors) {
  if (!cors || Object.keys(cors).length === 0) return res;
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(cors)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

async function createAdminSessionCookie(subject, ownerAddress, secret, existingIat = null) {
  const nowSec = Math.floor(Date.now() / 1000);
  const iat = Number.isFinite(existingIat) ? existingIat : nowSec;
  const hardExp = iat + ADMIN_SESSION_HARD_SEC;
  const maxAge = Math.max(0, Math.min(ADMIN_SESSION_IDLE_SEC, hardExp - nowSec));
  const payloadStr = JSON.stringify({ s: subject, o: ownerAddress, iat, ls: nowSec, exp: hardExp });
  const sigHex = await hmacSha256Hex(secret, payloadStr);
  const token = `${b64UrlEncodeUtf8(payloadStr)}.${sigHex}`;
  return formatCookie(ADMIN_SESSION_COOKIE, token, maxAge, { sameSite: 'Strict' });
}

async function verifyAdminSessionCookie(cookieHeader, secret) {
  if (!secret || secret.length < 16) return null;
  const cookies = parseCookies(cookieHeader);
  const rawToken = cookies[ADMIN_SESSION_COOKIE];
  if (!rawToken) return null;

  let decoded;
  try {
    decoded = decodeURIComponent(rawToken);
  } catch {
    decoded = rawToken;
  }
  const parts = decoded.split('.');
  if (parts.length !== 2) return null;
  const [b64Payload, providedHex] = parts;
  let payloadStr;
  try {
    payloadStr = b64UrlDecodeUtf8(b64Payload);
  } catch {
    return null;
  }
  if (!payloadStr) return null;

  const expectedHex = await hmacSha256Hex(secret, payloadStr);
  if (!timingSafeEqualHex(providedHex, expectedHex)) return null;

  let fields;
  try {
    fields = JSON.parse(payloadStr);
  } catch {
    return null;
  }
  const subject = String(fields?.s || '');
  const ownerAddress = String(fields?.o || '');
  const iat = Number(fields?.iat);
  const lastSeen = Number(fields?.ls);
  const hardExp = Number(fields?.exp);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!subject || !ownerAddress || !Number.isFinite(iat) || !Number.isFinite(lastSeen) || !Number.isFinite(hardExp)) {
    return null;
  }
  if (nowSec > hardExp || nowSec - lastSeen > ADMIN_SESSION_IDLE_SEC) {
    return null;
  }
  return { subject, ownerAddress, iat, hardExp };
}

function createD1ChallengeStore(db) {
  return {
    async put(id, record, ttlSec) {
      const expiresAt = Math.floor(Date.now() / 1000) + Math.max(30, Number(ttlSec) || 300);
      await db.prepare(
        'INSERT OR REPLACE INTO auth_challenges (id, payload_json, expires_at) VALUES (?1, ?2, ?3)'
      ).bind(String(id), JSON.stringify(record), expiresAt).run();
    },
    async consume(id) {
      const row = await db.prepare(
        'DELETE FROM auth_challenges WHERE id = ?1 RETURNING payload_json, expires_at'
      ).bind(String(id)).first();
      if (!row || Number(row.expires_at) < Math.floor(Date.now() / 1000)) {
        return null;
      }
      try {
        return JSON.parse(String(row.payload_json));
      } catch {
        return null;
      }
    },
  };
}

function createD1NullifierStore(db) {
  const normKey = (key) => String(key || '').trim().toLowerCase();
  return {
    async has(key) {
      const k = normKey(key);
      if (!k) return false;
      const row = await db.prepare(
        'SELECT nullifier_key FROM checkout_nullifiers WHERE nullifier_key = ?1 LIMIT 1'
      ).bind(k).first();
      return Boolean(row);
    },
    async claim(key, meta = {}) {
      const k = normKey(key);
      if (!k) return false;
      const res = await db.prepare(
        'INSERT OR IGNORE INTO checkout_nullifiers (nullifier_key, order_id, claimed_at) VALUES (?1, ?2, ?3)'
      ).bind(k, String(meta?.orderId || ''), Math.floor(Date.now() / 1000)).run();
      return Number(res?.meta?.changes || 0) === 1;
    },
    async claimAtomic(keys, meta = {}) {
      const unique = Array.from(new Set((Array.isArray(keys) ? keys : []).map(normKey).filter(Boolean)));
      if (unique.length === 0) return false;
      const nowSec = Math.floor(Date.now() / 1000);
      const orderId = String(meta?.orderId || '');
      const stmts = unique.map((k) =>
        db.prepare(
          'INSERT OR IGNORE INTO checkout_nullifiers (nullifier_key, order_id, claimed_at) VALUES (?1, ?2, ?3)'
        ).bind(k, orderId, nowSec)
      );
      const results = await db.batch(stmts);
      const inserted = [];
      let allInserted = true;
      for (let i = 0; i < unique.length; i++) {
        if (Number(results?.[i]?.meta?.changes || 0) === 1) {
          inserted.push(unique[i]);
        } else {
          allInserted = false;
        }
      }
      if (!allInserted) {
        if (inserted.length > 0) {
          await db.batch(
            inserted.map((prev) => db.prepare('DELETE FROM checkout_nullifiers WHERE nullifier_key = ?1').bind(prev))
          );
        }
        return false;
      }
      return true;
    },
  };
}

async function verifyStripeWebhookSignature(rawBody, signatureHeader, webhookSecret) {
  if (!webhookSecret || !signatureHeader) return false;
  const pairs = signatureHeader.split(',').map((s) => s.trim());
  let timestamp = '';
  const signatures = [];

  for (const pair of pairs) {
    const [k, v] = pair.split('=');
    if (k === 't' && v) timestamp = v;
    else if (k === 'v1' && v) signatures.push(v);
  }
  if (!timestamp || signatures.length === 0) return false;

  const tsSec = Number(timestamp);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsSec) || Math.abs(nowSec - tsSec) > STRIPE_TOLERANCE_SECONDS) {
    return false;
  }

  const expectedHex = await hmacSha256Hex(webhookSecret, `${timestamp}.${rawBody}`);
  return signatures.some((sig) => timingSafeEqualHex(sig, expectedHex));
}

function validateSameOriginCsrf(request, expectedOrigin) {
  if (request.method !== 'POST') return 'Method not allowed';
  const reqOrigin = request.headers.get('Origin');
  if (reqOrigin && reqOrigin.toLowerCase() !== expectedOrigin.toLowerCase()) {
    return 'Origin mismatch';
  }
  const secFetchSite = request.headers.get('Sec-Fetch-Site');
  if (secFetchSite && secFetchSite !== 'same-origin') {
    return 'Cross-site request blocked';
  }
  if (request.headers.get('X-XLM-Auth-Client') !== '1') {
    return 'Missing X-XLM-Auth-Client CSRF header';
  }
  return null;
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const INLINE_B64_HELPERS = `
    const b64ToBuf = (s) => {
      const clean = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
      const padded = clean + '==='.slice((clean.length + 3) % 4);
      const bin = atob(padded);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    };
    const bufToB64 = (buf) => {
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
    };
`;

function renderEdgeLockScreen(merchantDomain, hasPasskeys = false) {
  const safeDomain = escapeHtml(merchantDomain || 'yourstore.xlm');
  const nonce = randomCspNonce();
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Merchant Edge Lock — ${safeDomain}</title>
  <style nonce="${nonce}">
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #090d16; color: #f8fafc; font-family: system-ui, -apple-system, sans-serif; }
    .card { max-width: 440px; width: 92%; padding: 28px; border-radius: 16px; background: #111827; border: 1px solid #1f2937; display: flex; flex-direction: column; gap: 14px; }
    h1 { margin: 0; font-size: 1.25rem; }
    p { margin: 0; color: #cbd5e1; font-size: 0.9375rem; line-height: 1.5; }
    .btn { min-height: 48px; padding: 11px 16px; border-radius: 10px; font-size: 0.9375rem; font-weight: 700; cursor: pointer; border: 0; }
    .btn-primary { background: #0369a1; color: #ffffff; }
    .btn-secondary { background: #1e293b; color: #f8fafc; border: 1px solid #334155; }
    .status { min-height: 1.2em; font-size: 0.875rem; color: #cbd5e1; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Restricted Merchant Console</h1>
    <p>Edge authentication is enforced for <strong>${safeDomain}</strong> (15-minute idle / 2-hour session limit).</p>
    <button id="xlm-login-btn" type="button" class="btn btn-primary">Sign in with .xlm</button>
    ${hasPasskeys ? '<button id="passkey-login-btn" type="button" class="btn btn-secondary">Unlock with Face ID / Passkey</button>' : ''}
    <div id="status" class="status" role="status" aria-live="polite"></div>
  </main>
  <script type="module" nonce="${nonce}">
    const statusEl = document.getElementById('status');
    ${INLINE_B64_HELPERS}
    document.getElementById('xlm-login-btn')?.addEventListener('click', async () => {
      statusEl.textContent = 'Starting Sign in with .xlm...';
      try {
        const res = await fetch('/api/auth/start', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' }, body: '{}' });
        const data = await res.json();
        if (!res.ok || !data.authorizeUrl) throw new Error(data.error || 'Unable to start sign-in');
        const parsedUrl = new URL(data.authorizeUrl);
        if (parsedUrl.protocol !== 'https:' && parsedUrl.hostname !== 'localhost' && parsedUrl.hostname !== '127.0.0.1') {
          throw new Error('Unsafe Airlock authorizeUrl');
        }
        window.location.assign(parsedUrl.toString());
      } catch (err) { statusEl.textContent = err.message; }
    });
    const pkBtn = document.getElementById('passkey-login-btn');
    if (pkBtn) {
      pkBtn.addEventListener('click', async () => {
        statusEl.textContent = 'Checking registered Passkey...';
        try {
          const sRes = await fetch('/api/auth/passkey/login/start', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' }, body: '{}' });
          const sData = await sRes.json();
          if (!sRes.ok || !sData.options) throw new Error(sData.error || 'Passkey start failed');
          const opts = sData.options;
          const cred = await navigator.credentials.get({
            publicKey: { ...opts, challenge: b64ToBuf(opts.challenge), allowCredentials: (opts.allowCredentials || []).map((c) => ({ ...c, id: b64ToBuf(c.id) })) },
          });
          if (!cred) throw new Error('Passkey cancelled');
          const fRes = await fetch('/api/auth/passkey/login/finish', {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' },
            body: JSON.stringify({ credential: { id: cred.id, rawId: bufToB64(cred.rawId), type: cred.type, response: { clientDataJSON: bufToB64(cred.response.clientDataJSON), authenticatorData: bufToB64(cred.response.authenticatorData), signature: bufToB64(cred.response.signature) } } }),
          });
          const fData = await fRes.json();
          if (!fRes.ok || !fData.ok) throw new Error(fData.error || 'Passkey verification failed');
          window.location.reload();
        } catch (err) { statusEl.textContent = err.message; }
      });
    }
  </script>
</body>
</html>`;
  return new Response(html, {
    status: 401,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...htmlSecurityHeaders(nonce) },
  });
}

function renderAdminCallbackHtml() {
  const nonce = randomCspNonce();
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Verifying .xlm Sign-In...</title>
  <style nonce="${nonce}">
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #090d16; color: #f8fafc; font-family: system-ui, sans-serif; }
  </style>
</head>
<body>
  <p id="msg">Completing Sign in with .xlm verification...</p>
  <script type="module" nonce="${nonce}">
    const msg = document.getElementById('msg');
    const p = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    if (window.history?.replaceState) window.history.replaceState(null, '', window.location.pathname);
    const err = p.get('error');
    if (err) { msg.textContent = err; }
    else {
      fetch('/api/auth/verify', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' },
        body: JSON.stringify({ signedXdr: p.get('signed_xdr') || '', state: p.get('state') || '', domain: p.get('domain') || '' }),
      }).then(async (r) => {
        const d = await r.json().catch(() => ({}));
        if (!r.ok || !d.ok) throw new Error(d.error || 'Verification failed');
        window.location.replace('/admin');
      }).catch((e) => { msg.textContent = e.message; });
    }
  </script>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...htmlSecurityHeaders(nonce) },
  });
}

function renderAuthenticatedAdminHtml(session, passkeyCount) {
  const safeDomain = escapeHtml(session.subject);
  const safeOwner = escapeHtml(session.ownerAddress);
  const nonce = randomCspNonce();
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Merchant Console — ${safeDomain}</title>
  <style nonce="${nonce}">
    body { margin: 0; min-height: 100vh; background: #090d16; color: #f8fafc; font-family: system-ui, sans-serif; padding: 28px 16px; }
    .wrap { max-width: 720px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
    .card { padding: 20px; border-radius: 14px; background: #111827; border: 1px solid #1f2937; }
    h1, h2 { margin: 0 0 8px; }
    .desc { margin: 0 0 12px; color: #cbd5e1; }
    .btn { min-height: 44px; padding: 10px 16px; border-radius: 10px; font-weight: 700; cursor: pointer; border: 0; background: #0369a1; color: #fff; }
    .btn-ghost { background: transparent; border: 1px solid #334155; color: #cbd5e1; }
    .status { margin: 10px 0 0; color: #cbd5e1; }
    code { color: #38bdf8; word-break: break-all; }
  </style>
</head>
<body>
  <main class="wrap">
    <section class="card">
      <h1>Authenticated: ${safeDomain}</h1>
      <p class="desc">Owner: <code>${safeOwner}</code> · Registered Passkeys: <strong>${passkeyCount}</strong></p>
      <button id="logout-btn" type="button" class="btn btn-ghost">Sign Out</button>
    </section>
    ${passkeyCount === 0 ? `<section class="card">
      <h2>Skip wallet popups next time</h2>
      <p class="desc">Bind a Face ID / Touch ID Passkey to ${safeDomain}. Passkeys auto-revoke if the domain transfers or locks on Soroban.</p>
      <button id="enroll-passkey-btn" type="button" class="btn">Enable Passkey Unlock</button>
      <p id="pk-status" class="status" role="status"></p>
    </section>` : ''}
  </main>
  <script type="module" nonce="${nonce}">
    ${INLINE_B64_HELPERS}
    document.getElementById('logout-btn')?.addEventListener('click', async () => {
      await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin', headers: { 'X-XLM-Auth-Client': '1' } });
      window.location.reload();
    });
    const enrollBtn = document.getElementById('enroll-passkey-btn');
    if (enrollBtn) {
      enrollBtn.addEventListener('click', async () => {
        const st = document.getElementById('pk-status');
        st.textContent = 'Creating Passkey...';
        try {
          const sRes = await fetch('/api/auth/passkey/register/start', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' }, body: '{}' });
          const sData = await sRes.json();
          if (!sRes.ok || !sData.options) throw new Error(sData.error || 'Start failed');
          const opts = sData.options;
          const cred = await navigator.credentials.create({
            publicKey: {
              ...opts,
              challenge: b64ToBuf(opts.challenge),
              user: { ...opts.user, id: b64ToBuf(opts.user.id) },
              excludeCredentials: (opts.excludeCredentials || []).map((c) => ({ ...c, id: b64ToBuf(c.id) })),
            },
          });
          if (!cred) throw new Error('Cancelled');
          const fRes = await fetch('/api/auth/passkey/register/finish', {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' },
            body: JSON.stringify({ credential: { id: cred.id, rawId: bufToB64(cred.rawId), type: cred.type, response: { clientDataJSON: bufToB64(cred.response.clientDataJSON), attestationObject: bufToB64(cred.response.attestationObject), transports: typeof cred.response.getTransports === 'function' ? cred.response.getTransports() : [] } } }),
          });
          const fData = await fRes.json();
          if (!fRes.ok || !fData.ok) throw new Error(fData.error || 'Finish failed');
          window.location.reload();
        } catch (err) { st.textContent = err.message; }
      });
    }
  </script>
</body>
</html>`;
  return new Response(html, {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...htmlSecurityHeaders(nonce) },
  });
}

function resolveCorsHeaders(request, env) {
  const origin = request.headers.get('Origin');
  if (!origin) return {};
  const requestOrigin = new URL(request.url).origin;
  const allowList = String(env.ALLOWED_ORIGINS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (origin === requestOrigin || allowList.includes(origin)) {
    return {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Idempotency-Key, X-XLM-Auth-Client, X-XLM-Pay-Client',
      'Access-Control-Allow-Credentials': 'true',
      Vary: 'Origin',
    };
  }
  return {};
}

function buildCheckoutHandlersForEnv(env, origin) {
  return createEdgeCheckoutHandlers({
    merchantDomain: env.MERCHANT_XLM_DOMAIN || 'yourstore.xlm',
    redirectUri: `${origin}/checkout/callback`,
    expectedOrigin: origin,
    sessionSecret: env.CHECKOUT_SESSION_SECRET,
    nullifierStore: createD1NullifierStore(env.ORDERS_DB),
    async resolveOrder(orderId) {
      const row = await env.ORDERS_DB.prepare(
        'SELECT * FROM orders WHERE order_id = ?1 LIMIT 1'
      ).bind(String(orderId)).first();
      if (!row) return null;
      return {
        orderId: row.order_id,
        status: row.status,
        asset: row.asset,
        amount: row.expected_amount,
        merchantDomain: row.merchant_domain,
        merchantAddress: row.merchant_address || '',
        txHash: row.tx_hash,
        intentHash: row.intent_hash || '',
        createdAtSec: Number(row.created_at),
      };
    },
    async onPendingIntent(pending) {
      const nowSec = Math.floor(Date.now() / 1000);
      await env.ORDERS_DB.prepare(
        `INSERT OR REPLACE INTO pending_crypto_orders (
          order_id, order_ref, expected_asset, expected_amount_stroops, expected_amount,
          merchant_domain, merchant_address, hub_address, intent_hash, src_tx_hash,
          src_chain, session_token, status, created_at, deadline_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'PENDING_SETTLEMENT', ?13, ?14)`
      ).bind(
        String(pending.orderId),
        String(pending.orderId),
        String(pending.expectedAsset || 'USDC'),
        parseAmountToStroops(pending.expectedAmount, 7).toString(),
        String(pending.expectedAmount),
        String(pending.merchantDomain || env.MERCHANT_XLM_DOMAIN || ''),
        String(pending.merchantAddress || ''),
        String(pending.hubAddress || ''),
        String(pending.intentHash || ''),
        String(pending.srcTxHash || ''),
        String(pending.srcChain || ''),
        String(pending.sessionToken || ''),
        nowSec,
        Number(pending.pendingDeadlineSec || nowSec + 3600)
      ).run();
    },
    async onSettled(result) {
      const s = result?.settlement || result || {};
      const orderId = String(result?.orderId || s.orderId || '');
      if (!orderId) return;
      const nowSec = Math.floor(Date.now() / 1000);
      const payer = String(s.payerAddress || '');
      const txHash = String(s.txHash || '');
      const intentHash = String(result?.intentHash || '');
      await env.ORDERS_DB.batch([
        env.ORDERS_DB.prepare(
          "UPDATE orders SET status = 'PAID', asset = ?1, tx_hash = ?2, intent_hash = ?3, payer_address = ?4, paid_at = ?5 WHERE order_id = ?6"
        ).bind(String(s.asset || 'USDC'), txHash, intentHash, payer, nowSec, orderId),
        env.ORDERS_DB.prepare(
          "UPDATE pending_crypto_orders SET status = 'PAID', dst_tx_hash = ?1, intent_hash = COALESCE(NULLIF(?2, ''), intent_hash), payer_address = ?3, settled_at = ?4 WHERE order_id = ?5"
        ).bind(txHash, intentHash, payer, nowSec, orderId),
      ]);
    },
  });
}

async function handleApiRoute(request, url, env) {
  const path = url.pathname;
  const origin = (env.MERCHANT_ORIGIN || url.origin).replace(/\/+$/, '');
  const merchantDomain = String(env.MERCHANT_XLM_DOMAIN || 'yourstore.xlm').trim().toLowerCase();
  const rpId = String(env.PASSKEY_RP_ID || new URL(origin).hostname).trim().toLowerCase();
  const cors = resolveCorsHeaders(request, env);

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: { ...cors, ...baseSecurityHeaders() } });
  }

  if (path === '/api/health' && request.method === 'GET') {
    const cidValid = CANISTER_ID_REGEX.test(String(env.ASSET_CANISTER_ID || '').trim());
    return jsonResponse(
      {
        ok: true,
        runtime: 'cloudflare-worker',
        version: '1.0.3',
        archMode: env.ARCH_MODE || 'arch-b',
        canisterConfigured: cidValid,
        d1Configured: Boolean(env.ORDERS_DB),
        passkeyEnabled: Boolean(env.ORDERS_DB),
        merchantDomain,
      },
      200,
      cors
    );
  }

  // ── Sign in with .xlm (@xlmdomains/auth/middleware + D1) ──
  if (path === '/api/auth/start' || path === '/api/auth/verify') {
    if (!env.ORDERS_DB || !env.ADMIN_SESSION_SECRET || env.ADMIN_SESSION_SECRET.length < 16) {
      return jsonResponse({ error: 'Configure ORDERS_DB and ADMIN_SESSION_SECRET (>=16 chars).' }, 503, cors);
    }
    const authHandlers = createEdgeAuthHandlers({
      clientDomain: merchantDomain,
      mode: 'owner',
      expectedOrigin: origin,
      expectedRedirectUri: `${origin}/admin/callback`,
      pinnedOwner: env.MERCHANT_PINNED_OWNER || undefined,
      store: createD1ChallengeStore(env.ORDERS_DB),
      async onVerified(result) {
        const countRow = await env.ORDERS_DB.prepare(
          'SELECT COUNT(*) AS cnt FROM admin_passkeys WHERE domain = ?1 AND owner_address = ?2'
        ).bind(result.domain, result.address).first();
        const passkeyCount = Number(countRow?.cnt || 0);
        const setCookie = await createAdminSessionCookie(result.domain, result.address, env.ADMIN_SESSION_SECRET);
        return jsonResponse(
          {
            ok: true,
            domain: result.domain,
            address: result.address,
            passkeyCount,
            suggestPasskeyEnroll: passkeyCount === 0,
          },
          200,
          { ...cors, 'Set-Cookie': setCookie }
        );
      },
    });
    const authRes = path === '/api/auth/start' ? await authHandlers.handleStart(request) : await authHandlers.handleVerify(request);
    return withCorsHeaders(authRes, cors);
  }

  if (path === '/api/auth/logout' && request.method === 'POST') {
    const csrfErr = validateSameOriginCsrf(request, origin);
    if (csrfErr) return jsonResponse({ error: csrfErr }, 403, cors);
    return jsonResponse({ ok: true }, 200, { ...cors, 'Set-Cookie': formatCookie(ADMIN_SESSION_COOKIE, '', 0) });
  }

  // ── WebAuthn Passkey Enrollment & Passwordless Login ──
  if (path === '/api/auth/passkey/register/start') {
    if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405, cors);
    const csrfErr = validateSameOriginCsrf(request, origin);
    if (csrfErr) return jsonResponse({ error: csrfErr }, 403, cors);
    const session = await verifyAdminSessionCookie(request.headers.get('Cookie'), env.ADMIN_SESSION_SECRET);
    if (!session || !env.ORDERS_DB) return jsonResponse({ error: 'Authentication required' }, 401, cors);
    if (env.MERCHANT_PINNED_OWNER && session.ownerAddress !== env.MERCHANT_PINNED_OWNER) {
      return jsonResponse({ error: 'Owner does not match MERCHANT_PINNED_OWNER' }, 403, cors);
    }

    try {
      const existing = await env.ORDERS_DB.prepare(
        'SELECT credential_id FROM admin_passkeys WHERE domain = ?1'
      ).bind(session.subject).all();
      const excludeIds = (existing?.results || []).map((r) => String(r.credential_id));
      const options = await createPasskeyRegistrationOptions({
        domain: session.subject,
        address: session.ownerAddress,
        rpId,
        excludeCredentialIds: excludeIds,
      });
      const challengeId = crypto.randomUUID();
      await createD1ChallengeStore(env.ORDERS_DB).put(
        challengeId,
        { challenge: options.challenge, domain: session.subject, ownerAddress: session.ownerAddress },
        PASSKEY_CHALLENGE_TTL_SEC
      );
      return jsonResponse(
        { ok: true, options },
        200,
        { ...cors, 'Set-Cookie': formatCookie(PASSKEY_REG_COOKIE, challengeId, PASSKEY_CHALLENGE_TTL_SEC) }
      );
    } catch (err) {
      return jsonResponse({ error: err?.message || 'Unable to start passkey registration' }, 400, cors);
    }
  }

  if (path === '/api/auth/passkey/register/finish') {
    if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405, cors);
    const csrfErr = validateSameOriginCsrf(request, origin);
    if (csrfErr) return jsonResponse({ error: csrfErr }, 403, cors);
    const session = await verifyAdminSessionCookie(request.headers.get('Cookie'), env.ADMIN_SESSION_SECRET);
    if (!session || !env.ORDERS_DB) return jsonResponse({ error: 'Authentication required' }, 401, cors);
    if (env.MERCHANT_PINNED_OWNER && session.ownerAddress !== env.MERCHANT_PINNED_OWNER) {
      return jsonResponse({ error: 'Owner does not match MERCHANT_PINNED_OWNER' }, 403, cors);
    }

    const clearRegCookie = formatCookie(PASSKEY_REG_COOKIE, '', 0);
    const challengeId = parseCookies(request.headers.get('Cookie'))[PASSKEY_REG_COOKIE];
    const stored = challengeId ? await createD1ChallengeStore(env.ORDERS_DB).consume(challengeId) : null;
    if (!stored || stored.domain !== session.subject || stored.ownerAddress !== session.ownerAddress) {
      return jsonResponse({ error: 'Missing or expired passkey registration challenge' }, 401, { ...cors, 'Set-Cookie': clearRegCookie });
    }
    try {
      const body = await request.json().catch(() => null);
      const verified = await verifyPasskeyRegistration({
        credential: body?.credential,
        expectedChallenge: stored.challenge,
        expectedOrigin: origin,
        expectedRpId: rpId,
      });
      const nowSec = Math.floor(Date.now() / 1000);
      await env.ORDERS_DB.prepare(
        `INSERT INTO admin_passkeys (
          credential_id, domain, owner_address, label, alg, public_key_jwk, sign_count, transports_json, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`
      ).bind(
        verified.credentialId,
        session.subject,
        session.ownerAddress,
        String(body?.label || '').slice(0, 64),
        verified.alg,
        JSON.stringify(verified.publicKeyJwk),
        verified.signCount,
        JSON.stringify(verified.transports || []),
        nowSec
      ).run();

      return jsonResponse({ ok: true, credentialId: verified.credentialId }, 200, { ...cors, 'Set-Cookie': clearRegCookie });
    } catch (err) {
      return jsonResponse({ error: err?.message || 'Passkey registration failed' }, 400, { ...cors, 'Set-Cookie': clearRegCookie });
    }
  }

  if (path === '/api/auth/passkey/login/start') {
    if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405, cors);
    const csrfErr = validateSameOriginCsrf(request, origin);
    if (csrfErr) return jsonResponse({ error: csrfErr }, 403, cors);
    if (!env.ORDERS_DB || !env.ADMIN_SESSION_SECRET || env.ADMIN_SESSION_SECRET.length < 16) {
      return jsonResponse({ error: 'ORDERS_DB and ADMIN_SESSION_SECRET (>=16 chars) required' }, 503, cors);
    }

    try {
      const rows = await env.ORDERS_DB.prepare(
        'SELECT credential_id FROM admin_passkeys WHERE domain = ?1'
      ).bind(merchantDomain).all();
      const allowIds = (rows?.results || []).map((r) => String(r.credential_id));
      if (allowIds.length === 0) {
        return jsonResponse({ error: 'No Passkeys registered for this domain' }, 404, cors);
      }
      const options = await createPasskeyAuthenticationOptions({ rpId, allowCredentialIds: allowIds });
      const challengeId = crypto.randomUUID();
      await createD1ChallengeStore(env.ORDERS_DB).put(
        challengeId,
        { challenge: options.challenge, domain: merchantDomain },
        PASSKEY_CHALLENGE_TTL_SEC
      );
      return jsonResponse(
        { ok: true, options },
        200,
        { ...cors, 'Set-Cookie': formatCookie(PASSKEY_LOGIN_COOKIE, challengeId, PASSKEY_CHALLENGE_TTL_SEC) }
      );
    } catch (err) {
      return jsonResponse({ error: err?.message || 'Passkey login start failed' }, 400, cors);
    }
  }

  if (path === '/api/auth/passkey/login/finish') {
    if (request.method !== 'POST') return jsonResponse({ error: 'Method not allowed' }, 405, cors);
    const csrfErr = validateSameOriginCsrf(request, origin);
    if (csrfErr) return jsonResponse({ error: csrfErr }, 403, cors);
    if (!env.ORDERS_DB || !env.ADMIN_SESSION_SECRET || env.ADMIN_SESSION_SECRET.length < 16) {
      return jsonResponse({ error: 'Misconfigured Worker' }, 503, cors);
    }

    const clearLoginCookie = formatCookie(PASSKEY_LOGIN_COOKIE, '', 0);
    const challengeId = parseCookies(request.headers.get('Cookie'))[PASSKEY_LOGIN_COOKIE];
    const stored = challengeId ? await createD1ChallengeStore(env.ORDERS_DB).consume(challengeId) : null;
    if (!stored || stored.domain !== merchantDomain) {
      return jsonResponse({ error: 'Missing or expired Passkey challenge' }, 401, { ...cors, 'Set-Cookie': clearLoginCookie });
    }
    try {
      const body = await request.json().catch(() => null);
      const credId = String(body?.credential?.id || '');
      const pkRow = credId
        ? await env.ORDERS_DB.prepare('SELECT * FROM admin_passkeys WHERE credential_id = ?1 LIMIT 1').bind(credId).first()
        : null;
      if (!pkRow || pkRow.domain !== merchantDomain) {
        return jsonResponse({ error: 'Passkey not found' }, 401, { ...cors, 'Set-Cookie': clearLoginCookie });
      }
      if (env.MERCHANT_PINNED_OWNER && pkRow.owner_address !== env.MERCHANT_PINNED_OWNER) {
        return jsonResponse({ error: 'Passkey owner does not match pinned owner' }, 403, { ...cors, 'Set-Cookie': clearLoginCookie });
      }

      const verified = await verifyPasskeyAuthentication({
        credential: body.credential,
        storedPasskey: {
          credentialId: pkRow.credential_id,
          alg: pkRow.alg,
          publicKeyJwk: pkRow.public_key_jwk,
          signCount: pkRow.sign_count,
        },
        expectedChallenge: stored.challenge,
        expectedOrigin: origin,
        expectedRpId: rpId,
      });

      // Fail closed if .xlm NFT transferred or locked since Passkey enrollment
      try {
        await verifyOnChainDomainOwner({
          domain: pkRow.domain,
          expectedOwner: env.MERCHANT_PINNED_OWNER || pkRow.owner_address,
        });
      } catch (err) {
        if (err?.code === 'PASSKEY_OWNER_REVOKED' || err?.code === 'DOMAIN_LOCKED' || err?.code === 'DOMAIN_EXPIRED') {
          await env.ORDERS_DB.prepare('DELETE FROM admin_passkeys WHERE domain = ?1 AND owner_address = ?2')
            .bind(pkRow.domain, pkRow.owner_address).run();
        }
        return jsonResponse({ error: err?.message || 'Domain ownership check failed' }, 401, { ...cors, 'Set-Cookie': clearLoginCookie });
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const updateRes = await env.ORDERS_DB.prepare(
        'UPDATE admin_passkeys SET sign_count = ?1, last_used_at = ?2 WHERE credential_id = ?3 AND (?1 = 0 OR ?1 > sign_count)'
      ).bind(verified.newSignCount, nowSec, pkRow.credential_id).run();
      if (Number(updateRes?.meta?.changes || 0) !== 1 && verified.newSignCount > 0) {
        return jsonResponse({ error: 'Passkey counter regression rejected' }, 401, { ...cors, 'Set-Cookie': clearLoginCookie });
      }

      const setCookie = await createAdminSessionCookie(pkRow.domain, pkRow.owner_address, env.ADMIN_SESSION_SECRET);
      const headers = new Headers({
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        ...baseSecurityHeaders(cors),
      });
      headers.append('Set-Cookie', setCookie);
      headers.append('Set-Cookie', clearLoginCookie);
      return new Response(JSON.stringify({ ok: true, domain: pkRow.domain, address: pkRow.owner_address }), { status: 200, headers });
    } catch (err) {
      return jsonResponse({ error: err?.message || 'Passkey verification failed' }, 401, { ...cors, 'Set-Cookie': clearLoginCookie });
    }
  }

  // ── Zero-PII Crypto Checkout (@xlmdomains/checkout/middleware + D1) ──
  if (path === '/api/checkout/crypto/session' && request.method === 'POST') {
    if (!env.ORDERS_DB || !env.CHECKOUT_SESSION_SECRET || env.CHECKOUT_SESSION_SECRET.length < 16) {
      return jsonResponse({ error: 'Configure ORDERS_DB and CHECKOUT_SESSION_SECRET (>=16 chars).' }, 503, cors);
    }
    const csrfErr = validateSameOriginCsrf(request, origin);
    if (csrfErr) return jsonResponse({ error: csrfErr }, 403, cors);
    const body = await request.json().catch(() => null);
    if (!body || !Array.isArray(body.lineItems) || body.lineItems.length === 0) {
      return jsonResponse({ error: 'lineItems array is required.' }, 400, cors);
    }
    const asset = String(body.asset || 'USDC').trim().toUpperCase();
    if (asset !== 'USDC') {
      return jsonResponse({ error: 'Only USDC is supported for fixed-USD catalog pricing.' }, 400, cors);
    }
    let totalCents = 0;
    const summaryItems = [];
    for (const item of body.lineItems.slice(0, 8)) {
      const sku = typeof item?.sku === 'string' ? item.sku.trim() : '';
      const catalogEntry = Object.prototype.hasOwnProperty.call(CATALOG_PRICES_CENTS, sku)
        ? CATALOG_PRICES_CENTS[sku]
        : null;
      if (!catalogEntry) return jsonResponse({ error: `Unknown SKU: ${sku || '(missing)'}` }, 400, cors);
      const qty = Math.floor(Number(item?.quantity));
      if (!Number.isFinite(qty) || qty < 1 || qty > 99) return jsonResponse({ error: `Invalid quantity for ${sku}` }, 400, cors);
      const lineCents = catalogEntry.unitAmountCents * qty;
      totalCents += lineCents;
      summaryItems.push({ kind: 'item', label: `${qty}x ${catalogEntry.name}`, amount: (lineCents / 100).toFixed(2) });
    }
    const orderId = `ord-${crypto.randomUUID().replace(/-/g, '').slice(0, 18)}`;
    const amountStr = (totalCents / 100).toFixed(2);
    const nowSec = Math.floor(Date.now() / 1000);

    const handlers = buildCheckoutHandlersForEnv(env, origin);
    const proxyReq = new Request(request.url, {
      method: 'POST',
      headers: request.headers,
      body: JSON.stringify({ orderId, amount: amountStr, asset, items: summaryItems }),
    });
    const sessionRes = await handlers.handleCreateSession(proxyReq);
    if (!sessionRes.ok) {
      return withCorsHeaders(sessionRes, cors);
    }

    await env.ORDERS_DB.prepare(
      `INSERT INTO orders (order_id, channel, status, asset, amount_stroops, expected_amount, merchant_domain, created_at)
       VALUES (?1, 'crypto', 'CREATED', ?2, ?3, ?4, ?5, ?6)`
    ).bind(orderId, asset, parseAmountToStroops(amountStr, 7).toString(), amountStr, merchantDomain, nowSec).run();

    return withCorsHeaders(sessionRes, cors);
  }

  if (path === '/api/checkout/crypto/verify' && request.method === 'POST') {
    if (!env.ORDERS_DB || !env.CHECKOUT_SESSION_SECRET) {
      return jsonResponse({ error: 'Checkout verification not configured.' }, 503, cors);
    }
    const handlers = buildCheckoutHandlersForEnv(env, origin);
    const verifyRes = await handlers.handleVerifyCallback(request);
    return withCorsHeaders(verifyRes, cors);
  }

  // ── HTTP x402 v2 Machine Commerce (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE`) ──
  if (path === '/api/x402/order' && request.method === 'POST') {
    if (!env.ORDERS_DB || !env.CHECKOUT_SESSION_SECRET || env.CHECKOUT_SESSION_SECRET.length < 16) {
      return jsonResponse({ error: 'Configure ORDERS_DB and CHECKOUT_SESSION_SECRET (>=16 chars).' }, 503, cors);
    }
    const body = await request.clone().json().catch(() => null);
    const sku = typeof body?.sku === 'string' ? body.sku.trim() : 'starter-pack';
    const catalogEntry = Object.prototype.hasOwnProperty.call(CATALOG_PRICES_CENTS, sku)
      ? CATALOG_PRICES_CENTS[sku]
      : null;
    if (!catalogEntry) {
      return jsonResponse({ error: `Unknown SKU: ${sku}` }, 400, cors);
    }
    const qty = Math.floor(Number(body?.quantity ?? 1));
    if (!Number.isFinite(qty) || qty < 1 || qty > 99) {
      return jsonResponse({ error: `Invalid quantity for ${sku}` }, 400, cors);
    }
    const asset = String(body?.asset || 'USDC').trim().toUpperCase();
    if (asset !== 'USDC' && asset !== 'EURC') {
      return jsonResponse({ error: 'x402 fixed-USD catalog pricing supports USDC or EURC.' }, 400, cors);
    }
    const amountStr = ((catalogEntry.unitAmountCents * qty) / 100).toFixed(2);
    const handlers = buildCheckoutHandlersForEnv(env, origin);
    const protectedHandler = handlers.handleX402Protected({
      amount: amountStr,
      asset,
      async handler(_req, settlement) {
        const nowSec = Math.floor(Date.now() / 1000);
        const orderId = settlement.orderId || `x402-${crypto.randomUUID().replace(/-/g, '').slice(0, 14)}`;
        await env.ORDERS_DB.prepare(
          `INSERT OR IGNORE INTO orders (order_id, channel, status, asset, amount_stroops, expected_amount, merchant_domain, tx_hash, payer_address, created_at, paid_at)
           VALUES (?1, 'x402', 'PAID', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)`
        ).bind(
          orderId,
          asset,
          parseAmountToStroops(amountStr, 7).toString(),
          amountStr,
          merchantDomain,
          String(settlement.txHash || ''),
          String(settlement.payerAddress || ''),
          nowSec
        ).run();
        return jsonResponse({ ok: true, protocol: 'x402-v2', orderId, sku, quantity: qty, asset, amount: amountStr, settlement }, 200, cors);
      },
    });
    const x402Res = await protectedHandler(request);
    return withCorsHeaders(x402Res, cors);
  }

  if (path === '/api/checkout/crypto/status' && request.method === 'GET') {
    if (!env.ORDERS_DB) return jsonResponse({ error: 'D1 not configured.' }, 503, cors);
    const orderId = String(url.searchParams.get('orderId') || '').trim();
    if (!orderId) return jsonResponse({ error: 'orderId query parameter is required.' }, 400, cors);

    let authorized = false;
    const adminSess = await verifyAdminSessionCookie(request.headers.get('Cookie'), env.ADMIN_SESSION_SECRET);
    if (adminSess) {
      authorized = true;
    } else if (env.CHECKOUT_SESSION_SECRET) {
      const cookies = parseCookies(request.headers.get('Cookie'));
      const payCookie = cookies['__Host-xlm_pay'] || cookies.xlm_pay_dev || '';
      if (payCookie) {
        const paySess = await verifyCheckoutSessionToken(payCookie, env.CHECKOUT_SESSION_SECRET, { ignoreExpiry: true }).catch(() => null);
        if (paySess && String(paySess.orderId || '') === orderId) {
          authorized = true;
        }
      }
    }
    if (!authorized) {
      return jsonResponse({ error: 'Unauthorized status query' }, 401, cors);
    }

    const orderRow = await env.ORDERS_DB.prepare(
      'SELECT order_id, status, asset, tx_hash, paid_at FROM orders WHERE order_id = ?1 LIMIT 1'
    ).bind(orderId).first();
    const pendingRow = await env.ORDERS_DB.prepare(
      'SELECT status, dst_tx_hash, intent_hash, settled_at FROM pending_crypto_orders WHERE order_id = ?1 LIMIT 1'
    ).bind(orderId).first();
    if (!orderRow && !pendingRow) return jsonResponse({ error: 'Order not found.' }, 404, cors);
    return jsonResponse({
      ok: true,
      orderId,
      status: orderRow?.status === 'PAID' ? 'PAID' : (pendingRow?.status || orderRow?.status || 'UNKNOWN'),
      txHash: orderRow?.tx_hash || pendingRow?.dst_tx_hash || null,
      intentHash: pendingRow?.intent_hash || null,
    }, 200, cors);
  }

  // ── Stripe Webhooks & Checkout ──
  if ((path === '/api/stripe-webhook' || path === '/api/webhooks/stripe') && request.method === 'POST') {
    if (!env.STRIPE_WEBHOOK_SECRET) {
      return jsonResponse({ error: 'Stripe webhook secret not configured.' }, 503, cors);
    }
    const rawBody = await request.text();
    const sig = request.headers.get('Stripe-Signature') || '';
    const valid = await verifyStripeWebhookSignature(rawBody, sig, env.STRIPE_WEBHOOK_SECRET);
    if (!valid) return jsonResponse({ error: 'Invalid or expired webhook signature.' }, 401, cors);
    const event = JSON.parse(rawBody);
    if (env.ORDERS_DB && event?.id) {
      await env.ORDERS_DB.prepare(
        'INSERT OR IGNORE INTO processed_events (id, event_type, received_at) VALUES (?1, ?2, ?3)'
      ).bind(String(event.id), String(event.type || ''), Date.now()).run();
    }
    return jsonResponse({ received: true, eventId: event?.id || null }, 200, cors);
  }

  if (path === '/api/checkout/session' && request.method === 'POST') {
    if (!env.STRIPE_SECRET_KEY) return jsonResponse({ error: 'Stripe secret key not configured on Worker.' }, 503, cors);
    const body = await request.json().catch(() => null);
    if (!body || !Array.isArray(body.lineItems) || body.lineItems.length === 0) {
      return jsonResponse({ error: 'Invalid checkout request payload.' }, 400, cors);
    }
    const resolvedItems = [];
    for (const item of body.lineItems.slice(0, 20)) {
      const sku = typeof item?.sku === 'string' ? item.sku.trim() : '';
      const catalogEntry = Object.prototype.hasOwnProperty.call(CATALOG_PRICES_CENTS, sku)
        ? CATALOG_PRICES_CENTS[sku]
        : null;
      if (!catalogEntry) return jsonResponse({ error: `Unknown or unpriced SKU: ${sku || '(missing)'}` }, 400, cors);
      const qty = Math.floor(Number(item?.quantity));
      if (!Number.isFinite(qty) || qty < 1 || qty > 99) return jsonResponse({ error: `Invalid quantity for SKU ${sku}` }, 400, cors);
      resolvedItems.push({ ...catalogEntry, qty });
    }

    const idempotencyKey = request.headers.get('Idempotency-Key') || crypto.randomUUID();
    const params = new URLSearchParams();
    params.set('mode', 'payment');
    params.set('success_url', resolveSafeSameOriginUrl(body.successPath, '/checkout/success?session_id={CHECKOUT_SESSION_ID}', url.origin));
    params.set('cancel_url', resolveSafeSameOriginUrl(body.cancelPath, '/cart', url.origin));
    resolvedItems.forEach((item, idx) => {
      params.set(`line_items[${idx}][price_data][currency]`, 'usd');
      params.set(`line_items[${idx}][price_data][product_data][name]`, item.name);
      params.set(`line_items[${idx}][price_data][unit_amount]`, String(item.unitAmountCents));
      params.set(`line_items[${idx}][quantity]`, String(item.qty));
    });

    const stripeRes = await fetch('https://api.stripe.com/v1/checkout/sessions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
        'Content-Type': 'application/x-www-form-urlencoded',
        'Idempotency-Key': idempotencyKey,
      },
      body: params.toString(),
    });
    const session = await stripeRes.json();
    if (!stripeRes.ok) {
      return jsonResponse({ error: session?.error?.message || 'Stripe Checkout creation failed.' }, 502, cors);
    }
    return jsonResponse({ sessionId: session.id, url: session.url }, 200, cors);
  }

  return jsonResponse({ error: 'API route not found.' }, 404, cors);
}

async function proxyToAssetCanister(request, url, env) {
  const canisterId = String(env.ASSET_CANISTER_ID || '').trim().toLowerCase();
  if (!CANISTER_ID_REGEX.test(canisterId)) {
    return jsonResponse({ error: 'ASSET_CANISTER_ID is unset or invalid in wrangler.toml.' }, 503);
  }

  const upstreamHost = `${canisterId}.icp0.io`;
  const upstreamUrl = new URL(url.pathname + url.search, `https://${upstreamHost}`);
  const fwdHeaders = new Headers(request.headers);
  fwdHeaders.set('Host', upstreamHost);
  fwdHeaders.delete('Cookie');
  fwdHeaders.delete('Authorization');
  fwdHeaders.delete('CF-Connecting-IP');
  fwdHeaders.delete('X-Forwarded-For');

  const upstreamRes = await fetch(upstreamUrl.toString(), {
    method: request.method,
    headers: fwdHeaders,
    redirect: 'manual',
  });

  const outHeaders = new Headers(upstreamRes.headers);
  outHeaders.delete('Set-Cookie');
  for (const [k, v] of Object.entries(baseSecurityHeaders())) {
    outHeaders.set(k, v);
  }
  return new Response(upstreamRes.body, {
    status: upstreamRes.status,
    statusText: upstreamRes.statusText,
    headers: outHeaders,
  });
}

function isProtectedConsolePath(pathname, env) {
  let decoded = String(pathname || '/');
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    // Keep raw pathname on malformed percent-encoding
  }
  let canonical = decoded;
  try {
    canonical = new URL(decoded.replace(/\\/g, '/'), 'https://example.invalid').pathname;
  } catch {
    canonical = decoded;
  }
  const normalized = canonical.replace(/\/+/g, '/').toLowerCase();
  const basePrefixes = ['/admin', '/console', '/ops'];
  const extraPrefixes = String(env?.PROTECTED_PATH_PREFIXES || '')
    .split(',')
    .map((p) => p.trim().toLowerCase().replace(/\/+$/, ''))
    .filter((p) => p.startsWith('/') && p.length > 1);
  return [...basePrefixes, ...extraPrefixes].some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`) || normalized.startsWith(`${prefix}.`)
  );
}

function buildDiscoveryHandlersForEnv(env, origin) {
  const merchantDomain = String(env.MERCHANT_XLM_DOMAIN || 'yourstore.xlm').trim().toLowerCase();
  const catalog = Object.entries(CATALOG_PRICES_CENTS).map(([sku, item]) => ({
    sku,
    name: item.name,
    priceUsdc: (item.unitAmountCents / 100).toFixed(2),
    currency: 'USDC',
    inStock: true,
  }));
  return createMerchantDiscoveryHandlers({
    merchantDomain,
    merchantAddress: String(env.MERCHANT_STELLAR_ADDRESS || env.MERCHANT_PINNED_OWNER || '').trim(),
    storeName: String(env.MERCHANT_STORE_NAME || merchantDomain).trim(),
    storeOrigin: origin,
    catalog,
    shippingRules: [{ zone: 'US', method: 'Standard', rateUsdc: '0.00' }],
    enableMcp: String(env.ENABLE_DISCOVERY_MCP || 'true').toLowerCase() !== 'false',
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // 1. Airlock callback route & Zero-PII Agentic Commerce discovery (.well-known/x402.json, /llms.txt, /mcp)
    if (path === '/admin/callback') {
      return renderAdminCallbackHtml();
    }
    if (
      (path === '/.well-known/x402.json' && (request.method === 'GET' || request.method === 'HEAD')) ||
      (path === '/llms.txt' && (request.method === 'GET' || request.method === 'HEAD')) ||
      path === '/mcp'
    ) {
      const disc = buildDiscoveryHandlersForEnv(env, url.origin);
      const discRes = await disc.handleRequest(request);
      if (discRes) return withCorsHeaders(discRes, baseSecurityHeaders());
    }

    // 2. Edge-gated private merchant UI & telemetry API (15m idle / 2h hard cap)
    if (isProtectedConsolePath(path, env)) {
      const merchantDomain = String(env.MERCHANT_XLM_DOMAIN || 'yourstore.xlm').trim().toLowerCase();
      const session = await verifyAdminSessionCookie(request.headers.get('Cookie'), env.ADMIN_SESSION_SECRET);
      if (path === '/admin/api/canister-health' && request.method === 'GET') {
        if (!session) return jsonResponse({ ok: false, error: 'Unauthorized' }, 401);
        const cacheKey = new Request(`${url.origin}/admin/api/canister-health`, { method: 'GET' });
        const edgeCache = typeof caches !== 'undefined' && caches.default ? caches.default : null;
        if (edgeCache) {
          const cached = await edgeCache.match(cacheKey);
          if (cached) return cached;
        }
        try {
          const health = await getCanisterHealth({
            target: merchantDomain,
            canisterId: String(env.ASSET_CANISTER_ID || '').trim(),
            useBlackhole: String(env.ENABLE_BLACKHOLE_TELEMETRY || '').toLowerCase() === 'true',
          });
          const healthRes = new Response(JSON.stringify(health), {
            status: 200,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'private, max-age=180',
              ...baseSecurityHeaders(),
            },
          });
          if (edgeCache) await edgeCache.put(cacheKey, healthRes.clone());
          return healthRes;
        } catch (err) {
          return jsonResponse({ ok: false, error: err?.message || 'Canister telemetry unavailable' }, 502);
        }
      }
      let passkeyCount = 0;
      if (env.ORDERS_DB) {
        const cntRow = await env.ORDERS_DB.prepare(
          'SELECT COUNT(*) AS cnt FROM admin_passkeys WHERE domain = ?1'
        ).bind(merchantDomain).first().catch(() => null);
        passkeyCount = Number(cntRow?.cnt || 0);
      }
      if (!session) {
        return renderEdgeLockScreen(merchantDomain, passkeyCount > 0);
      }
      const res = renderAuthenticatedAdminHtml(session, passkeyCount);
      const refreshedCookie = await createAdminSessionCookie(session.subject, session.ownerAddress, env.ADMIN_SESSION_SECRET, session.iat);
      res.headers.set('Set-Cookie', refreshedCookie);
      return res;
    }

    // 3. Dynamic Web2 + Web3 APIs
    if (path.startsWith('/api/')) {
      return handleApiRoute(request, url, env);
    }

    // 4. Architecture A runs standalone API worker only
    if (String(env.ARCH_MODE || 'arch-b').toLowerCase() === 'arch-a') {
      return jsonResponse({ error: 'Not Found (Worker configured in arch-a API-only mode).' }, 404);
    }

    // 5. Architecture B: Same-Origin proxy to static ICP Certified Asset Canister
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return jsonResponse({ error: 'Method Not Allowed on static asset proxy.' }, 405);
    }
    return proxyToAssetCanister(request, url, env);
  },

  async scheduled(_event, env) {
    if (!env.ORDERS_DB || !env.CHECKOUT_SESSION_SECRET) return;
    const nowSec = Math.floor(Date.now() / 1000);
    await env.ORDERS_DB.prepare('DELETE FROM auth_challenges WHERE expires_at < ?1').bind(nowSec).run();

    // Optional scheduled low-runway canister check (Zero controller keys on Worker)
    if (env.ASSET_CANISTER_ID && String(env.ENABLE_BLACKHOLE_TELEMETRY || '').toLowerCase() === 'true') {
      try {
        const health = await getCanisterHealth({
          target: String(env.MERCHANT_XLM_DOMAIN || '').trim(),
          canisterId: String(env.ASSET_CANISTER_ID).trim(),
          useBlackhole: true,
        });
        const minDays = Math.max(7, Number(env.LOW_RUNWAY_ALERT_DAYS || 30));
        if (health.estimatedRunwayDays !== null && health.estimatedRunwayDays < minDays && env.LOW_RUNWAY_WEBHOOK_URL) {
          await fetch(env.LOW_RUNWAY_WEBHOOK_URL, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              type: 'canister_low_runway',
              canisterId: health.canisterId,
              cyclesTC: health.cyclesTC,
              estimatedRunwayDays: health.estimatedRunwayDays,
              refuelUrl: health.refuelUrl,
            }),
          }).catch(() => {});
        }
      } catch {}
    }

    const rows = await env.ORDERS_DB.prepare(
      "SELECT * FROM pending_crypto_orders WHERE status = 'PENDING_SETTLEMENT' ORDER BY COALESCE(last_checked_at, 0) ASC, created_at ASC LIMIT 25"
    ).all();
    const list = (rows?.results || []).map((r) => ({
      orderId: r.order_id,
      merchantDomain: r.merchant_domain,
      merchantAddress: r.merchant_address,
      expectedAsset: r.expected_asset,
      expectedAmount: r.expected_amount || formatStroopsToDecimal(BigInt(r.expected_amount_stroops || '0'), 7),
      hubAddress: r.hub_address,
      intentHash: r.intent_hash,
      srcTxHash: r.src_tx_hash,
      srcChain: r.src_chain,
      sessionToken: r.session_token,
      createdAtSec: Number(r.created_at),
      pendingDeadlineSec: Number(r.deadline_at),
    }));
    if (list.length === 0) return;

    const recOut = await reconcilePendingSodaxOrders({
      pendingOrders: list,
      sessionSecret: env.CHECKOUT_SESSION_SECRET,
      nullifierStore: createD1NullifierStore(env.ORDERS_DB),
      async onIntentDiscovered(order, discoveredHash) {
        await env.ORDERS_DB.prepare(
          'UPDATE pending_crypto_orders SET intent_hash = ?1, last_checked_at = ?2 WHERE order_id = ?3'
        ).bind(String(discoveredHash), Math.floor(Date.now() / 1000), String(order.orderId)).run();
      },
      async onOrderSettled(order, result) {
        const ts = Math.floor(Date.now() / 1000);
        const dstHash = String(result?.settlement?.txHash || '');
        const intentHash = String(result?.intentHash || order?.intentHash || '');
        const payer = String(result?.settlement?.payerAddress || '');
        await env.ORDERS_DB.batch([
          env.ORDERS_DB.prepare(
            "UPDATE pending_crypto_orders SET status = 'PAID', dst_tx_hash = ?1, intent_hash = COALESCE(NULLIF(?2, ''), intent_hash), payer_address = ?3, settled_at = ?4, last_checked_at = ?4 WHERE order_id = ?5"
          ).bind(dstHash, intentHash, payer, ts, String(order.orderId)),
          env.ORDERS_DB.prepare(
            "UPDATE orders SET status = 'PAID', tx_hash = ?1, intent_hash = ?2, payer_address = ?3, paid_at = ?4 WHERE order_id = ?5"
          ).bind(dstHash, intentHash, payer, ts, String(order.orderId)),
        ]);
      },
      async onOrderExpired(order, reason) {
        const ts = Math.floor(Date.now() / 1000);
        await env.ORDERS_DB.batch([
          env.ORDERS_DB.prepare(
            "UPDATE pending_crypto_orders SET status = 'EXPIRED_UNSETTLED', last_checked_at = ?1 WHERE order_id = ?2"
          ).bind(ts, String(order.orderId)),
          env.ORDERS_DB.prepare(
            "UPDATE orders SET status = ?1 WHERE order_id = ?2 AND status != 'PAID'"
          ).bind(String(reason || 'EXPIRED_UNSETTLED'), String(order.orderId)),
        ]);
      },
    });
    if (Array.isArray(recOut?.pending) && recOut.pending.length > 0) {
      const checkTs = Math.floor(Date.now() / 1000);
      await env.ORDERS_DB.batch(
        recOut.pending
          .filter((p) => p?.orderId)
          .map((p) =>
            env.ORDERS_DB.prepare(
              'UPDATE pending_crypto_orders SET last_checked_at = ?1 WHERE order_id = ?2'
            ).bind(checkTs, String(p.orderId))
          )
      );
    }
  },
};
