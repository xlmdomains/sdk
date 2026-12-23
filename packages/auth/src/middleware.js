/**
 * Drop-in Fetch API / Edge (Netlify Functions, Deno Edge, Cloudflare Workers)
 * and Express middleware adapters for Sign in with .xlm.
 */
import { createAuthChallenge, verifyMultichainAuthProof, verifySmartAccountAuthProof, verifyXlmAuthProof } from './server.js';
import {
  DEFAULT_AIRLOCK_URL,
  XlmAuthError,
  base64UrlEncode,
  constantTimeEqual,
  sha256Hex,
} from './shared.js';

const DEFAULT_COOKIE_NAME = '__Host-xlm_auth';

function parseCookies(cookieHeader) {
  const out = Object.create(null);
  if (!cookieHeader || typeof cookieHeader !== 'string') return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      out[k] = v;
    }
  }
  return out;
}

function formatChallengeCookie(name, value, maxAgeSec, { allowLocalhost = false } = {}) {
  const attrs = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`,
  ];
  if (!allowLocalhost) {
    attrs.push('Secure');
  }
  return attrs.join('; ');
}

/**
 * Bounded in-memory single-use challenge store (dev / single-instance only).
 * Production serverless deployments should pass a distributed atomic KV/Blobs store
 * implementing `{ put(id, record, ttlSec), consume(id) }`.
 */
export function createMemoryChallengeStore(maxEntries = 4096) {
  const map = new Map();
  return {
    async put(id, record, ttlSec) {
      const now = Date.now();
      for (const [k, v] of map.entries()) {
        if (v.expiresMs <= now) map.delete(k);
      }
      while (map.size >= maxEntries) {
        const oldest = map.keys().next().value;
        if (!oldest) break;
        map.delete(oldest);
      }
      map.set(id, { record, expiresMs: now + ttlSec * 1000 });
    },
    async consume(id) {
      const entry = map.get(id);
      map.delete(id);
      if (!entry || entry.expiresMs <= Date.now()) return null;
      return entry.record;
    },
  };
}

/**
 * Create Web-Standard `Request -> Response` handlers for Edge / Serverless deployments
 * (Netlify Functions, Deno Edge, Cloudflare Workers, Next.js Route Handlers).
 * @param {{
 *   clientDomain: string,
 *   mode?: 'owner' | 'subdomain' | 'any_xlm' | 'any_wallet' | 'minXldShares',
 *   expectedOrigin: string,
 *   expectedRedirectUri: string,
 *   store: { put: (id: string, record: any, ttlSec: number) => Promise<void>, consume: (id: string) => Promise<any> },
 *   cookieName?: string,
 *   ttlSeconds?: number,
 *   pinnedOwner?: string,
 *   minXldShares?: string | number | bigint,
 *   minSubdomainRegisteredAt?: number | bigint,
 *   allowGracePeriod?: boolean,
 *   allowSubdomains?: boolean,
 *   allowLocalhost?: boolean,
 *   airlockUrl?: string,
 *   rpcUrls?: readonly string[],
 *   fetchImpl?: typeof fetch,
 *   onVerified?: (result: any, req: Request) => Promise<Response | Record<string, unknown> | void>,
 * }} config
 */
export function createEdgeAuthHandlers(config) {
  const {
    clientDomain,
    mode = 'owner',
    expectedOrigin,
    expectedRedirectUri,
    store,
    cookieName = config?.allowLocalhost ? 'xlm_auth_dev' : DEFAULT_COOKIE_NAME,
    ttlSeconds = 300,
    pinnedOwner,
    minXldShares,
    minSubdomainRegisteredAt,
    allowGracePeriod = false,
    allowSubdomains = false,
    allowLocalhost = false,
    airlockUrl = DEFAULT_AIRLOCK_URL,
    rpcUrls,
    fetchImpl,
    onVerified,
  } = config || {};

  const resolvedCookieName = cookieName === undefined
    ? (config?.allowLocalhost ? 'xlm_auth_dev' : DEFAULT_COOKIE_NAME)
    : cookieName;
  if (typeof resolvedCookieName !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(resolvedCookieName)) {
    throw new XlmAuthError('INVALID_COOKIE_NAME', 'cookieName must be 1-64 safe cookie token characters [A-Za-z0-9._-]');
  }

  if (!store || typeof store.put !== 'function' || typeof store.consume !== 'function') {
    throw new XlmAuthError('INVALID_STORE', 'middleware requires an atomic challenge store with put() and consume()');
  }

  async function handleStart(req) {
    if (req.method !== 'POST') {
      return new Response(
        JSON.stringify({ ok: false, code: 'METHOD_NOT_ALLOWED', error: 'Method not allowed' }),
        { status: 405, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }
      );
    }
    const reqOrigin = req.headers.get('origin');
    if (reqOrigin && reqOrigin.toLowerCase() !== expectedOrigin.toLowerCase()) {
      return new Response(
        JSON.stringify({ ok: false, code: 'CSRF_ORIGIN_MISMATCH', error: 'Origin header does not match expectedOrigin' }),
        { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }
      );
    }
    const secFetchSite = req.headers.get('sec-fetch-site');
    if (secFetchSite && secFetchSite !== 'same-origin') {
      return new Response(
        JSON.stringify({ ok: false, code: 'CSRF_CROSS_SITE_BLOCKED', error: 'Cross-site auth start requests are forbidden' }),
        { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }
      );
    }
    let body = {};
    try {
      body = await req.json();
    } catch {
      body = {};
    }
    const challengeIdBytes = new Uint8Array(24);
    globalThis.crypto.getRandomValues(challengeIdBytes);
    const challengeId = base64UrlEncode(challengeIdBytes);

    const challenge = await createAuthChallenge({
      clientDomain,
      mode,
      expectedOrigin,
      expectedRedirectUri,
      ttlSeconds,
      allowLocalhost,
    });

    await store.put(challengeId, {
      nonce: challenge.nonce,
      stateHashHex: challenge.stateHashHex,
      issuedAt: challenge.issuedAt,
      expiresAt: challenge.expiresAt,
      clientDomain: challenge.clientDomain,
      mode: challenge.mode,
      expectedOrigin: challenge.expectedOrigin,
      expectedRedirectUri: challenge.expectedRedirectUri,
    }, ttlSeconds);

    const params = new URLSearchParams({
      client: challenge.clientDomain,
      mode: challenge.mode,
      redirect_uri: challenge.expectedRedirectUri,
      nonce: challenge.nonce,
      state: challenge.state,
    });
    if (body?.loginHint && typeof body.loginHint === 'string') {
      params.set('login_hint', body.loginHint.trim().toLowerCase());
    }
    if (minXldShares !== undefined && minXldShares !== null) {
      params.set('min_xld', String(minXldShares));
    }

    const authorizeUrl = `${airlockUrl.replace(/\/+$/, '')}/#${params.toString()}`;
    const headers = new Headers({
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'Set-Cookie': formatChallengeCookie(resolvedCookieName, challengeId, ttlSeconds, { allowLocalhost }),
    });
    return new Response(JSON.stringify({ authorizeUrl, expiresAt: challenge.expiresAt }), { status: 200, headers });
  }

  async function handleVerify(req) {
    const clearCookie = formatChallengeCookie(resolvedCookieName, '', 0, { allowLocalhost });
    const jsonFail = (status, code, error) => new Response(
      JSON.stringify({ ok: false, code, error }),
      {
        status,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Set-Cookie': clearCookie,
        },
      }
    );

    if (req.method !== 'POST') {
      return jsonFail(405, 'METHOD_NOT_ALLOWED', 'Method not allowed');
    }

    const reqOrigin = req.headers.get('origin');
    if (reqOrigin && reqOrigin.toLowerCase() !== expectedOrigin.toLowerCase()) {
      return jsonFail(403, 'CSRF_ORIGIN_MISMATCH', 'Origin header does not match expectedOrigin');
    }
    const secFetchSite = req.headers.get('sec-fetch-site');
    if (secFetchSite && secFetchSite !== 'same-origin') {
      return jsonFail(403, 'CSRF_CROSS_SITE_BLOCKED', 'Cross-site verification requests are forbidden');
    }
    if (req.headers.get('x-xlm-auth-client') !== '1') {
      return jsonFail(403, 'CSRF_HEADER_MISSING', 'Missing X-XLM-Auth-Client header');
    }

    const cookies = parseCookies(req.headers.get('cookie') || '');
    const challengeId = cookies[resolvedCookieName];
    if (!challengeId) {
      return jsonFail(401, 'MISSING_CHALLENGE_COOKIE', 'Missing pre-auth challenge cookie');
    }

    const stored = await store.consume(challengeId);
    if (!stored) {
      return jsonFail(401, 'CHALLENGE_NOT_FOUND_OR_REPLAYED', 'Challenge expired, missing, or already consumed');
    }

    let payload;
    try {
      payload = await req.json();
    } catch {
      return jsonFail(400, 'INVALID_JSON', 'Invalid JSON body');
    }

    const submittedState = String(payload?.state || '');
    const submittedStateHash = await sha256Hex(submittedState);
    if (!submittedState || !constantTimeEqual(submittedStateHash, stored.stateHashHex)) {
      return jsonFail(403, 'STATE_MISMATCH', 'CSRF state validation failed');
    }

    try {
      const proofType = String(payload?.proofType || '').trim().toLowerCase();
      const result = proofType === 'sep0045'
        ? await verifySmartAccountAuthProof({
            smartAccountAddress: String(payload?.smartAccountAddress || payload?.address || ''),
            signatureScValXdr: String(payload?.signatureScValXdr || ''),
            subjectDomain: String(payload?.domain || ''),
            mode: stored.mode,
            clientDomain: stored.clientDomain,
            expectedOrigin: stored.expectedOrigin,
            expectedRedirectUri: stored.expectedRedirectUri,
            expectedNonce: stored.nonce,
            expectedState: submittedState,
            issuedAt: Number(payload?.issuedAt || stored.issuedAt),
            expiresAt: Number(payload?.expiresAt || stored.expiresAt),
            pinnedOwner,
            minXldShares,
            minSubdomainRegisteredAt,
            allowGracePeriod,
            allowSubdomains,
            allowLocalhost,
            rpcUrls,
            fetchImpl,
          })
        : (proofType === 'siwe' || proofType === 'siws')
        ? await verifyMultichainAuthProof({
            chain: String(payload?.chain || (proofType === 'siwe' ? 'evm' : 'solana')),
            chainId: payload?.chainId ? Number(payload.chainId) : undefined,
            address: String(payload?.address || ''),
            message: String(payload?.message || ''),
            signature: String(payload?.signature || ''),
            mode: stored.mode,
            clientDomain: stored.clientDomain,
            expectedOrigin: stored.expectedOrigin,
            expectedRedirectUri: stored.expectedRedirectUri,
            expectedNonce: stored.nonce,
            expectedState: submittedState,
            issuedAt: Number(payload?.issuedAt || stored.issuedAt),
            expiresAt: Number(payload?.expiresAt || stored.expiresAt),
            minXldShares,
            allowLocalhost,
            rpcUrls,
            fetchImpl,
          })
        : await verifyXlmAuthProof({
            signedXdr: String(payload?.signedXdr || ''),
            subjectDomain: String(payload?.domain || ''),
            mode: stored.mode,
            clientDomain: stored.clientDomain,
            expectedOrigin: stored.expectedOrigin,
            expectedRedirectUri: stored.expectedRedirectUri,
            expectedNonce: stored.nonce,
            expectedState: submittedState,
            pinnedOwner,
            minXldShares,
            minSubdomainRegisteredAt,
            allowGracePeriod,
            allowSubdomains,
            allowLocalhost,
            rpcUrls,
            fetchImpl,
          });

      if (typeof onVerified === 'function') {
        const custom = await onVerified(result, req);
        if (custom instanceof Response) {
          const outHeaders = new Headers(custom.headers);
          outHeaders.append('Set-Cookie', clearCookie);
          return new Response(custom.body, {
            status: custom.status,
            statusText: custom.statusText,
            headers: outHeaders,
          });
        }
        if (custom && typeof custom === 'object') {
          return new Response(JSON.stringify({ ...result, ...custom }), {
            status: 200,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              'Set-Cookie': clearCookie,
            },
          });
        }
      }

      return new Response(JSON.stringify(result), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Set-Cookie': clearCookie,
        },
      });
    } catch (err) {
      const code = err?.code || 'VERIFICATION_FAILED';
      return jsonFail(401, code, err?.message || 'Verification failed');
    }
  }

  return { handleStart, handleVerify };
}

/**
 * Thin Express-compatible `(req, res)` wrapper around `createEdgeAuthHandlers`.
 */
export function createExpressAuthRouter(config) {
  const { handleStart, handleVerify } = createEdgeAuthHandlers(config);

  async function forwardToEdge(handler, req, res) {
    const proto = req.protocol || 'https';
    const host = req.get?.('host') || 'localhost';
    const url = `${proto}://${host}${req.originalUrl || req.url || '/'}`;
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers || {})) {
      if (Array.isArray(v)) headers.set(k, v.join(', '));
      else if (typeof v === 'string') headers.set(k, v);
    }
    const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
    const body = hasBody && req.body !== undefined
      ? (typeof req.body === 'string' ? req.body : JSON.stringify(req.body))
      : undefined;

    const webReq = new Request(url, { method: req.method, headers, body });
    const webRes = await handler(webReq);

    res.status(webRes.status);
    const setCookies = typeof webRes.headers.getSetCookie === 'function' ? webRes.headers.getSetCookie() : [];
    for (const cookieVal of setCookies) {
      res.append?.('Set-Cookie', cookieVal) || res.setHeader('Set-Cookie', setCookies);
    }
    webRes.headers.forEach((value, key) => {
      if (key.toLowerCase() === 'set-cookie') {
        if (setCookies.length === 0) {
          res.append?.('Set-Cookie', value) || res.setHeader('Set-Cookie', value);
        }
      } else {
        res.setHeader(key, value);
      }
    });
    res.send(await webRes.text());
  }

  return {
    start: (req, res, next) => forwardToEdge(handleStart, req, res).catch(next),
    verify: (req, res, next) => forwardToEdge(handleVerify, req, res).catch(next),
  };
}
