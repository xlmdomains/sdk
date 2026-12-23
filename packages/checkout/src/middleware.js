/**
 * Edge / Serverless & Express middleware for Pay with .xlm (`@xlmdomains/checkout/middleware`).
 */
import {
  createCheckoutSession,
  createSorobanRpcClient,
  createX402Challenge,
  parseX402PaymentHeader,
  verifyCheckoutSettlement,
  verifyCrossChainSodaxSettlement,
} from './server.js';
import {
  BITCOIN_DEADLINE_SEC,
  SETTLEMENT_ASSETS,
  XlmCheckoutError,
  assertNoPiiFields,
  assertNoPiiText,
  base64UrlEncode,
  classifyStellarDestination,
  constantTimeEqual,
  deriveOrderMuxedId,
  normalizeDomainInput,
  parseAmountToUnits,
  signCheckoutSessionToken,
  verifyCheckoutSessionToken,
} from './shared.js';

const DEFAULT_PAY_COOKIE_NAME = '__Host-xlm_pay';
const TRANSIENT_CHECKOUT_ERRORS = new Set([
  'INTENT_NOT_FILLED',
  'TX_NOT_CONFIRMED',
  'MISSING_INTENT_DST_TX',
  'RPC_UNREACHABLE',
  'SODAX_INTENT_LOOKUP_FAILED',
  'SONIC_HUB_RELAY_UNAVAILABLE',
]);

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

function formatSessionCookie(name, value, maxAgeSec, { allowLocalhost = false } = {}) {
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
 * Bounded in-memory atomic replay nullifier store (development / single-instance).
 * Production serverless deployments MUST pass a strongly consistent atomic store
 * such as Cloudflare D1 (`UNIQUE` atomic `INSERT`), SQLite Durable Objects, Redis
 * (`SET key val NX EX ...`), or Netlify Blobs `{ consistency: 'strong' }` (`onlyIfMatch`).
 * Do NOT use Workers KV for atomic replay nullifiers due to ~60s eventual consistency.
 */
export function createMemoryNullifierStore(maxEntries = 10_000) {
  const claimed = new Map();
  const normKey = (key) => String(key || '').trim().toLowerCase();
  return {
    async claim(key, meta = {}) {
      const k = normKey(key);
      if (!k || claimed.has(k)) return false;
      while (claimed.size >= maxEntries) {
        const oldest = claimed.keys().next().value;
        if (!oldest) break;
        claimed.delete(oldest);
      }
      claimed.set(k, { ...meta, claimedAtMs: Date.now() });
      return true;
    },
    async claimAtomic(keys, meta = {}) {
      const unique = Array.from(new Set((Array.isArray(keys) ? keys : []).map(normKey).filter(Boolean)));
      if (unique.length === 0) return false;
      for (const k of unique) {
        if (claimed.has(k)) return false;
      }
      for (const k of unique) {
        while (claimed.size >= maxEntries) {
          const oldest = claimed.keys().next().value;
          if (!oldest) break;
          claimed.delete(oldest);
        }
        claimed.set(k, { ...meta, claimedAtMs: Date.now() });
      }
      return true;
    },
    async has(key) {
      return claimed.has(normKey(key));
    },
  };
}

/**
 * Create Web-Standard Fetch handlers (`handleCreateSession`, `handleVerifyCallback`, `handleX402Protected`)
 * compatible with Cloudflare Workers, Netlify Edge Functions, Deno Deploy, and Node HTTP/Next.js.
 */
export function createEdgeCheckoutHandlers(config) {
  const {
    merchantDomain,
    merchantAddress = '',
    vaultAddress = '',
    classicAddress = '',
    requireVaultSettlement = false,
    redirectUri,
    expectedOrigin: configuredOrigin = '',
    sessionSecret,
    defaultAsset = 'USDC',
    vaultSweep = false,
    allowCrossChain = true,
    allowLocalhost = false,
    airlockUrl,
    cookieName = config?.allowLocalhost ? 'xlm_pay_dev' : DEFAULT_PAY_COOKIE_NAME,
    ttlSeconds = 1800,
    nullifierStore = createMemoryNullifierStore(),
    resolveOrder = null,
    rpcUrls,
    fetchImpl = globalThis.fetch,
    onSettled,
    onPendingIntent = null,
  } = config || {};

  if (typeof sessionSecret !== 'string' || sessionSecret.length < 16) {
    throw new XlmCheckoutError('INVALID_HMAC_SECRET', 'middleware requires a sessionSecret of at least 16 characters');
  }
  if (!nullifierStore || typeof nullifierStore.claim !== 'function') {
    throw new XlmCheckoutError('INVALID_NULLIFIER_STORE', 'middleware requires an atomic nullifierStore with claim(key)');
  }
  let expectedOrigin = String(configuredOrigin || '').trim();
  if (!expectedOrigin && redirectUri) {
    try {
      expectedOrigin = new URL(redirectUri).origin;
    } catch {
      expectedOrigin = '';
    }
  }
  if (!expectedOrigin) {
    throw new XlmCheckoutError('INVALID_REDIRECT_URI', 'middleware requires a valid redirectUri or expectedOrigin');
  }

  async function handleCreateSession(req) {
    if (req.method !== 'POST') {
      return new Response(
        JSON.stringify({ ok: false, code: 'METHOD_NOT_ALLOWED', error: 'Method not allowed' }),
        {
          status: 405,
          headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
        }
      );
    }

    const reqOrigin = req.headers.get('origin');
    if (reqOrigin && reqOrigin.toLowerCase() !== expectedOrigin.toLowerCase()) {
      return new Response(
        JSON.stringify({ ok: false, code: 'CSRF_ORIGIN_MISMATCH', error: 'Origin header does not match expectedOrigin' }),
        {
          status: 403,
          headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
        }
      );
    }
    const secFetchSite = req.headers.get('sec-fetch-site');
    if (secFetchSite && secFetchSite !== 'same-origin') {
      return new Response(
        JSON.stringify({ ok: false, code: 'CSRF_CROSS_SITE_BLOCKED', error: 'Cross-site session creation requests are forbidden' }),
        {
          status: 403,
          headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
        }
      );
    }

    let body = {};
    try {
      body = await req.json();
    } catch {
      body = {};
    }
    let effectiveRedirectUri = redirectUri;
    if (body.redirectUri) {
      let bodyOrigin = '';
      try {
        bodyOrigin = new URL(String(body.redirectUri)).origin;
      } catch {
        bodyOrigin = '';
      }
      if (!bodyOrigin || bodyOrigin.toLowerCase() !== expectedOrigin.toLowerCase()) {
        return new Response(
          JSON.stringify({ ok: false, code: 'INVALID_REDIRECT_URI', error: 'redirectUri origin mismatch' }),
          {
            status: 403,
            headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
          }
        );
      }
      effectiveRedirectUri = String(body.redirectUri);
    }

    let authoritativeOrderId = body.orderId;
    let authoritativeAmount = body.amount;
    let authoritativeAsset = body.asset || defaultAsset;
    let authoritativeMerchantDomain = merchantDomain;
    let authoritativeVaultSweep = body.vaultSweep ?? vaultSweep;
    let authoritativeItems = body.items ?? null;

    if (typeof resolveOrder === 'function') {
      const orderRecord = await resolveOrder(body.orderId, req);
      if (!orderRecord) {
        return new Response(
          JSON.stringify({ ok: false, code: 'ORDER_NOT_FOUND', error: `Order '${body.orderId || ''}' not found` }),
          {
            status: 404,
            headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
          }
        );
      }
      if (orderRecord.orderId) {
        authoritativeOrderId = orderRecord.orderId;
      }
      authoritativeAmount = orderRecord.amount ?? authoritativeAmount;
      authoritativeAsset = orderRecord.asset || defaultAsset;
      authoritativeMerchantDomain = orderRecord.merchantDomain || merchantDomain;
      authoritativeVaultSweep = orderRecord.vaultSweep ?? vaultSweep;
      authoritativeItems = orderRecord.items ?? null;
    }

    const session = await createCheckoutSession({
      merchantDomain: authoritativeMerchantDomain,
      orderId: authoritativeOrderId,
      amount: authoritativeAmount,
      asset: authoritativeAsset,
      redirectUri: effectiveRedirectUri,
      sessionSecret,
      ttlSeconds,
      vaultSweep: authoritativeVaultSweep,
      allowCrossChain: body.allowCrossChain ?? allowCrossChain,
      items: authoritativeItems,
      airlockUrl,
      allowLocalhost,
    });
    const { sessionToken, ...publicSession } = session;
    return new Response(JSON.stringify(publicSession), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        'Set-Cookie': formatSessionCookie(cookieName, sessionToken, ttlSeconds, { allowLocalhost }),
      },
    });
  }

  async function handleVerifyCallback(req) {
    const clearCookie = formatSessionCookie(cookieName, '', 0, { allowLocalhost });
    const jsonFail = (status, code, error, { clearSessionCookie = true } = {}) => {
      const headers = {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      };
      if (clearSessionCookie) {
        headers['Set-Cookie'] = clearCookie;
      }
      return new Response(JSON.stringify({ ok: false, code, error }), { status, headers });
    };

    if (req.method !== 'POST') {
      return jsonFail(405, 'METHOD_NOT_ALLOWED', 'Method not allowed', { clearSessionCookie: false });
    }

    const reqOrigin = req.headers.get('origin');
    if (reqOrigin && reqOrigin.toLowerCase() !== expectedOrigin.toLowerCase()) {
      return jsonFail(403, 'CSRF_ORIGIN_MISMATCH', 'Origin header does not match expectedOrigin', { clearSessionCookie: false });
    }
    const secFetchSite = req.headers.get('sec-fetch-site');
    if (secFetchSite && secFetchSite !== 'same-origin') {
      return jsonFail(403, 'CSRF_CROSS_SITE_BLOCKED', 'Cross-site verification requests are forbidden', { clearSessionCookie: false });
    }
    if (req.headers.get('x-xlm-pay-client') !== '1') {
      return jsonFail(403, 'CSRF_HEADER_MISSING', 'Missing X-XLM-Pay-Client header', { clearSessionCookie: false });
    }

    const cookies = parseCookies(req.headers.get('cookie') || '');
    const cookieToken = cookies[cookieName];
    if (!cookieToken) {
      return jsonFail(401, 'MISSING_SESSION_COOKIE', 'Missing HttpOnly checkout session cookie', { clearSessionCookie: false });
    }

    let session;
    try {
      session = await verifyCheckoutSessionToken(cookieToken, sessionSecret);
    } catch (err) {
      return jsonFail(401, err?.code || 'INVALID_SESSION_TOKEN', err?.message || 'Invalid or expired checkout session cookie');
    }
    if (session?.typ === 'x402') {
      return jsonFail(403, 'TOKEN_TYPE_MISMATCH', 'x402 challenge tokens cannot be used on browser checkout callback');
    }

    const body = await req.json().catch(() => null);
    if (!body || typeof body !== 'object') {
      return jsonFail(400, 'INVALID_VERIFY_BODY', 'Invalid verification body', { clearSessionCookie: false });
    }

    const submittedState = String(body.state || '');
    if (!submittedState || !session.state || !constantTimeEqual(submittedState, String(session.state))) {
      return jsonFail(403, 'STATE_MISMATCH', 'CSRF state validation failed');
    }
    if (body.orderId !== undefined && body.orderId !== null && String(body.orderId).trim() !== '' && String(body.orderId).trim() !== String(session.orderId)) {
      return jsonFail(403, 'ORDER_ID_MISMATCH', 'Callback orderId does not match bound checkout session');
    }

    let authoritativeAmount = session.amount;
    let authoritativeAsset = session.asset || defaultAsset;
    let authoritativeMerchantAddr = merchantAddress;
    let authoritativeMerchantDomain = session.merchantDomain || merchantDomain;
    let authoritativeRequireVault = Boolean(requireVaultSettlement);
    let authoritativeMinCreatedAt = session.iat ? Number(session.iat) - 60 : 0;

    let resolvedOrderRecord = null;
    if (typeof resolveOrder === 'function') {
      const orderRecord = await resolveOrder(session.orderId, req);
      if (!orderRecord) {
        return jsonFail(404, 'ORDER_NOT_FOUND', `Order '${session.orderId}' not found`);
      }
      if (orderRecord.orderId && String(orderRecord.orderId) !== String(session.orderId)) {
        return jsonFail(403, 'ORDER_ID_MISMATCH', 'Resolved order ID does not match checkout session');
      }
      resolvedOrderRecord = orderRecord;
      authoritativeAmount = orderRecord.amount ?? authoritativeAmount;
      authoritativeAsset = orderRecord.asset || authoritativeAsset;
      authoritativeMerchantAddr = orderRecord.merchantAddress || authoritativeMerchantAddr;
      authoritativeMerchantDomain = orderRecord.merchantDomain || authoritativeMerchantDomain;
      if (orderRecord.requireVaultSettlement !== undefined) {
        authoritativeRequireVault = Boolean(orderRecord.requireVaultSettlement);
      }
      if (orderRecord.createdAtSec) {
        authoritativeMinCreatedAt = Math.max(authoritativeMinCreatedAt, Number(orderRecord.createdAtSec) - 60);
      }
    }

    // Idempotent Cron-vs-callback settlement check & downgrade guard
    if (resolvedOrderRecord && String(resolvedOrderRecord.status || '').toUpperCase() === 'PAID') {
      const submittedTx = String(body.txHash || body.dstTxHash || '').trim().toLowerCase();
      const submittedIntent = String(body.intentHash || '').trim().toLowerCase();
      const recordedTx = String(resolvedOrderRecord.txHash || '').trim().toLowerCase();
      const recordedIntent = String(resolvedOrderRecord.intentHash || '').trim().toLowerCase();
      const txMatched = submittedTx && recordedTx && submittedTx === recordedTx;
      const intentMatched = submittedIntent && recordedIntent && submittedIntent === recordedIntent;
      if (txMatched || intentMatched) {
        return new Response(
          JSON.stringify({ ok: true, status: 'PAID', idempotent: true, settlement: resolvedOrderRecord }, (_, v) => (typeof v === 'bigint' ? v.toString() : v)),
          {
            status: 200,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              'Set-Cookie': clearCookie,
            },
          }
        );
      }
      if (String(body.status || '').trim() === 'intent_pending') {
        return jsonFail(409, 'ORDER_ALREADY_PAID', 'Order is already PAID and cannot revert to pending settlement');
      }
    }

    if (String(body.status || '').trim() === 'intent_pending') {
      const srcChain = String(body.srcChain || '').trim().toLowerCase();
      const intentHash = String(body.intentHash || '').trim().toLowerCase();
      const srcTxHash = String(body.srcTxHash || '').trim();
      const hubAddress = String(body.hubAddress || '').trim();
      if (!intentHash && !srcTxHash) {
        return jsonFail(400, 'INVALID_PENDING_PROOF', 'Pending intent callback requires intentHash or srcTxHash', { clearSessionCookie: false });
      }
      if (intentHash && !/^0x[0-9a-f]{64}$/.test(intentHash)) {
        return jsonFail(400, 'INVALID_INTENT_HASH', 'Malformed intentHash format', { clearSessionCookie: false });
      }
      if (srcTxHash && !/^[A-Za-z0-9._:@-]{6,128}$/.test(srcTxHash)) {
        return jsonFail(400, 'INVALID_SRC_TX_HASH', 'Malformed srcTxHash format', { clearSessionCookie: false });
      }
      if (hubAddress && !/^0x[0-9a-fA-F]{40}$/.test(hubAddress)) {
        return jsonFail(400, 'INVALID_HUB_ADDRESS', 'Malformed hubAddress format', { clearSessionCookie: false });
      }
      if (srcChain && !/^[a-z0-9._-]{2,32}$/.test(srcChain)) {
        return jsonFail(400, 'INVALID_SRC_CHAIN', 'Malformed srcChain format', { clearSessionCookie: false });
      }
      const createdAtSec = Number(session.iat || Math.floor(Date.now() / 1000));
      const pendingDeadlineSec = createdAtSec + (srcChain === 'bitcoin' ? BITCOIN_DEADLINE_SEC : 3600);
      if (typeof onPendingIntent === 'function') {
        await onPendingIntent(
          {
            orderId: session.orderId,
            merchantDomain: authoritativeMerchantDomain,
            merchantAddress: authoritativeMerchantAddr,
            expectedAmount: authoritativeAmount,
            expectedAsset: authoritativeAsset,
            intentHash,
            srcChain,
            srcTxHash,
            hubAddress,
            sessionToken: cookieToken,
            createdAtSec,
            pendingDeadlineSec,
          },
          req
        );
      }
      return new Response(
        JSON.stringify({
          ok: true,
          status: 'PENDING_SETTLEMENT',
          orderId: session.orderId,
          intentHash: intentHash || null,
          srcChain: srcChain || null,
          srcTxHash: srcTxHash || null,
          hubAddress: hubAddress || null,
          pendingDeadlineSec,
        }),
        {
          status: 202,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
          },
        }
      );
    }

    try {
      let result;
      if (body.intentHash) {
        let sodaxMerchantAddr = String(classicAddress || '').trim();
        if (!sodaxMerchantAddr && authoritativeMerchantAddr) {
          try {
            if (classifyStellarDestination(authoritativeMerchantAddr).kind === 'G') {
              sodaxMerchantAddr = authoritativeMerchantAddr;
            }
          } catch {
            sodaxMerchantAddr = '';
          }
        }
        result = await verifyCrossChainSodaxSettlement({
          sessionToken: cookieToken,
          sessionSecret,
          intentHash: body.intentHash,
          dstTxHash: body.txHash || body.dstTxHash || '',
          nullifierStore,
          merchantDomain: authoritativeMerchantDomain,
          merchantAddress: sodaxMerchantAddr,
          expectedAmount: authoritativeAmount,
          expectedAsset: authoritativeAsset,
          expectedOrderId: session.orderId,
          rpcUrls,
          fetchImpl,
        });
      } else {
        const directMerchantAddr = resolvedOrderRecord?.merchantAddress
          ? authoritativeMerchantAddr
          : (authoritativeRequireVault
            ? (vaultAddress || authoritativeMerchantAddr)
            : authoritativeMerchantAddr);
        result = await verifyCheckoutSettlement({
          txHash: body.txHash,
          merchantDomain: authoritativeMerchantDomain,
          merchantAddress: directMerchantAddr,
          requireVaultSettlement: authoritativeRequireVault,
          expectedAmount: authoritativeAmount,
          expectedAsset: authoritativeAsset,
          expectedOrderId: session.orderId,
          expectedMuxedId: resolvedOrderRecord?.expectedMuxedId ?? null,
          minCreatedAtSec: authoritativeMinCreatedAt,
          sessionToken: cookieToken,
          sessionSecret,
          nullifierStore,
          rpcUrls,
          fetchImpl,
        });
      }

      if (result && !result.orderId) {
        result.orderId = session.orderId;
      }

      if (typeof onSettled === 'function') {
        const custom = await onSettled(result, req);
        if (custom instanceof Response) {
          const outHeaders = new Headers(custom.headers);
          outHeaders.append('Set-Cookie', clearCookie);
          return new Response(custom.body, {
            status: custom.status,
            statusText: custom.statusText,
            headers: outHeaders,
          });
        }
      }

      return new Response(
        JSON.stringify({ ok: true, settlement: result }, (_, v) => (typeof v === 'bigint' ? v.toString() : v)),
        {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
            'Set-Cookie': clearCookie,
          },
        }
      );
    } catch (err) {
      const code = err?.code || 'VERIFICATION_FAILED';
      const clearSessionCookie = !TRANSIENT_CHECKOUT_ERRORS.has(code);
      return jsonFail(400, code, err?.message || 'Verification failed', { clearSessionCookie });
    }
  }

  function handleX402Protected({
    amount,
    asset = defaultAsset,
    getLatestLedger,
    handler,
    resolveChallenge = null,
    expectedPayers = undefined,
    feeBumpEnabled = false,
    feePayer = '',
    facilitatorUrl = '',
    enableBaseUsdc = true,
    enableSolanaUsdc = true,
    sodaxApiUrl,
    sonicRpcUrl,
    sodaxFeeBufferBps = 75,
  }) {
    const normalizeExpectedPayersList = (rawList) => {
      if (rawList === undefined || rawList === null) return [];
      if (!Array.isArray(rawList)) {
        throw new XlmCheckoutError('INVALID_EXPECTED_PAYERS', 'expectedPayers must be an array of Stellar addresses');
      }
      const out = [];
      const seen = new Set();
      for (const item of rawList) {
        const s = String(item || '').trim();
        if (!s) continue;
        const cls = classifyStellarDestination(s);
        if (!seen.has(cls.baseAddress)) {
          seen.add(cls.baseAddress);
          out.push(cls.baseAddress);
        }
      }
      return out;
    };

    const sanitizeX402Meta = ({ promoCode, referralCode, agentDomain, loyaltyTier, quote } = {}) => {
      let cleanPromo = '';
      if (promoCode !== undefined && promoCode !== null && String(promoCode).trim() !== '') {
        cleanPromo = String(promoCode).trim();
        if (!/^[A-Za-z0-9._-]{1,32}$/.test(cleanPromo)) {
          throw new XlmCheckoutError('INVALID_PROMO_CODE', 'promoCode must be 1-32 safe characters [A-Za-z0-9._-]');
        }
        assertNoPiiText(cleanPromo, 'promoCode');
      }
      let cleanReferral = '';
      if (referralCode !== undefined && referralCode !== null && String(referralCode).trim() !== '') {
        cleanReferral = String(referralCode).trim();
        if (!/^[A-Za-z0-9._-]{1,64}$/.test(cleanReferral)) {
          throw new XlmCheckoutError('INVALID_REFERRAL_CODE', 'referralCode must be 1-64 safe characters [A-Za-z0-9._-]');
        }
        assertNoPiiText(cleanReferral, 'referralCode');
      }
      let cleanAgentDomain = '';
      if (agentDomain !== undefined && agentDomain !== null && String(agentDomain).trim() !== '') {
        cleanAgentDomain = normalizeDomainInput(String(agentDomain)).fullDomain;
      }
      let cleanLoyaltyTier = '';
      if (loyaltyTier !== undefined && loyaltyTier !== null && String(loyaltyTier).trim() !== '') {
        cleanLoyaltyTier = String(loyaltyTier).trim();
        if (!/^[A-Za-z0-9 ._\-:+%()\/]{1,48}$/.test(cleanLoyaltyTier)) {
          throw new XlmCheckoutError('INVALID_LOYALTY_TIER', 'loyaltyTier must be 1-48 safe printable characters');
        }
        assertNoPiiText(cleanLoyaltyTier, 'loyaltyTier');
      }
      let safeQuote = null;
      if (quote !== undefined && quote !== null) {
        if (typeof quote !== 'object' || Array.isArray(quote)) {
          throw new XlmCheckoutError('INVALID_QUOTE', 'quote must be a plain Zero-PII object');
        }
        assertNoPiiFields(quote);
        safeQuote = quote;
      }
      return { cleanPromo, cleanReferral, cleanAgentDomain, cleanLoyaltyTier, safeQuote };
    };

    const staticExpectedPayers = normalizeExpectedPayersList(expectedPayers);

    return async (req) => {
      const paySigHeader = req.headers.get('PAYMENT-SIGNATURE') || req.headers.get('Authorization') || '';
      const url = new URL(req.url);
      if (!paySigHeader) {
        let resolved = null;
        if (typeof resolveChallenge === 'function') {
          resolved = await resolveChallenge(req);
          if (resolved instanceof Response) {
            return resolved;
          }
          if (!resolved || typeof resolved !== 'object') {
            return new Response(
              JSON.stringify({ ok: false, code: 'INVALID_CHALLENGE_QUOTE', error: 'resolveChallenge must return a quote object or Response' }),
              { status: 400, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }
            );
          }
        }

        let meta;
        let lockedPayers;
        try {
          meta = sanitizeX402Meta(resolved || {});
          lockedPayers = resolved?.expectedPayers !== undefined
            ? normalizeExpectedPayersList(resolved.expectedPayers)
            : staticExpectedPayers;
        } catch (metaErr) {
          return new Response(
            JSON.stringify({ ok: false, code: metaErr?.code || 'INVALID_X402_REQUEST', error: metaErr?.message || 'Invalid x402 request metadata' }),
            { status: 400, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }
          );
        }

        let latest = null;
        if (typeof getLatestLedger === 'function') {
          latest = await getLatestLedger();
        } else {
          const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
          const ledgerRes = await rpc.getLatestLedger().catch(() => null);
          latest = Number(ledgerRes?.sequence || ledgerRes?.ledger || 0) || null;
        }
        if (!latest || !Number.isFinite(Number(latest)) || Number(latest) <= 0) {
          return new Response(
            JSON.stringify({ ok: false, code: 'RPC_UNAVAILABLE', error: 'Unable to fetch live Stellar ledger sequence for x402 challenge' }),
            { status: 503, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }
          );
        }

        let orderId;
        if (resolved?.orderId) {
          orderId = String(resolved.orderId).trim();
        } else {
          const randBytes = new Uint8Array(8);
          globalThis.crypto.getRandomValues(randBytes);
          orderId = `x402-${base64UrlEncode(randBytes)}`;
        }
        const effectiveAmount = resolved?.amount ?? amount;
        const cleanAsset = String(resolved?.asset || asset || 'USDC').trim().toUpperCase();
        const assetCfg = SETTLEMENT_ASSETS[cleanAsset];
        if (!assetCfg) {
          return new Response(
            JSON.stringify({ ok: false, code: 'UNSUPPORTED_ASSET', error: `Unsupported x402 asset '${cleanAsset}'` }),
            { status: 400, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }
          );
        }
        const expectedStroops = parseAmountToUnits(effectiveAmount, assetCfg.decimals).toString();
        const nowSec = Math.floor(Date.now() / 1000);
        const crossChainDeadlineSec = nowSec + 600;
        const effectiveBaseUsdc = lockedPayers.length > 0 ? false : Boolean(resolved?.enableBaseUsdc ?? enableBaseUsdc);
        const effectiveSolUsdc = lockedPayers.length > 0 ? false : Boolean(resolved?.enableSolanaUsdc ?? enableSolanaUsdc);

        const previewChallenge = createX402Challenge({
          resource: url.pathname,
          merchantDomain,
          merchantAddress,
          vaultAddress,
          classicAddress,
          amount: effectiveAmount,
          asset: cleanAsset,
          orderId,
          latestLedger: Number(latest),
          feeBumpEnabled,
          feePayer,
          facilitatorUrl,
          enableBaseUsdc: effectiveBaseUsdc,
          enableSolanaUsdc: effectiveSolUsdc,
          sodaxFeeBufferBps,
          nowSec,
        });
        const challengeToken = await signCheckoutSessionToken(
          {
            typ: 'x402',
            method: String(req.method || 'GET').toUpperCase(),
            merchantDomain,
            orderId,
            resource: url.pathname,
            query: url.search || '',
            amount: String(effectiveAmount),
            amountStroops: expectedStroops,
            asset: cleanAsset,
            maxLedger: Number(previewChallenge.payload.maxLedger),
            crossChainDeadlineSec,
            muxedId: previewChallenge.payload.accepts[0]?.extra?.muxedId || null,
            allowedNetworks: previewChallenge.payload.accepts.map((a) => a.network),
            ...(lockedPayers.length > 0 ? { expectedPayers: lockedPayers } : {}),
            ...(meta.cleanPromo ? { promoCode: meta.cleanPromo } : {}),
            ...(meta.cleanReferral ? { referralCode: meta.cleanReferral } : {}),
            ...(meta.cleanAgentDomain ? { agentDomain: meta.cleanAgentDomain } : {}),
            ...(meta.cleanLoyaltyTier ? { loyaltyTier: meta.cleanLoyaltyTier } : {}),
            iat: nowSec,
            exp: crossChainDeadlineSec,
          },
          sessionSecret
        );
        const challenge = createX402Challenge({
          resource: url.pathname,
          merchantDomain,
          merchantAddress,
          vaultAddress,
          classicAddress,
          amount: effectiveAmount,
          asset: cleanAsset,
          orderId,
          latestLedger: Number(latest),
          challengeToken,
          feeBumpEnabled,
          feePayer,
          facilitatorUrl,
          enableBaseUsdc: effectiveBaseUsdc,
          enableSolanaUsdc: effectiveSolUsdc,
          sodaxFeeBufferBps,
          nowSec,
        });
        return new Response(
          JSON.stringify({
            error: 'Payment Required',
            challenge: challenge.payload,
            challengeToken,
            ...(meta.cleanPromo ? { appliedPromo: meta.cleanPromo } : {}),
            ...(meta.cleanReferral ? { referralCode: meta.cleanReferral } : {}),
            ...(meta.cleanAgentDomain ? { agentDomain: meta.cleanAgentDomain } : {}),
            ...(meta.cleanLoyaltyTier ? { loyaltyTier: meta.cleanLoyaltyTier } : {}),
            ...(lockedPayers.length > 0 ? { payerRestricted: true } : {}),
            ...(meta.safeQuote ? { quote: meta.safeQuote } : {}),
          }),
          {
            status: 402,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'X-XLM-X402-Challenge': challengeToken,
              ...challenge.headers,
            },
          }
        );
      }

      let settlement;
      let proof;
      let expectedOrderId = '';
      let verifiedChallenge;
      try {
        proof = parseX402PaymentHeader(paySigHeader);
        if (!proof.challengeToken) {
          throw new XlmCheckoutError(
            'X402_CHALLENGE_TOKEN_REQUIRED',
            'x402 credential must include challengeToken from the 402 response'
          );
        }
        verifiedChallenge = await verifyCheckoutSessionToken(proof.challengeToken, sessionSecret);
        if (verifiedChallenge.typ !== 'x402') {
          throw new XlmCheckoutError('X402_INVALID_CHALLENGE', 'Token is not an x402 challenge token');
        }
        if (verifiedChallenge.method && verifiedChallenge.method !== String(req.method || 'GET').toUpperCase()) {
          throw new XlmCheckoutError('X402_METHOD_MISMATCH', 'x402 challenge token HTTP method mismatch');
        }
        if (verifiedChallenge.resource !== url.pathname || (verifiedChallenge.query || '') !== (url.search || '')) {
          throw new XlmCheckoutError('X402_RESOURCE_MISMATCH', 'x402 challenge token resource does not match request URL');
        }
        if (verifiedChallenge.merchantDomain && verifiedChallenge.merchantDomain !== merchantDomain) {
          throw new XlmCheckoutError('X402_DOMAIN_MISMATCH', 'x402 challenge token merchantDomain does not match');
        }
        const tokenAsset = String(verifiedChallenge.asset || '').toUpperCase();
        if (typeof resolveChallenge === 'function') {
          if (!tokenAsset || !SETTLEMENT_ASSETS[tokenAsset]) {
            throw new XlmCheckoutError('X402_ASSET_MISMATCH', 'x402 challenge token asset mismatch');
          }
        } else if (tokenAsset !== String(asset || 'USDC').toUpperCase()) {
          throw new XlmCheckoutError('X402_ASSET_MISMATCH', 'x402 challenge token asset mismatch');
        }
        expectedOrderId = String(verifiedChallenge.orderId || '');
        if (!expectedOrderId) {
          throw new XlmCheckoutError('X402_INVALID_CHALLENGE', 'x402 challenge token missing orderId binding');
        }
        const minCreatedAtSec = verifiedChallenge.iat ? Number(verifiedChallenge.iat) - 60 : 0;
        const lockedPayers = Array.isArray(verifiedChallenge.expectedPayers)
          ? normalizeExpectedPayersList(verifiedChallenge.expectedPayers)
          : [];

        if (proof.intentHash) {
          if (lockedPayers.length > 0) {
            throw new XlmCheckoutError(
              'X402_PAYER_LOCK_STELLAR_ONLY',
              'Payer-restricted x402 challenges require direct Stellar settlement'
            );
          }
          const allowedSrcChains = new Set();
          for (const net of Array.isArray(verifiedChallenge.allowedNetworks) ? verifiedChallenge.allowedNetworks : []) {
            const normNet = String(net || '').trim().toLowerCase();
            if (!normNet || normNet === 'stellar:pubnet') continue;
            allowedSrcChains.add(normNet);
            if (normNet === 'eip155:8453') {
              allowedSrcChains.add('0x2105.base');
              allowedSrcChains.add('8453');
              allowedSrcChains.add('base');
            } else if (normNet.startsWith('solana:')) {
              allowedSrcChains.add('solana');
            }
          }
          if (allowedSrcChains.size === 0) {
            throw new XlmCheckoutError('X402_CROSSCHAIN_DISABLED', 'Cross-network x402 settlement is disabled for this challenge');
          }

          const sodaxRes = await verifyCrossChainSodaxSettlement({
            sessionToken: proof.challengeToken,
            sessionSecret,
            intentHash: proof.intentHash,
            dstTxHash: proof.txHash || '',
            merchantDomain,
            merchantAddress: classicAddress || merchantAddress,
            expectedAmount: verifiedChallenge.amount || amount,
            expectedAsset: verifiedChallenge.asset || asset,
            expectedOrderId,
            minCreatedAtSec,
            nullifierStore,
            ...(sodaxApiUrl ? { sodaxApiUrl } : {}),
            ...(sonicRpcUrl ? { sonicRpcUrl } : {}),
            rpcUrls,
            fetchImpl,
          });
          settlement = sodaxRes.settlement;
          const crossDeadline = Number(verifiedChallenge.crossChainDeadlineSec || 0);
          if (crossDeadline > 0 && Number(settlement.createdAt || 0) > crossDeadline) {
            throw new XlmCheckoutError('X402_CROSSCHAIN_EXPIRED', 'Cross-chain x402 settlement exceeded challenge deadline');
          }
          const srcChain = String(sodaxRes.intentData?.srcChain || sodaxRes.intentData?.srcChainId || '').trim().toLowerCase();
          if (!srcChain || !allowedSrcChains.has(srcChain)) {
            throw new XlmCheckoutError('X402_SOURCE_CHAIN_REJECTED', `Unsupported or disallowed x402 source chain '${srcChain || 'missing'}'`);
          }
        } else {
          const targetStellarAddr = vaultAddress || merchantAddress;
          const merchantClass = targetStellarAddr ? classifyStellarDestination(targetStellarAddr) : null;
          const expectedMuxedId = verifiedChallenge.muxedId
            ? BigInt(verifiedChallenge.muxedId)
            : (merchantClass?.kind === 'W' && merchantClass.muxedId !== null
              ? merchantClass.muxedId
              : BigInt(deriveOrderMuxedId(expectedOrderId)));
          settlement = await verifyCheckoutSettlement({
            txHash: proof.txHash,
            merchantDomain,
            merchantAddress: targetStellarAddr,
            requireVaultSettlement: Boolean(requireVaultSettlement),
            expectedAmount: verifiedChallenge.amount || amount,
            expectedAsset: verifiedChallenge.asset || asset,
            expectedOrderId,
            expectedMuxedId,
            minCreatedAtSec,
            nullifierStore,
            rpcUrls,
            fetchImpl,
          });
          const maxLedger = Number(verifiedChallenge.maxLedger || 0);
          if (maxLedger > 0 && Number(settlement.ledger) > maxLedger) {
            throw new XlmCheckoutError('X402_LEDGER_EXPIRED', `Settlement ledger (${settlement.ledger}) exceeded x402 challenge maxLedger (${maxLedger})`);
          }
          if (lockedPayers.length > 0) {
            let settledPayerBase = '';
            try {
              settledPayerBase = settlement?.payerAddress
                ? classifyStellarDestination(settlement.payerAddress).baseAddress
                : '';
            } catch {
              settledPayerBase = '';
            }
            if (!settledPayerBase || !lockedPayers.includes(settledPayerBase)) {
              throw new XlmCheckoutError(
                'X402_PAYER_NOT_AUTHORIZED',
                `Settled payer '${settledPayerBase || 'unknown'}' is not authorized for this gated x402 challenge`
              );
            }
          }
        }
      } catch (err) {
        return new Response(
          JSON.stringify({ ok: false, code: err?.code || 'X402_PAYMENT_INVALID', error: err?.message || 'x402 payment verification failed' }),
          { status: 402, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } }
        );
      }

      if (verifiedChallenge.promoCode) settlement.promoCode = verifiedChallenge.promoCode;
      if (verifiedChallenge.referralCode) settlement.referralCode = verifiedChallenge.referralCode;
      if (verifiedChallenge.agentDomain) settlement.agentDomain = verifiedChallenge.agentDomain;
      if (verifiedChallenge.loyaltyTier) settlement.loyaltyTier = verifiedChallenge.loyaltyTier;

      const receiptObj = {
        ok: true,
        orderId: expectedOrderId,
        txHash: settlement.txHash,
        ...(proof.intentHash ? { intentHash: proof.intentHash } : {}),
        asset: settlement.asset,
      };
      const receiptB64 = base64UrlEncode(new TextEncoder().encode(JSON.stringify(receiptObj)));

      try {
        const innerRes = await handler(req, settlement);
        const outHeaders = new Headers(innerRes.headers);
        outHeaders.set('PAYMENT-RESPONSE', receiptB64);
        outHeaders.set('Payment-Receipt', receiptB64);
        return new Response(innerRes.body, {
          status: innerRes.status,
          statusText: innerRes.statusText,
          headers: outHeaders,
        });
      } catch (handlerErr) {
        return new Response(
          JSON.stringify({
            ok: false,
            code: 'X402_HANDLER_ERROR',
            settled: true,
            orderId: expectedOrderId,
            txHash: settlement.txHash,
            error: handlerErr?.message || 'Post-settlement order handler error',
          }),
          {
            status: 500,
            headers: {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              'PAYMENT-RESPONSE': receiptB64,
              'Payment-Receipt': receiptB64,
            },
          }
        );
      }
    };
  }

  return {
    handleCreateSession,
    handleVerifyCallback,
    handleX402Protected,
    nullifierStore,
  };
}
