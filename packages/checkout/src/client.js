/**
 * Zero-dependency browser client for Pay with .xlm (`https://pay.xlm.domains`).
 * Top-level redirect only (`window.location.assign`) — never iframe embed.
 */
import {
  DEFAULT_HOST_URL,
  DEFAULT_PAY_AIRLOCK_URL,
  SETTLEMENT_ASSETS,
  X402_NETWORK_ASSETS,
  XlmCheckoutError,
  assertNoPiiFields,
  assertSodaxSafeDestination,
  extractFulfillmentClaimUrl,
  extractOrderStatusUrl,
  findSettlementAssetByContractOrCode,
  formatOrderMemo,
  normalizeDomainInput,
  parseAmountToStroops,
  parseCanonicalPayUrl,
  formatStroopsToDecimal,
  formatUnitsToDecimal,
  validateAndEncodeLineItems,
} from './shared.js';

export { DEFAULT_HOST_URL, DEFAULT_PAY_AIRLOCK_URL, SETTLEMENT_ASSETS, XlmCheckoutError };

const SHEET_WINDOW_NAME = 'xlm_pay_sheet';
const REFUEL_SHEET_WINDOW_NAME = 'xlm_refuel_sheet';

function isMobileViewportOrUa() {
  if (typeof window === 'undefined') return false;
  try {
    if (typeof window.matchMedia === 'function' && window.matchMedia('(pointer: coarse)').matches) {
      return true;
    }
  } catch {}
  const ua = typeof navigator !== 'undefined' ? (navigator.userAgent || '') : '';
  return /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
}

/**
 * Build the `https://pay.xlm.domains/#...` checkout Airlock URL.
 * Rejects PII fields (shipping addresses/emails/phones) and keeps order params in URL fragment.
 */
export function buildXlmCheckoutUrl(opts) {
  const {
    merchantDomain,
    orderId,
    amount,
    asset = 'USDC',
    redirectUri,
    state,
    memo = orderId,
    vaultSweep = false,
    allowCrossChain = true,
    items = null,
    airlockUrl = DEFAULT_PAY_AIRLOCK_URL,
    allowLocalhost = false,
  } = opts || {};

  assertNoPiiFields(opts);

  const normMerchant = normalizeDomainInput(merchantDomain);
  if (!normMerchant.isRoot) {
    throw new XlmCheckoutError('INVALID_MERCHANT_DOMAIN', 'merchantDomain must be a root .xlm domain (e.g. merchant.xlm)');
  }
  const cleanOrder = String(orderId || '').trim();
  if (!cleanOrder || cleanOrder.length > 64) {
    throw new XlmCheckoutError('INVALID_ORDER_ID', 'orderId is required and must be <= 64 characters');
  }
  const cleanAsset = String(asset || 'USDC').trim().toUpperCase();
  const assetCfg = SETTLEMENT_ASSETS[cleanAsset];
  if (!assetCfg) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported settlement asset '${cleanAsset}'`);
  }
  const stroops = parseAmountToStroops(amount, assetCfg.decimals);
  const amountStr = formatStroopsToDecimal(stroops, assetCfg.decimals);

  if (typeof state !== 'string' || state.trim().length < 16) {
    throw new XlmCheckoutError('INVALID_STATE', 'state must be a CSPRNG string of at least 16 characters');
  }

  const parsedRedirect = parseCanonicalPayUrl(redirectUri, { allowLocalhost, allowQuery: false });
  const isDevAirlock = airlockUrl !== DEFAULT_PAY_AIRLOCK_URL;
  const parsedAirlock = parseCanonicalPayUrl(airlockUrl, {
    allowLocalhost: allowLocalhost || isDevAirlock,
    allowQuery: false,
  });

  const cleanMemo = formatOrderMemo(memo || cleanOrder);
  const params = new URLSearchParams({
    merchant: normMerchant.rootDomain,
    order_id: cleanOrder,
    amount: amountStr,
    asset: cleanAsset,
    redirect_uri: parsedRedirect.normalized,
    state: state.trim(),
    memo: cleanMemo,
    cross_chain: allowCrossChain ? '1' : '0',
    vault_sweep: vaultSweep ? '1' : '0',
  });

  if (Array.isArray(items) && items.length > 0) {
    const encodedItems = validateAndEncodeLineItems(items);
    if (encodedItems) params.set('items', encodedItems);
  }

  const cleanPath = (parsedAirlock.pathname || '').replace(/\/+$/, '');
  const airlockBase = cleanPath ? `${parsedAirlock.origin}${cleanPath}` : `${parsedAirlock.origin}/`;
  return `${airlockBase}#${params.toString()}`;
}

function resolveDirectOrBuiltCheckoutUrl(opts) {
  if (opts && typeof opts.authorizeUrl === 'string' && opts.authorizeUrl.trim() && !opts.merchantDomain) {
    const rawAuth = opts.authorizeUrl.trim();
    const isLocalOrigin =
      typeof window !== 'undefined' &&
      (window.location?.hostname === 'localhost' || window.location?.hostname === '127.0.0.1');
    const url = new URL(rawAuth);
    const host = url.hostname.toLowerCase();
    const isLocalHost = host === 'localhost' || host === '127.0.0.1';
    if (url.protocol !== 'https:' && !((opts.allowLocalhost || isLocalOrigin) && url.protocol === 'http:' && isLocalHost)) {
      throw new XlmCheckoutError('INVALID_URL', 'authorizeUrl must use https://');
    }
    const cleanState = String(opts.state || '').trim();
    return { url: url.toString(), state: cleanState };
  }
  const url = buildXlmCheckoutUrl(opts);
  return { url, state: String(opts?.state || '').trim() };
}

/**
 * Perform a top-level redirect to `pay.xlm.domains`. Never embed inside an iframe.
 */
export function startXlmCheckout(opts) {
  if (typeof window === 'undefined' || !window.location) {
    throw new XlmCheckoutError('BROWSER_REQUIRED', 'startXlmCheckout must run in a browser context');
  }
  const { url } = resolveDirectOrBuiltCheckoutUrl(opts);
  window.location.assign(url);
  return url;
}

/**
 * Open `pay.xlm.domains` in a centered desktop popup sheet (falling back automatically to top-level
 * redirect on mobile viewports or if popups are blocked). Receives completion via same-origin
 * `BroadcastChannel` / `storage` once `/checkout/callback` returns — never via cross-origin `postMessage`.
 */
export function openXlmCheckoutSheet(opts) {
  if (typeof window === 'undefined' || !window.location) {
    throw new XlmCheckoutError('BROWSER_REQUIRED', 'openXlmCheckoutSheet must run in a browser context');
  }
  const { url, state: cleanState } = resolveDirectOrBuiltCheckoutUrl(opts);
  const timeoutMs = Math.max(30_000, Number(opts?.timeoutMs) || 30 * 60 * 1000);

  if (isMobileViewportOrUa()) {
    window.location.assign(url);
    return {
      mode: 'redirect',
      url,
      close() {},
      promise: Promise.resolve({ mode: 'redirect', url }),
    };
  }

  const width = 460;
  const height = 760;
  const dualLeft = window.screenLeft !== undefined ? window.screenLeft : (window.screenX || 0);
  const dualTop = window.screenTop !== undefined ? window.screenTop : (window.screenY || 0);
  const vw = window.innerWidth || document.documentElement?.clientWidth || screen.width || 1280;
  const vh = window.innerHeight || document.documentElement?.clientHeight || screen.height || 800;
  const left = Math.max(0, Math.round(dualLeft + (vw - width) / 2));
  const top = Math.max(0, Math.round(dualTop + (vh - height) / 2));
  const features = [
    'popup=yes',
    `width=${width}`,
    `height=${height}`,
    `left=${left}`,
    `top=${top}`,
    'menubar=no',
    'toolbar=no',
    'location=yes',
    'status=no',
    'resizable=yes',
    'scrollbars=yes',
  ].join(',');

  let popup = null;
  try {
    popup = window.open(url, SHEET_WINDOW_NAME, features);
  } catch {
    popup = null;
  }

  if (!popup) {
    window.location.assign(url);
    return {
      mode: 'redirect',
      url,
      close() {},
      promise: Promise.resolve({ mode: 'redirect', url }),
    };
  }

  try {
    popup.focus?.();
  } catch {}

  const channelName = `xlm_pay_${cleanState}`;
  const storageKey = `xlm_pay_sheet_result_${cleanState}`;
  const openFlagKey = `xlm_pay_sheet_open_${cleanState}`;
  let channel = null;
  let storageHandler = null;
  let timer = null;
  let settled = false;

  if (cleanState) {
    try { window.localStorage?.setItem(openFlagKey, '1'); } catch {}
  }

  const cleanup = () => {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (channel) {
      try { channel.close(); } catch {}
      channel = null;
    }
    if (storageHandler) {
      window.removeEventListener('storage', storageHandler);
      storageHandler = null;
    }
    try {
      window.localStorage?.removeItem(storageKey);
      window.localStorage?.removeItem(openFlagKey);
    } catch {}
  };

  let finishRef = null;
  const promise = new Promise((resolve) => {
    const finish = (result) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };
    finishRef = finish;

    if (typeof BroadcastChannel === 'function') {
      try {
        channel = new BroadcastChannel(channelName);
        channel.onmessage = (ev) => {
          if (ev?.data && typeof ev.data === 'object') {
            finish(ev.data);
          }
        };
      } catch {}
    }

    storageHandler = (ev) => {
      if (ev.key !== storageKey || !ev.newValue) return;
      try {
        const payload = JSON.parse(ev.newValue);
        if (payload && typeof payload === 'object') finish(payload);
      } catch {}
    };
    window.addEventListener('storage', storageHandler);

    timer = setTimeout(() => {
      finish({ ok: false, code: 'SHEET_TIMEOUT', error: 'Checkout window timed out awaiting completion', state: cleanState });
    }, timeoutMs);
  });

  return {
    mode: 'popup',
    url,
    close() {
      if (typeof finishRef === 'function') {
        finishRef({ ok: false, code: 'SHEET_CLOSED', error: 'Checkout window closed', state: cleanState });
      } else {
        cleanup();
      }
      try { popup.close?.(); } catch {}
    },
    promise,
  };
}

/**
 * Build a SEP-0007 `web+stellar:pay` URI strictly enforcing un-muxed G... destination
 * and <= 28-byte ASCII MEMO_TEXT.
 */
export function buildSep0007PayUri({
  destination,
  amount,
  asset = 'USDC',
  memo,
  callbackUrl = '',
}) {
  const safeDest = assertSodaxSafeDestination(destination);
  const cleanAsset = String(asset || 'USDC').trim().toUpperCase();
  const assetCfg = SETTLEMENT_ASSETS[cleanAsset];
  if (!assetCfg) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported SEP-0007 asset '${cleanAsset}'`);
  }
  const stroops = parseAmountToStroops(amount, assetCfg.decimals);
  const amountStr = formatStroopsToDecimal(stroops, assetCfg.decimals);

  const params = new URLSearchParams({
    destination: safeDest,
    amount: amountStr,
  });
  if (assetCfg.issuer) {
    params.set('asset_code', assetCfg.code);
    params.set('asset_issuer', assetCfg.issuer);
  }
  if (memo) {
    params.set('memo', formatOrderMemo(memo));
    params.set('memo_type', 'MEMO_TEXT');
  }
  if (callbackUrl) {
    params.set('callback', String(callbackUrl));
  }
  return `web+stellar:pay?${params.toString()}`;
}

/**
 * Parse the `#fragment` callback returned by `pay.xlm.domains` (or `/vault-pay`)
 * and immediately scrub `window.location.hash` via `history.replaceState`.
 */
export function parseXlmCheckoutCallback({ scrubHistory = true, hash = undefined } = {}) {
  const rawHash = typeof hash === 'string'
    ? hash
    : (typeof window !== 'undefined' ? window.location.hash : '');
  const cleanHash = rawHash.replace(/^#/, '');

  if (scrubHistory && typeof window !== 'undefined' && window.history?.replaceState && window.location.hash) {
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
  }

  if (!cleanHash) {
    return { ok: false, code: 'MISSING_CALLBACK_PAYLOAD', error: 'No Pay with .xlm callback payload in URL fragment' };
  }

  const params = new URLSearchParams(cleanHash);
  const err = params.get('error');
  if (err) {
    return {
      ok: false,
      code: params.get('error_code') || 'PAYMENT_CANCELLED',
      error: err,
      state: params.get('state') || '',
      orderId: params.get('order_id') || '',
    };
  }

  const status = (params.get('status') || 'settled').trim();
  const mode = (params.get('mode') || '').trim();
  const txHash = params.get('tx_hash') || '';
  const intentHash = params.get('intent_hash') || '';
  const state = params.get('state') || '';
  const orderId = params.get('order_id') || '';
  const rail = params.get('rail') || 'stellar_direct';
  const payer = params.get('payer') || '';
  const srcChain = params.get('src_chain') || '';
  const srcTxHash = params.get('src_tx_hash') || '';
  const hubAddress = params.get('hub_address') || '';

  const hasPendingProof = status === 'intent_pending' && (intentHash || srcTxHash);
  if ((!txHash && !intentHash && !hasPendingProof) || !state) {
    return {
      ok: false,
      code: 'INCOMPLETE_CALLBACK_PAYLOAD',
      error: 'Callback payload missing tx_hash / intent_hash or state',
    };
  }

  return {
    ok: true,
    status,
    mode,
    txHash,
    intentHash,
    state,
    orderId,
    rail,
    payer,
    srcChain,
    srcTxHash,
    hubAddress,
  };
}

function isSheetPopupWindow(state) {
  if (typeof window === 'undefined') return false;
  if (window.name === SHEET_WINDOW_NAME) return true;
  if (state) {
    try {
      if (window.localStorage?.getItem(`xlm_pay_sheet_open_${state}`) === '1') return true;
    } catch {}
  }
  return false;
}

function notifySameOriginSheetOpener(state, payload) {
  if (typeof window === 'undefined' || !state) return;
  try {
    if (typeof BroadcastChannel === 'function') {
      const ch = new BroadcastChannel(`xlm_pay_${state}`);
      ch.postMessage(payload);
      ch.close();
    }
  } catch {}
  try {
    const key = `xlm_pay_sheet_result_${state}`;
    const openKey = `xlm_pay_sheet_open_${state}`;
    window.localStorage?.setItem(key, JSON.stringify(payload));
    setTimeout(() => {
      try {
        window.localStorage?.removeItem(key);
        window.localStorage?.removeItem(openKey);
      } catch {}
    }, 2000);
  } catch {}
}

/**
 * Parse fragment callback, scrub URL, and POST proof same-origin to merchant verify endpoint.
 */
export async function handleXlmCheckoutCallback({
  verifyEndpoint,
  scrubHistory = true,
  closeSheetOnComplete = true,
  relayOnly = false,
  fetchImpl = globalThis.fetch,
}) {
  const parsed = parseXlmCheckoutCallback({ scrubHistory });
  const shouldCloseSheet = closeSheetOnComplete && isSheetPopupWindow(parsed.state);
  const isX402Relay = Boolean(relayOnly || parsed.mode === 'x402');

  if (!isX402Relay && (typeof verifyEndpoint !== 'string' || !verifyEndpoint.trim())) {
    throw new XlmCheckoutError('INVALID_VERIFY_ENDPOINT', 'verifyEndpoint is required');
  }
  if (!parsed.ok) {
    notifySameOriginSheetOpener(parsed.state, parsed);
    if (shouldCloseSheet) {
      setTimeout(() => {
        try { window.close?.(); } catch {}
      }, 150);
    }
    return parsed;
  }

  // For x402 popup settlement, relay txHash/intentHash back to fetchWithX402 WITHOUT
  // calling handleVerifyCallback so the server nullifier is only consumed on the paid retry.
  if (isX402Relay) {
    const relayPayload = {
      ok: true,
      mode: 'x402',
      status: parsed.status,
      txHash: parsed.txHash,
      intentHash: parsed.intentHash,
      payer: parsed.payer,
      state: parsed.state,
      orderId: parsed.orderId,
      rail: parsed.rail,
    };
    notifySameOriginSheetOpener(parsed.state, relayPayload);
    if (shouldCloseSheet) {
      setTimeout(() => {
        try { window.close?.(); } catch {}
      }, 150);
    }
    return relayPayload;
  }

  const res = await fetchImpl(verifyEndpoint, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      'X-XLM-Pay-Client': '1',
    },
    body: JSON.stringify(parsed),
  });

  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }

  if (!res.ok) {
    const failRes = {
      ok: false,
      status: res.status,
      code: body?.code || 'VERIFICATION_FAILED',
      error: body?.error || `Verification failed with HTTP ${res.status}`,
      state: parsed.state,
    };
    notifySameOriginSheetOpener(parsed.state, failRes);
    if (shouldCloseSheet) {
      setTimeout(() => {
        try { window.close?.(); } catch {}
      }, 150);
    }
    return failRes;
  }
  const finalResult = body || { ok: true };
  notifySameOriginSheetOpener(parsed.state, finalResult);
  if (shouldCloseSheet) {
    setTimeout(() => {
      try { window.close?.(); } catch {}
    }, 150);
  }
  return finalResult;
}

function encodeBase64UrlJson(obj) {
  const json = JSON.stringify(obj);
  const bytes = new TextEncoder().encode(json);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeBase64UrlJsonClient(str) {
  const b64 = String(str || '').trim().replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

function parseWwwAuthPaymentChallenge(headerValue) {
  if (typeof headerValue !== 'string' || !/\bPayment\b/i.test(headerValue)) return null;
  const reqMatch = headerValue.match(/\brequest="([A-Za-z0-9_-]+)"/i);
  if (!reqMatch) return null;
  return decodeBase64UrlJsonClient(reqMatch[1]);
}

function isFacilitatorSettledStellarExactOffer(
  offer,
  { challengeToken = '', orderId = '', merchantDomain = '', hasMppHeader = false, prJson = null } = {}
) {
  if (!offer || typeof offer !== 'object') return false;
  const extra = offer.extra && typeof offer.extra === 'object' ? offer.extra : {};
  if (extra.areFeesSponsored !== undefined && extra.areFeesSponsored !== null) {
    return true;
  }
  const scheme = String(offer.scheme || '').toLowerCase();
  const isV2Exact = Number(prJson?.x402Version) === 2 && scheme === 'exact';
  const usesV2AtomicAmountOnly =
    offer.amount !== undefined &&
    offer.amount !== null &&
    offer.maxAmountRequired === undefined &&
    offer.amountDisplay === undefined &&
    extra.amountDisplay === undefined;
  const hasByogMarkers = Boolean(
    challengeToken ||
    orderId ||
    merchantDomain ||
    hasMppHeader ||
    extra.feeBumpEnabled ||
    String(prJson?.scheme || '').toLowerCase() === 'stellar-soroban-exact'
  );
  return Boolean(isV2Exact && usesV2AtomicAmountOnly && !hasByogMarkers);
}

function selectPreferredX402Accept(challenge) {
  const list = Array.isArray(challenge?.accepts)
    ? challenge.accepts
    : (challenge && typeof challenge === 'object' ? [challenge] : []);
  if (list.length === 0) return null;
  const stellarList = list.filter((a) => String(a?.network || '').toLowerCase().startsWith('stellar:'));
  if (stellarList.length === 0) return list[0];
  const resolveAsset = (a) => {
    const extra = a?.extra && typeof a.extra === 'object' ? a.extra : {};
    return findSettlementAssetByContractOrCode(extra.assetCode || a?.assetCode || a?.asset || a?.assetContract);
  };
  return (
    stellarList.find((a) => resolveAsset(a)?.code === 'USDC') ||
    stellarList.find((a) => {
      const code = resolveAsset(a)?.code;
      return Boolean(code && (code === 'EURC' || code === 'XLD'));
    }) ||
    stellarList.find((a) => Boolean(resolveAsset(a))) ||
    stellarList[0]
  );
}

function resolveAcceptDecimalsAndAmount(accept) {
  const assetCfg = findSettlementAssetByContractOrCode(accept?.assetCode || accept?.asset || accept?.assetContract);
  const netCfg = X402_NETWORK_ASSETS[accept?.network];
  const netAssetCfg = netCfg?.assets?.[String(accept?.assetCode || assetCfg?.code || '').toUpperCase()];
  const hasExplicitDecimals =
    accept?.decimals !== undefined &&
    accept?.decimals !== null &&
    accept?.decimals !== '' &&
    typeof accept?.decimals !== 'boolean' &&
    Number.isInteger(Number(accept.decimals));
  const decimals = hasExplicitDecimals
    ? Number(accept.decimals)
    : (netAssetCfg?.decimals ?? netCfg?.nativeDecimals ?? assetCfg?.decimals ?? null);
  if (accept?.amountDisplay && /^\d+(?:\.\d+)?$/.test(String(accept.amountDisplay).trim())) {
    return {
      amountDisplay: String(accept.amountDisplay).trim(),
      decimals: decimals ?? 7,
      assetCode: accept?.assetCode || assetCfg?.code || netAssetCfg?.code || 'USDC',
    };
  }
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 18) {
    throw new XlmCheckoutError('INVALID_X402_CHALLENGE', 'x402 challenge missing token decimals');
  }
  const rawUnits = String(accept?.maxAmountRequired || '').trim();
  if (!/^\d+$/.test(rawUnits) || BigInt(rawUnits) <= 0n) {
    throw new XlmCheckoutError('INVALID_X402_CHALLENGE', 'x402 challenge missing valid positive maxAmountRequired');
  }
  return {
    amountDisplay: formatUnitsToDecimal(BigInt(rawUnits), decimals),
    decimals,
    assetCode: accept?.assetCode || assetCfg?.code || netAssetCfg?.code || 'USDC',
  };
}

/**
 * Automatic HTTP `402 Payment Required` (`x402 v2` & `@stellar/mpp`) fetch wrapper for SPAs and SEP-0060 browser agents.
 * Intercepts `402` + `PAYMENT-REQUIRED` / `WWW-Authenticate: Payment`, obtains a proof via `onSignX402Challenge`
 * or the Pay with .xlm popup sheet, and retries the request once with `PAYMENT-SIGNATURE` or `Authorization: Payment`.
 */
export async function fetchWithX402(
  url,
  fetchInit = {},
  {
    airlockUrl = DEFAULT_PAY_AIRLOCK_URL,
    redirectUri = '',
    onSignX402Challenge = null,
    onFulfillmentClaimUrl = null,
    onOrderStatusUrl = null,
    headerFormat = 'x402-v2',
    fetchImpl = globalThis.fetch,
    allowLocalhost = false,
  } = {}
) {
  const firstRes = await fetchImpl(url, fetchInit);
  if (firstRes.status !== 402) return firstRes;

  const payRequiredHeader = firstRes.headers?.get?.('PAYMENT-REQUIRED') || '';
  const wwwAuthHeader = firstRes.headers?.get?.('WWW-Authenticate') || '';
  let challengeToken = firstRes.headers?.get?.('X-XLM-X402-Challenge') || '';
  let challenge;
  if (payRequiredHeader) {
    try {
      challenge = decodeBase64UrlJsonClient(payRequiredHeader);
    } catch {
      throw new XlmCheckoutError('INVALID_X402_CHALLENGE', 'Malformed base64url PAYMENT-REQUIRED header');
    }
  } else if (wwwAuthHeader) {
    try {
      challenge = parseWwwAuthPaymentChallenge(wwwAuthHeader);
    } catch {
      challenge = null;
    }
    if (!challenge) {
      throw new XlmCheckoutError('MISSING_X402_CHALLENGE', 'Server returned HTTP 402 without a valid PAYMENT-REQUIRED or MPP Payment header');
    }
    if (!challengeToken && challenge.challengeToken) challengeToken = String(challenge.challengeToken);
  } else {
    throw new XlmCheckoutError('MISSING_X402_CHALLENGE', 'Server returned HTTP 402 without a PAYMENT-REQUIRED header');
  }

  const accept = selectPreferredX402Accept(challenge);
  if (!accept || !accept.payTo) {
    throw new XlmCheckoutError('INVALID_X402_CHALLENGE', 'PAYMENT-REQUIRED payload missing payment terms');
  }

  const acceptOrderId = String(accept?.extra?.orderId || accept?.orderId || challenge?.orderId || '').trim();
  const acceptMerchantDomain = String(accept?.extra?.merchantDomain || accept?.merchantDomain || challenge?.merchantDomain || '').trim();
  if (
    isFacilitatorSettledStellarExactOffer(accept, {
      challengeToken,
      orderId: acceptOrderId,
      merchantDomain: acceptMerchantDomain,
      hasMppHeader: Boolean(wwwAuthHeader && !payRequiredHeader),
      prJson: payRequiredHeader ? challenge : null,
    })
  ) {
    throw new XlmCheckoutError(
      'UNSUPPORTED_X402_DIALECT',
      'Server requires facilitator-settled x402 v2 (scheme_exact_stellar unsubmitted Soroban auth-entry XDR); @xlmdomains/checkout/client only supports BYOG pre-settled txHash/intentHash proofs.'
    );
  }

  const resolvedTerms = resolveAcceptDecimalsAndAmount(accept);
  const rawPayReq = payRequiredHeader || encodeBase64UrlJson(challenge);

  let proofPayload = null;
  if (typeof onSignX402Challenge === 'function') {
    proofPayload = await onSignX402Challenge({
      challenge,
      accept,
      challengeToken,
      resolvedTerms,
      url,
    });
  } else if (typeof window !== 'undefined') {
    const stateBytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(stateBytes);
    const state = Array.from(stateBytes, (b) => b.toString(16).padStart(2, '0')).join('');
    const baseRedirect = redirectUri || `${window.location.origin}/checkout/callback`;
    const redirectObj = new URL(baseRedirect, window.location.origin);
    if (!redirectObj.searchParams.has('mode')) {
      redirectObj.searchParams.set('mode', 'x402');
    }
    const resolvedRedirect = redirectObj.toString();
    const isDevAirlock = airlockUrl !== DEFAULT_PAY_AIRLOCK_URL;
    const targetUrl = parseCanonicalPayUrl(airlockUrl, {
      allowLocalhost: allowLocalhost || isDevAirlock,
      allowQuery: false,
    });
    const merchantDomain = String(accept?.extra?.merchantDomain || accept?.merchantDomain || challenge?.merchantDomain || '').trim();
    const orderId = String(accept?.extra?.orderId || accept?.orderId || challenge?.orderId || '').trim();
    const hashParams = new URLSearchParams({
      x402: rawPayReq,
      ...(merchantDomain ? { merchant: merchantDomain } : {}),
      ...(orderId ? { order_id: orderId } : {}),
      amount: resolvedTerms.amountDisplay,
      asset: resolvedTerms.assetCode,
      state,
      redirect_uri: resolvedRedirect,
      mode: 'x402',
    });
    const authorizeUrl = `${targetUrl.normalized}#${hashParams.toString()}`;
    const launched = openXlmCheckoutSheet({
      authorizeUrl,
      state,
      allowLocalhost: allowLocalhost || isDevAirlock,
    });
    if (launched.mode === 'redirect') {
      return firstRes;
    }
    const settled = await launched.promise;
    if (!settled || settled.ok === false) {
      throw new XlmCheckoutError(
        settled?.code || 'PAYMENT_CANCELLED',
        settled?.error || 'x402 payment window was closed or cancelled'
      );
    }
    proofPayload = {
      txHash: settled.txHash || '',
      intentHash: settled.intentHash || '',
      payer: settled.payer || '',
      challengeToken: settled.challengeToken || challengeToken,
    };
  } else {
    throw new XlmCheckoutError('X402_SIGNER_REQUIRED', 'onSignX402Challenge callback is required outside a browser context');
  }

  if (!proofPayload || (!proofPayload.txHash && !proofPayload.intentHash)) {
    throw new XlmCheckoutError('X402_PROOF_INCOMPLETE', 'x402 settlement did not return txHash or intentHash');
  }
  const encodedCredential = encodeBase64UrlJson({
    ...proofPayload,
    challengeToken: proofPayload.challengeToken || challengeToken,
  });
  const headers = new Headers(fetchInit?.headers || {});
  if (headerFormat === 'mpp') {
    headers.set('Authorization', `Payment ${encodedCredential}`);
  } else {
    headers.set('PAYMENT-SIGNATURE', encodedCredential);
  }
  const retryRes = await fetchImpl(url, { ...fetchInit, headers });
  if (retryRes && retryRes.status >= 200 && retryRes.status < 300) {
    let bodyText = '';
    try {
      if (typeof retryRes.clone === 'function') {
        bodyText = await retryRes.clone().text();
      }
    } catch {}
    let expectedOrigin = '';
    try {
      const baseOrigin = typeof window !== 'undefined' && window.location?.origin ? window.location.origin : undefined;
      expectedOrigin = new URL(url, baseOrigin).origin;
    } catch {}
    const paymentResponseHeader = retryRes.headers?.get?.('PAYMENT-RESPONSE')
      || retryRes.headers?.get?.('Payment-Receipt')
      || null;
    const isDevAirlock = airlockUrl !== DEFAULT_PAY_AIRLOCK_URL;
    const fulfillmentClaimUrl = expectedOrigin
      ? extractFulfillmentClaimUrl(bodyText, expectedOrigin, {
          allowLocalhost: Boolean(allowLocalhost || isDevAirlock),
          paymentResponseHeader,
        })
      : null;
    const orderStatusUrl = expectedOrigin
      ? extractOrderStatusUrl(bodyText, expectedOrigin, {
          allowLocalhost: Boolean(allowLocalhost || isDevAirlock),
          paymentResponseHeader,
        })
      : null;
    if (fulfillmentClaimUrl) {
      Object.defineProperty(retryRes, 'fulfillmentClaimUrl', {
        value: fulfillmentClaimUrl,
        enumerable: true,
        configurable: true,
      });
      if (typeof onFulfillmentClaimUrl === 'function') {
        const orderId = String(accept?.extra?.orderId || accept?.orderId || challenge?.orderId || '').trim();
        await onFulfillmentClaimUrl({
          fulfillmentClaimUrl,
          orderId,
          txHash: proofPayload.txHash || '',
          intentHash: proofPayload.intentHash || '',
          merchantOrigin: expectedOrigin,
        });
      }
    }
    if (orderStatusUrl) {
      Object.defineProperty(retryRes, 'orderStatusUrl', {
        value: orderStatusUrl,
        enumerable: true,
        configurable: true,
      });
      if (typeof onOrderStatusUrl === 'function') {
        const orderId = String(accept?.extra?.orderId || accept?.orderId || challenge?.orderId || '').trim();
        await onOrderStatusUrl({
          orderStatusUrl,
          orderId,
          txHash: proofPayload.txHash || '',
          intentHash: proofPayload.intentHash || '',
          merchantOrigin: expectedOrigin,
        });
      }
    }
  }
  return retryRes;
}

/**
 * Open `https://xlm.domains/host` Canister Refuel & Yield Endowment sheet as a centered
 * desktop popup (or top-level redirect fallback on mobile/popup-blocked), listening strictly
 * for verified `xlm-refuel-complete` postMessage events from `hostUrl`'s origin with matching `state`.
 */
export function openXlmRefuelSheet(opts = {}) {
  if (typeof window === 'undefined' || !window.location) {
    throw new XlmCheckoutError('BROWSER_REQUIRED', 'openXlmRefuelSheet must run in a browser context');
  }
  const target = String(opts?.target || opts?.domain || opts?.canisterId || '').trim();
  if (!target) {
    throw new XlmCheckoutError('INVALID_REFUEL_TARGET', 'target (.xlm domain or canister ID) is required');
  }
  const rawMode = String(opts?.mode || 'cycles').trim().toLowerCase();
  const sheetMode = rawMode === 'endow' || rawMode === 'endowment' ? 'endowment' : 'cycles';
  const hostModeParam = sheetMode === 'endowment' ? 'endow' : 'boost';
  const hostUrlRaw = String(opts?.hostUrl || DEFAULT_HOST_URL).trim();
  const isDevHost = hostUrlRaw !== DEFAULT_HOST_URL;
  const parsedHost = parseCanonicalPayUrl(hostUrlRaw, {
    allowLocalhost: Boolean(opts?.allowLocalhost) || isDevHost,
    allowQuery: false,
  });

  let cleanState = String(opts?.state || '').trim();
  if (!cleanState || cleanState.length < 16) {
    const stateBytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(stateBytes);
    cleanState = Array.from(stateBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  const returnOrigin = String(opts?.returnOrigin || window.location.origin).trim();
  const query = new URLSearchParams({
    refuel: target,
    mode: hostModeParam,
    sheet: '1',
  });
  if (opts?.canisterId && opts?.target && opts.canisterId !== opts.target) {
    query.set('canister', String(opts.canisterId).trim());
  }
  if (opts?.fiat) {
    query.set('fiat', 'cycles');
  }
  if (opts?.amountUsd && Number(opts.amountUsd) > 0) {
    query.set('usd', String(opts.amountUsd));
  }
  if (opts?.cyclesTC && Number(opts.cyclesTC) > 0) {
    query.set('tc', String(opts.cyclesTC));
  }
  const frag = new URLSearchParams({
    state: cleanState,
    return_origin: returnOrigin,
    mode: sheetMode,
  });
  const url = `${parsedHost.normalized}?${query.toString()}#${frag.toString()}`;
  const timeoutMs = Math.max(30_000, Number(opts?.timeoutMs) || 30 * 60 * 1000);

  if (isMobileViewportOrUa()) {
    window.location.assign(url);
    return { mode: 'redirect', url, close() {}, promise: Promise.resolve({ mode: 'redirect', url }) };
  }

  const width = 500;
  const height = 780;
  const dualLeft = window.screenLeft !== undefined ? window.screenLeft : (window.screenX || 0);
  const dualTop = window.screenTop !== undefined ? window.screenTop : (window.screenY || 0);
  const vw = window.innerWidth || document.documentElement?.clientWidth || screen.width || 1280;
  const vh = window.innerHeight || document.documentElement?.clientHeight || screen.height || 800;
  const left = Math.max(0, Math.round(dualLeft + (vw - width) / 2));
  const top = Math.max(0, Math.round(dualTop + (vh - height) / 2));
  const features = `popup=yes,width=${width},height=${height},left=${left},top=${top},menubar=no,toolbar=no,location=yes,status=no,resizable=yes,scrollbars=yes`;

  let popup = null;
  try {
    popup = window.open(url, REFUEL_SHEET_WINDOW_NAME, features);
  } catch {
    popup = null;
  }
  if (!popup) {
    window.location.assign(url);
    return { mode: 'redirect', url, close() {}, promise: Promise.resolve({ mode: 'redirect', url }) };
  }
  try { popup.focus?.(); } catch {}

  let timer = null;
  let closePoll = null;
  let msgHandler = null;
  let settled = false;
  const cleanup = () => {
    if (timer) { clearTimeout(timer); timer = null; }
    if (closePoll) { clearInterval(closePoll); closePoll = null; }
    if (msgHandler) { window.removeEventListener('message', msgHandler); msgHandler = null; }
  };

  let finishRef = null;
  const promise = new Promise((resolve) => {
    const finish = (res) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(res);
    };
    finishRef = finish;

    msgHandler = (ev) => {
      if (ev.origin !== parsedHost.origin) return;
      const d = ev.data;
      if (!d || typeof d !== 'object' || d.type !== 'xlm-refuel-complete') return;
      if (d.state !== cleanState) return;
      finish({ ok: true, ...d });
    };
    window.addEventListener('message', msgHandler);

    closePoll = setInterval(() => {
      try {
        if (popup.closed) {
          finish({ ok: false, code: 'SHEET_CLOSED', error: 'Refuel window closed', state: cleanState });
        }
      } catch {}
    }, 500);

    timer = setTimeout(() => {
      finish({ ok: false, code: 'SHEET_TIMEOUT', error: 'Refuel window timed out', state: cleanState });
    }, timeoutMs);
  });

  return {
    mode: 'popup',
    url,
    close() {
      if (typeof finishRef === 'function') {
        finishRef({ ok: false, code: 'SHEET_CLOSED', error: 'Refuel window closed', state: cleanState });
      } else {
        cleanup();
      }
      try { popup.close?.(); } catch {}
    },
    promise,
  };
}
