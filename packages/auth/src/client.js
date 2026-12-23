/**
 * Zero-dependency browser client for Sign in with .xlm (`https://auth.xlm.domains`).
 * Runs with 0 bytes of Stellar Wallets Kit or WalletConnect SDK on merchant pages.
 */
import {
  DEFAULT_AIRLOCK_URL,
  AUTH_MODES,
  XlmAuthError,
  assertValidAuthMode,
  normalizeDomainInput,
  parseCanonicalAuthUrl,
} from './shared.js';

export { DEFAULT_AIRLOCK_URL, AUTH_MODES, XlmAuthError };

/**
 * Build the `https://auth.xlm.domains/#...` redirect URL with outbound parameters
 * placed strictly in the URL fragment so nonces and states stay out of server logs.
 * @param {{
 *   clientDomain: string,
 *   mode?: 'owner' | 'subdomain' | 'any_xlm' | 'any_wallet' | 'minXldShares',
 *   redirectUri: string,
 *   nonce: string,
 *   state: string,
 *   loginHint?: string,
 *   minXldShares?: string | number | bigint,
 *   airlockUrl?: string,
 *   allowLocalhost?: boolean,
 * }} opts
 * @returns {string}
 */
export function buildXlmSignInUrl(opts) {
  const {
    clientDomain,
    mode = 'owner',
    redirectUri,
    nonce,
    state,
    loginHint = '',
    minXldShares = '',
    airlockUrl = DEFAULT_AIRLOCK_URL,
    allowLocalhost = false,
  } = opts || {};

  assertValidAuthMode(mode);
  const normClient = normalizeDomainInput(clientDomain);
  if (!normClient.isRoot) {
    throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'clientDomain must be a root .xlm domain (e.g. merchant.xlm)');
  }
  if (typeof nonce !== 'string' || nonce.trim().length < 16) {
    throw new XlmAuthError('INVALID_NONCE', 'nonce must be a CSPRNG string of at least 16 characters');
  }
  if (typeof state !== 'string' || state.trim().length < 16) {
    throw new XlmAuthError('INVALID_STATE', 'state must be a CSPRNG string of at least 16 characters');
  }

  const parsedRedirect = parseCanonicalAuthUrl(redirectUri, { allowLocalhost, allowQuery: false });
  const isDevAirlock = airlockUrl !== DEFAULT_AIRLOCK_URL;
  const parsedAirlock = parseCanonicalAuthUrl(airlockUrl, {
    allowLocalhost: allowLocalhost || isDevAirlock,
    allowQuery: false,
  });

  const params = new URLSearchParams({
    client: normClient.rootDomain,
    mode,
    redirect_uri: parsedRedirect.normalized,
    nonce: nonce.trim(),
    state: state.trim(),
  });
  if (loginHint && typeof loginHint === 'string' && loginHint.trim()) {
    params.set('login_hint', normalizeDomainInput(loginHint).fullDomain);
  }
  if (minXldShares !== '' && minXldShares !== undefined && minXldShares !== null) {
    const raw = String(minXldShares).trim();
    if (!/^\d+$/.test(raw)) {
      throw new XlmAuthError('INVALID_MIN_XLD', 'minXldShares must be an integer stroop string');
    }
    params.set('min_xld', raw);
  }

  return `${parsedAirlock.origin}/#${params.toString()}`;
}

/**
 * Redirect the browser top-level window to the Sign in with .xlm Airlock.
 * @param {Parameters<typeof buildXlmSignInUrl>[0]} opts
 */
export function startXlmSignIn(opts) {
  if (typeof window === 'undefined' || !window.location) {
    throw new XlmAuthError('BROWSER_REQUIRED', 'startXlmSignIn must be called in a browser context');
  }
  const url = buildXlmSignInUrl(opts);
  window.location.assign(url);
  return url;
}

/**
 * Parse the `#fragment` callback payload returned by `auth.xlm.domains` and
 * immediately scrub the fragment via `history.replaceState` before 3rd-party scripts read it.
 * @param {{ scrubHistory?: boolean, hash?: string }} [opts]
 */
export function parseXlmAuthCallback({ scrubHistory = true, hash = undefined } = {}) {
  const rawHash = typeof hash === 'string'
    ? hash
    : (typeof window !== 'undefined' ? window.location.hash : '');
  const cleanHash = rawHash.replace(/^#/, '');

  if (scrubHistory && typeof window !== 'undefined' && window.history?.replaceState && window.location.hash) {
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}`);
  }

  if (!cleanHash) {
    return { ok: false, code: 'MISSING_CALLBACK_PAYLOAD', error: 'No Sign in with .xlm response found in URL fragment' };
  }

  const params = new URLSearchParams(cleanHash);
  const err = params.get('error');
  if (err) {
    return {
      ok: false,
      code: params.get('error_code') || 'AUTH_CANCELLED',
      error: err,
      state: params.get('state') || '',
    };
  }

  const proofType = String(params.get('proof_type') || '').trim().toLowerCase();
  const chain = String(params.get('chain') || '').trim().toLowerCase();
  const chainIdRaw = params.get('chain_id');
  const message = params.get('message') || '';
  const signature = params.get('signature') || '';
  const signatureScValXdr = params.get('signature_scval_xdr') || '';
  const issuedAtRaw = params.get('issued_at');
  const expiresAtRaw = params.get('expires_at');
  const signedXdr = params.get('signed_xdr') || '';
  const state = params.get('state') || '';
  const domain = params.get('domain') || '';
  const address = params.get('address') || '';

  if (proofType === 'sep0045') {
    if (!/^C[A-Z2-7]{55}$/.test(address) || !signatureScValXdr || signatureScValXdr.length > 4096 || !state || !issuedAtRaw || !expiresAtRaw) {
      return {
        ok: false,
        code: 'INCOMPLETE_CALLBACK_PAYLOAD',
        error: 'SEP-0045 callback payload is missing or has invalid address, signature_scval_xdr, timebounds, or state',
      };
    }
    if (!/^[A-Za-z0-9+/=]+$/.test(signatureScValXdr)) {
      return {
        ok: false,
        code: 'INVALID_SIGNATURE',
        error: 'signature_scval_xdr must be valid base64',
      };
    }
    return {
      ok: true,
      proofType: 'sep0045',
      chain: 'stellar_soroban',
      signatureScValXdr,
      issuedAt: Number(issuedAtRaw),
      expiresAt: Number(expiresAtRaw),
      signedXdr: '',
      state,
      domain,
      address,
    };
  }

  if (proofType === 'siwe' || proofType === 'siws') {
    if (!chain || !message || !signature || !state || !address) {
      return {
        ok: false,
        code: 'INCOMPLETE_CALLBACK_PAYLOAD',
        error: 'Multichain callback payload is missing chain, message, signature, state, or address',
      };
    }
    return {
      ok: true,
      proofType,
      chain,
      chainId: chainIdRaw && /^\d+$/.test(chainIdRaw) ? Number(chainIdRaw) : undefined,
      message,
      signature,
      issuedAt: issuedAtRaw ? Number(issuedAtRaw) : undefined,
      expiresAt: expiresAtRaw ? Number(expiresAtRaw) : undefined,
      signedXdr: '',
      state,
      domain,
      address,
    };
  }

  if (!signedXdr || !state || !address) {
    return {
      ok: false,
      code: 'INCOMPLETE_CALLBACK_PAYLOAD',
      error: 'Callback payload is missing signed_xdr, state, or address',
    };
  }

  return {
    ok: true,
    signedXdr,
    state,
    domain,
    address,
  };
}

/**
 * Parse callback fragment, scrub URL history, and POST proof same-origin to backend verifier.
 * @param {{
 *   verifyEndpoint: string,
 *   scrubHistory?: boolean,
 *   fetchImpl?: typeof fetch,
 * }} opts
 */
export async function handleXlmAuthCallback({
  verifyEndpoint,
  scrubHistory = true,
  fetchImpl = globalThis.fetch,
}) {
  if (typeof verifyEndpoint !== 'string' || !verifyEndpoint.trim()) {
    throw new XlmAuthError('INVALID_VERIFY_ENDPOINT', 'verifyEndpoint is required');
  }
  const parsed = parseXlmAuthCallback({ scrubHistory });
  if (!parsed.ok) {
    return parsed;
  }
  const bodyPayload = parsed.proofType === 'sep0045'
    ? {
        proofType: 'sep0045',
        smartAccountAddress: parsed.address,
        signatureScValXdr: parsed.signatureScValXdr,
        issuedAt: parsed.issuedAt,
        expiresAt: parsed.expiresAt,
        state: parsed.state,
        domain: parsed.domain,
        address: parsed.address,
      }
    : parsed.proofType
      ? {
          proofType: parsed.proofType,
          chain: parsed.chain,
          ...(parsed.chainId ? { chainId: parsed.chainId } : {}),
          message: parsed.message,
          signature: parsed.signature,
          issuedAt: parsed.issuedAt,
          expiresAt: parsed.expiresAt,
          state: parsed.state,
          domain: parsed.domain,
          address: parsed.address,
        }
      : {
          signedXdr: parsed.signedXdr,
          state: parsed.state,
          domain: parsed.domain,
          address: parsed.address,
        };
  const res = await fetchImpl(verifyEndpoint, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      'X-XLM-Auth-Client': '1',
    },
    body: JSON.stringify(bodyPayload),
  });

  let body = null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }

  if (!res.ok) {
    return {
      ok: false,
      status: res.status,
      code: body?.code || 'VERIFICATION_FAILED',
      error: body?.error || `Verification failed with HTTP ${res.status}`,
    };
  }
  return body || { ok: true };
}
