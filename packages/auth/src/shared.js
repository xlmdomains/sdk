/**
 * Zero-dependency Web-Standard helpers, constants, validation, and canonical
 * challenge digest primitives for `@xlmdomains/auth` and `auth.xlm.domains`.
 */

export const REGISTRY_CONTRACT_ID = 'CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U';
export const AGENT_FACTORY_CONTRACT_ID = 'CCQHR2UUZJIKGNNMKZZIE4ZUO257WPXUUB6GG3V45FKDXEVMNMDSOLPE';
export const XLD_ISSUER = 'GBE6IZPK5MPLVPMD3NZ2YW5BY4GBB5IDYDXTIERGA3A5S2XANCUCTXLD';
export const XLD_SAC_ID = 'CDNDPEI4X6NYKEVAIOH2T3AIVYOWY6LDT7RITBTT3XXTIETTUSATZQ7A';
export const MAINNET_PASSPHRASE = 'Public Global Stellar Network ; September 2015';
export const DEFAULT_AIRLOCK_URL = 'https://auth.xlm.domains';
export const PASSKEY_ORIGIN = 'https://id.xlm.domains';
export const PASSKEY_RP_ID = 'id.xlm.domains';

export const DEFAULT_RPC_URLS = Object.freeze([
  'https://soroban-rpc.mainnet.stellar.gateway.fm',
  'https://rpc.ankr.com/stellar_soroban',
  'https://mainnet.sorobanrpc.com',
  'https://stellar-mainnet-soroban.gateway.tatum.io',
]);

export const AUTH_MODES = Object.freeze([
  'owner',
  'subdomain',
  'any_xlm',
  'any_wallet',
  'minXldShares',
]);

export const MAX_CHALLENGE_TTL_SEC = 300;
export const MIN_CHALLENGE_TTL_SEC = 30;
export const MAX_CLOCK_SKEW_SEC = 30;
export const MAX_RP_HOST_LEN = 55;
export const MAX_AUTH_ORIGIN_ENTRIES = 5;
export const MAX_AUTH_ORIGIN_BYTES = 512;
export const GRACE_PERIOD_SEC = 30 * 86400;
export const SUBDOMAIN_COMMITMENT_TIER = 0xffffffff;
export const DOMAIN_STATUS_ACTIVE = 0;
export const DOMAIN_STATUS_PRODUCTION = 1;
export const DOMAIN_STATUS_LEASED = 2;
export const DOMAIN_STATUS_EXPIRED = 3;
export const DOMAIN_STATUS_LOCKED = 4;

const RFC1035_LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const RP_HOST_RE = /^[a-z0-9.-]{1,55}$/;
const ASCII_HEX_64_RE = /^[0-9a-f]{64}$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const BRAND_NAME_RE = /^[A-Za-z0-9 .,'&\-]{2,32}$/;
const RESERVED_BRAND_SUBSTRINGS = new Set([
  'stripe',
  'paypal',
  'coinbase',
  'venmo',
  'cashapp',
  'applepay',
  'googlepay',
  'mastercard',
  'shopify',
  'binance',
  'kraken',
  'metamask',
  'phantom',
  'lobstr',
  'freighter',
  'varial',
  'trezor',
  'soroban',
  'sodax',
  'xlmdomains',
  'helpdesk',
]);
const RESERVED_BRAND_WORDS = new Set([
  'square',
  'visa',
  'amex',
  'ledger',
  'stellar',
  'official',
  'verified',
  'support',
  'admin',
  'security',
  'irs',
  'fdic',
  'sec',
  'treasury',
]);

export const BRAND_ACCENT_PALETTE = Object.freeze({
  sky: Object.freeze({ r: 56, g: 189, b: 248 }),
  honey: Object.freeze({ r: 217, g: 119, b: 6 }),
  amber: Object.freeze({ r: 245, g: 158, b: 11 }),
  emerald: Object.freeze({ r: 16, g: 185, b: 129 }),
  teal: Object.freeze({ r: 20, g: 184, b: 166 }),
  cyan: Object.freeze({ r: 6, g: 182, b: 212 }),
  indigo: Object.freeze({ r: 99, g: 102, b: 241 }),
  violet: Object.freeze({ r: 139, g: 92, b: 246 }),
  rose: Object.freeze({ r: 244, g: 63, b: 94 }),
  crimson: Object.freeze({ r: 220, g: 38, b: 38 }),
  coral: Object.freeze({ r: 249, g: 115, b: 22 }),
  lime: Object.freeze({ r: 132, g: 204, b: 22 }),
  forest: Object.freeze({ r: 21, g: 128, b: 61 }),
  slate: Object.freeze({ r: 100, g: 116, b: 139 }),
  gold: Object.freeze({ r: 234, g: 179, b: 8 }),
  magenta: Object.freeze({ r: 217, g: 70, b: 239 }),
});

const textEncoder = new TextEncoder();

/** Structured error thrown or returned by `@xlmdomains/auth`. */
export class XlmAuthError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = undefined) {
    super(message);
    this.name = 'XlmAuthError';
    this.code = code;
    if (details) this.details = details;
  }
}

/**
 * Encode a byte array to lowercase hex.
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Decode a hex string into a Uint8Array.
 * @param {string} hex
 * @returns {Uint8Array}
 */
export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new XlmAuthError('INVALID_HEX', 'Expected an even-length hexadecimal string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Concatenate multiple Uint8Arrays without Node Buffer.
 * @param {...Uint8Array} arrays
 * @returns {Uint8Array}
 */
export function concatBytes(...arrays) {
  let total = 0;
  for (const arr of arrays) total += arr.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const arr of arrays) {
    out.set(arr, offset);
    offset += arr.length;
  }
  return out;
}

/**
 * Base64url encode a Uint8Array (no padding).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function base64UrlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Base64url decode into a Uint8Array.
 * @param {string} str
 * @returns {Uint8Array}
 */
export function base64UrlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str) || str.length % 4 === 1) {
    throw new XlmAuthError('INVALID_BASE64URL', 'Malformed base64url string');
  }
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  let bin;
  try {
    bin = atob(padded);
  } catch {
    throw new XlmAuthError('INVALID_BASE64URL', 'Malformed base64url string');
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/**
 * Constant-time equality comparison for strings or byte arrays.
 * @param {string | Uint8Array} a
 * @param {string | Uint8Array} b
 * @returns {boolean}
 */
export function constantTimeEqual(a, b) {
  const bytesA = typeof a === 'string' ? textEncoder.encode(a) : a;
  const bytesB = typeof b === 'string' ? textEncoder.encode(b) : b;
  if (!(bytesA instanceof Uint8Array) || !(bytesB instanceof Uint8Array)) return false;
  if (bytesA.length !== bytesB.length) return false;
  let diff = 0;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i] ^ bytesB[i];
  }
  return diff === 0;
}

/**
 * Compute SHA-256 digest via WebCrypto (`crypto.subtle`).
 * @param {Uint8Array} bytes
 * @returns {Promise<Uint8Array>}
 */
export async function sha256Bytes(bytes) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

/**
 * Compute lowercase 64-char hex SHA-256 digest via WebCrypto.
 * @param {Uint8Array | string} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? textEncoder.encode(input) : input;
  return bytesToHex(await sha256Bytes(bytes));
}

/**
 * Compute Soroban Registry node hash for root `.xlm` or `sub.parent.xlm`.
 * Parity with `contracts/registry/src/lib.rs` `compute_node` + `set_subdomain`.
 * @param {string} domain
 * @param {string} [tld='xlm']
 * @returns {Promise<Uint8Array>}
 */
export async function computeNodeAsync(domain, tld = 'xlm') {
  const parsed = normalizeDomainInput(domain, tld);
  let node = await sha256Bytes(textEncoder.encode(parsed.rootDomain));
  if (parsed.subLabel) {
    node = await sha256Bytes(concatBytes(node, textEncoder.encode(parsed.subLabel)));
  }
  return node;
}

/**
 * Validate and normalize an `.xlm` domain or 1-level subdomain (`sub.parent.xlm`).
 * @param {string} raw
 * @param {string} [tld='xlm']
 * @returns {{ fullDomain: string, rootDomain: string, rootLabel: string, subLabel: string | null, isRoot: boolean, isSubdomain: boolean, labels: string[] }}
 */
export function normalizeDomainInput(raw, tld = 'xlm') {
  const cleanTld = String(tld || 'xlm').trim().toLowerCase();
  if (!RFC1035_LABEL_RE.test(cleanTld)) {
    throw new XlmAuthError('INVALID_DOMAIN', `Invalid TLD: ${String(tld)}`);
  }
  if (typeof raw !== 'string') {
    throw new XlmAuthError('INVALID_DOMAIN', 'Domain must be a string');
  }
  let clean = raw.trim().toLowerCase();
  if (!clean || clean.endsWith('.')) {
    throw new XlmAuthError('INVALID_DOMAIN', 'Domain cannot be empty or end with a trailing dot');
  }
  const suffix = `.${cleanTld}`;
  if (clean.endsWith(suffix)) {
    clean = clean.slice(0, -suffix.length);
  }
  const labels = clean.split('.');
  if (labels.length < 1 || labels.length > 2) {
    throw new XlmAuthError(
      'INVALID_DOMAIN',
      'Phase 1 supports root .xlm domains (merchant.xlm) and direct subdomains (ops.merchant.xlm)'
    );
  }
  for (const label of labels) {
    if (!RFC1035_LABEL_RE.test(label)) {
      throw new XlmAuthError('INVALID_DOMAIN', `Invalid RFC-1035 domain label: ${label}`);
    }
  }
  if (labels.length === 1) {
    const rootDomain = `${labels[0]}.${cleanTld}`;
    return {
      fullDomain: rootDomain,
      rootDomain,
      rootLabel: labels[0],
      subLabel: null,
      isRoot: true,
      isSubdomain: false,
      labels,
    };
  }
  const [subLabel, rootLabel] = labels;
  const rootDomain = `${rootLabel}.${cleanTld}`;
  return {
    fullDomain: `${subLabel}.${rootDomain}`,
    rootDomain,
    rootLabel,
    subLabel,
    isRoot: false,
    isSubdomain: true,
    labels,
  };
}

/**
 * Validate raw URL string prior to `new URL(...)` parsing to block traversal,
 * wildcards, backslashes, control characters, and encoded dot/slash tricks.
 * @param {string} raw
 * @param {string} codePrefix
 */
function assertRawUrlSafe(raw, codePrefix) {
  if (typeof raw !== 'string') {
    throw new XlmAuthError(codePrefix, 'URL must be a string');
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_AUTH_ORIGIN_BYTES) {
    throw new XlmAuthError(codePrefix, 'URL is empty or exceeds maximum length (512 bytes)');
  }
  if (/[\x00-\x20\x7f*\\#@]/.test(trimmed)) {
    throw new XlmAuthError(codePrefix, 'URL contains forbidden characters (whitespace, wildcard, backslash, fragment, or userinfo)');
  }
  const lower = trimmed.toLowerCase();
  if (lower.includes('..') || lower.includes('%2e') || lower.includes('%2f') || lower.includes('%5c')) {
    throw new XlmAuthError(codePrefix, 'URL contains forbidden path traversal or encoded slash sequence');
  }
  return trimmed;
}

/**
 * Parse and validate an individual canonical HTTPS URL (origin or path-pinned callback URL).
 * @param {string} rawUrl
 * @param {{ allowLocalhost?: boolean, allowQuery?: boolean }} [opts]
 */
export function parseCanonicalAuthUrl(rawUrl, { allowLocalhost = false, allowQuery = false } = {}) {
  const trimmed = assertRawUrlSafe(rawUrl, 'INVALID_URL');
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new XlmAuthError('INVALID_URL', `Malformed URL: ${trimmed}`);
  }

  const hostname = parsed.hostname.toLowerCase();
  const isLocalHost =
    hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1';
  if (parsed.protocol === 'https:') {
    if (!allowLocalhost && (isLocalHost || IPV4_RE.test(hostname) || hostname.startsWith('['))) {
      throw new XlmAuthError(
        'INVALID_URL',
        'Localhost and raw IP addresses are not allowed in production auth URLs'
      );
    }
  } else if (allowLocalhost && parsed.protocol === 'http:' && isLocalHost) {
    // Permitted strictly in local dev CLI mode (`npx --no-install xlm-auth dev`)
  } else {
    throw new XlmAuthError('INVALID_URL', 'Auth URLs must use https:// on mainnet');
  }

  if (parsed.username || parsed.password || parsed.hash) {
    throw new XlmAuthError('INVALID_URL', 'Auth URLs cannot contain userinfo or fragments');
  }
  if (!allowQuery && parsed.search) {
    throw new XlmAuthError('INVALID_URL', 'Auth URLs cannot contain query parameters');
  }
  if (!hostname || hostname.endsWith('.') || hostname.includes('..')) {
    throw new XlmAuthError('INVALID_URL', 'Invalid hostname in auth URL');
  }
  if (!isLocalHost && (IPV4_RE.test(hostname) || hostname.startsWith('['))) {
    throw new XlmAuthError('INVALID_URL', 'IP literals are not allowed in auth URLs');
  }
  if (parsed.pathname.includes('//')) {
    throw new XlmAuthError('INVALID_URL', 'Double slashes are forbidden in auth URL pathnames');
  }

  const normalizedOrigin = parsed.origin.toLowerCase();
  return {
    url: parsed,
    origin: normalizedOrigin,
    hostname,
    pathname: parsed.pathname || '/',
    search: parsed.search || '',
    normalized: `${normalizedOrigin}${parsed.pathname}${parsed.search}`,
    pathPinned: parsed.pathname !== '/',
    isPunycode: hostname.includes('xn--'),
  };
}

/**
 * Parse comma-separated `records["auth_origin"]` from the Soroban Registry.
 * @param {string} rawCsv
 * @param {{ allowLocalhost?: boolean }} [opts]
 */
export function parseAndValidateAuthOrigins(rawCsv, { allowLocalhost = false } = {}) {
  if (typeof rawCsv !== 'string' || !rawCsv.trim()) {
    return [];
  }
  const utf8Bytes = textEncoder.encode(rawCsv);
  if (utf8Bytes.length > MAX_AUTH_ORIGIN_BYTES) {
    throw new XlmAuthError(
      'INVALID_AUTH_ORIGIN_RECORD',
      `On-chain auth_origin record exceeds ${MAX_AUTH_ORIGIN_BYTES} bytes`
    );
  }
  const parts = rawCsv.split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length > MAX_AUTH_ORIGIN_ENTRIES) {
    throw new XlmAuthError(
      'INVALID_AUTH_ORIGIN_RECORD',
      `On-chain auth_origin record exceeds maximum of ${MAX_AUTH_ORIGIN_ENTRIES} entries`
    );
  }
  return parts.map((entry) => parseCanonicalAuthUrl(entry, { allowLocalhost, allowQuery: false }));
}

/**
 * Strictly validate an incoming `redirect_uri` against on-chain `records["auth_origin"]`.
 * Fail-closed: rejects if `auth_origin` is missing, malformed, or does not match.
 * @param {string} redirectUri
 * @param {string} rawAuthOriginCsv
 * @param {{ allowLocalhost?: boolean }} [opts]
 */
export function matchRedirectUriAgainstAuthOrigin(redirectUri, rawAuthOriginCsv, { allowLocalhost = false } = {}) {
  let allowedEntries;
  try {
    allowedEntries = parseAndValidateAuthOrigins(rawAuthOriginCsv, { allowLocalhost });
  } catch (err) {
    return {
      ok: false,
      code: err.code || 'INVALID_AUTH_ORIGIN_RECORD',
      reason: err.message,
    };
  }
  if (allowedEntries.length === 0) {
    return {
      ok: false,
      code: 'ORIGIN_NOT_ANCHORED',
      reason: 'Domain has no on-chain auth_origin record configured',
    };
  }
  let target;
  try {
    target = parseCanonicalAuthUrl(redirectUri, { allowLocalhost, allowQuery: true });
  } catch (err) {
    return {
      ok: false,
      code: err.code || 'INVALID_REDIRECT_URI',
      reason: err.message,
    };
  }

  for (const allowed of allowedEntries) {
    if (allowed.pathPinned) {
      if (
        target.origin === allowed.origin
        && target.pathname === allowed.pathname
        && target.search === ''
      ) {
        return {
          ok: true,
          normalizedRedirectUri: target.normalized,
          origin: target.origin,
          hostname: target.hostname,
          isPunycode: target.isPunycode,
          pathPinned: true,
          warning: null,
        };
      }
    } else if (target.origin === allowed.origin) {
      return {
        ok: true,
        normalizedRedirectUri: target.normalized,
        origin: target.origin,
        hostname: target.hostname,
        isPunycode: target.isPunycode,
        pathPinned: false,
        warning: 'Origin-only auth_origin matched; path-pinned callback URL recommended per RFC 9700',
      };
    }
  }

  return {
    ok: false,
    code: 'ORIGIN_MISMATCH',
    reason: `Redirect URI origin ${target.origin} is not authorized by on-chain auth_origin`,
  };
}

/**
 * Validate auth mode enum.
 * @param {string} mode
 * @returns {'owner' | 'subdomain' | 'any_xlm' | 'any_wallet' | 'minXldShares'}
 */
export function assertValidAuthMode(mode) {
  if (!AUTH_MODES.includes(mode)) {
    throw new XlmAuthError('INVALID_MODE', `Unsupported auth mode '${String(mode)}'. Expected one of: ${AUTH_MODES.join(', ')}`);
  }
  return /** @type {any} */ (mode);
}

/**
 * Build the 1-op Stellar ManageData key (`xlm-auth:<rpHost>`).
 * Never truncates `<rpHost>`; fails closed if host exceeds 55 bytes or contains invalid chars.
 * @param {string} expectedOrigin
 * @returns {string}
 */
export function buildManageDataOpName(expectedOrigin) {
  let parsed;
  try {
    parsed = new URL(expectedOrigin);
  } catch {
    throw new XlmAuthError('INVALID_ORIGIN', 'expectedOrigin must be a valid URL');
  }
  const host = parsed.hostname.toLowerCase();
  if (!RP_HOST_RE.test(host)) {
    throw new XlmAuthError(
      'INVALID_ORIGIN_HOST',
      `Relying party hostname '${host}' must match ^[a-z0-9.-]{1,55}$ (64-byte Stellar ManageData limit without truncation)`
    );
  }
  const opName = `xlm-auth:${host}`;
  if (opName.startsWith('xlm.domains:') || textEncoder.encode(opName).length > 64) {
    throw new XlmAuthError('INVALID_OP_NAME', 'Derived ManageData operation name violates protocol domain separation');
  }
  return opName;
}

/**
 * Encode a length-prefixed UTF-8 string (`u32be(len) || utf8(str)`).
 * @param {string} str
 * @returns {Uint8Array}
 */
function encodeLpUtf8(str) {
  const utf8 = textEncoder.encode(String(str ?? ''));
  const out = new Uint8Array(4 + utf8.length);
  const view = new DataView(out.buffer);
  view.setUint32(0, utf8.length, false);
  out.set(utf8, 4);
  return out;
}

/**
 * Encode an unsigned 64-bit integer big-endian.
 * @param {number | bigint} value
 * @returns {Uint8Array}
 */
function encodeU64Be(value) {
  const bi = BigInt(value);
  if (bi < 0n) throw new XlmAuthError('INVALID_TIMESTAMP', 'Timestamp must be non-negative');
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, bi, false);
  return out;
}

/**
 * Build the canonical binary SHA-256 preimage binding all auth parameters without delimiter collision.
 * @param {{
 *   networkPassphrase?: string,
 *   mode: string,
 *   clientDomain: string,
 *   expectedOrigin: string,
 *   expectedRedirectUri: string,
 *   subjectDomain: string,
 *   signerG: string,
 *   nonce: string,
 *   stateHashHex: string,
 *   issuedAt: number | bigint,
 *   expiresAt: number | bigint,
 * }} params
 * @returns {Uint8Array}
 */
export function encodeLengthPrefixedPreimage(params) {
  const {
    networkPassphrase = MAINNET_PASSPHRASE,
    mode,
    clientDomain,
    expectedOrigin,
    expectedRedirectUri,
    subjectDomain = '',
    signerG,
    nonce,
    stateHashHex,
    issuedAt,
    expiresAt,
  } = params;

  assertValidAuthMode(mode);
  if (!ASCII_HEX_64_RE.test(String(stateHashHex || ''))) {
    throw new XlmAuthError('INVALID_STATE_HASH', 'stateHashHex must be a 64-char lowercase hex SHA-256 digest');
  }

  return concatBytes(
    textEncoder.encode('xlm-auth-v1\0'),
    encodeLpUtf8(networkPassphrase),
    encodeLpUtf8(mode),
    encodeLpUtf8(String(clientDomain || '').toLowerCase()),
    encodeLpUtf8(String(expectedOrigin || '').toLowerCase()),
    encodeLpUtf8(String(expectedRedirectUri || '')),
    encodeLpUtf8(String(subjectDomain || '').toLowerCase()),
    encodeLpUtf8(signerG),
    encodeLpUtf8(nonce),
    encodeLpUtf8(stateHashHex),
    encodeU64Be(issuedAt),
    encodeU64Be(expiresAt)
  );
}

/**
 * Compute 64-char lowercase ASCII hex SHA-256 commitment placed in ManageData.value.
 * @param {Parameters<typeof encodeLengthPrefixedPreimage>[0]} params
 * @returns {Promise<string>}
 */
export async function computeCanonicalChallengeDigest(params) {
  const preimage = encodeLengthPrefixedPreimage(params);
  return sha256Hex(preimage);
}

function foldBrandToken(value) {
  return String(value || '')
    .normalize('NFKC')
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/3/g, 'e')
    .replace(/5/g, 's')
    .replace(/[^a-z0-9]/g, '');
}

/**
 * Normalize & validate an optional merchant display name for `pay_config`,
 * blocking non-ASCII homoglyphs, punctuation badges, and reserved brand names.
 * @param {string} raw
 * @returns {string}
 */
export function sanitizeBrandName(raw) {
  if (typeof raw !== 'string') return '';
  const collapsed = raw.trim().replace(/\s+/g, ' ');
  if (!collapsed || !BRAND_NAME_RE.test(collapsed)) return '';
  const folded = foldBrandToken(collapsed);
  if (!folded) return '';
  for (const banned of RESERVED_BRAND_SUBSTRINGS) {
    if (folded.includes(banned)) return '';
  }
  if (RESERVED_BRAND_WORDS.has(folded)) return '';
  const words = collapsed.split(/\s+/);
  for (const w of words) {
    const fw = foldBrandToken(w);
    if (fw && RESERVED_BRAND_WORDS.has(fw)) return '';
  }
  return collapsed;
}

/**
 * Resolve an accent palette key (`sky`, `honey`, ...) or snap `#RRGGBB` to the nearest
 * static WCAG 2.1 AA palette token so Airlock `style-src 'self'` CSP is never violated.
 * @param {string} raw
 * @returns {string}
 */
export function normalizeAccentToken(raw) {
  if (typeof raw !== 'string') return 'sky';
  const clean = raw.trim().toLowerCase();
  if (Object.prototype.hasOwnProperty.call(BRAND_ACCENT_PALETTE, clean)) {
    return clean;
  }
  const hexMatch = clean.match(/^#?([0-9a-f]{6})$/i);
  if (!hexMatch) return 'sky';
  const hex = hexMatch[1];
  const r = parseInt(hex.slice(0, 2), 16);
  const g = parseInt(hex.slice(2, 4), 16);
  const b = parseInt(hex.slice(4, 6), 16);
  let bestKey = 'sky';
  let bestDist = Infinity;
  for (const [key, rgb] of Object.entries(BRAND_ACCENT_PALETTE)) {
    const dist = (r - rgb.r) ** 2 + (g - rgb.g) ** 2 + (b - rgb.b) ** 2;
    if (dist < bestDist) {
      bestDist = dist;
      bestKey = key;
    }
  }
  return bestKey;
}

/**
 * Safely parse on-chain `records.pay_config` JSON into sanitized Airlock brand theming.
 * @param {string} rawPayConfig
 * @returns {{ brandName: string, accentToken: string, theme: 'auto' | 'light' | 'dark' }}
 */
export function decodeMerchantBrandConfig(rawPayConfig) {
  const fallback = { brandName: '', accentToken: 'sky', theme: 'auto' };
  if (typeof rawPayConfig !== 'string' || !rawPayConfig.trim()) return fallback;
  try {
    const parsed = JSON.parse(rawPayConfig);
    if (!parsed || typeof parsed !== 'object') return fallback;
    const rawName = parsed?.n ?? parsed?.brandName ?? '';
    const rawColor = parsed?.c ?? parsed?.accentColor ?? parsed?.accentToken ?? 'sky';
    const rawTheme = String(parsed?.t || parsed?.theme || 'auto').trim().toLowerCase();
    return {
      brandName: sanitizeBrandName(String(rawName || '')),
      accentToken: normalizeAccentToken(String(rawColor || 'sky')),
      theme: rawTheme === 'light' || rawTheme === 'dark' ? rawTheme : 'auto',
    };
  } catch {
    return fallback;
  }
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map(Array.from(BASE58_ALPHABET).map((ch, idx) => [ch, idx]));

/**
 * Pure-JS Base58 decoder (no Node Buffer or external dependencies).
 * @param {string} str
 * @returns {Uint8Array}
 */
export function decodeBase58(str) {
  if (typeof str !== 'string' || !str.length) {
    throw new XlmAuthError('INVALID_BASE58', 'Expected a non-empty Base58 string');
  }
  const bytes = [0];
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    const val = BASE58_MAP.get(ch);
    if (val === undefined) {
      throw new XlmAuthError('INVALID_BASE58', `Invalid Base58 character '${ch}'`);
    }
    let carry = val;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  let leadingZeros = 0;
  while (leadingZeros < str.length && str[leadingZeros] === '1') {
    leadingZeros++;
  }
  const out = new Uint8Array(leadingZeros + bytes.length - (bytes.length === 1 && bytes[0] === 0 && leadingZeros > 0 ? 1 : 0));
  let idx = leadingZeros;
  const start = bytes.length === 1 && bytes[0] === 0 && leadingZeros > 0 ? -1 : bytes.length - 1;
  for (let j = start; j >= 0; j--) {
    out[idx++] = bytes[j];
  }
  return out;
}

/**
 * Encode bytes into Base58 (RFC Bitcoin/Solana alphabet).
 * @param {Uint8Array} source
 * @returns {string}
 */
export function encodeBase58(source) {
  if (!(source instanceof Uint8Array)) {
    throw new XlmAuthError('INVALID_BASE58', 'Expected a Uint8Array to Base58-encode');
  }
  if (source.length === 0) return '';
  const digits = [0];
  for (let i = 0; i < source.length; i++) {
    let carry = source[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let out = '';
  for (let i = 0; i < source.length && source[i] === 0; i++) out += '1';
  for (let i = digits.length - 1; i >= 0; i--) out += BASE58_ALPHABET[digits[i]];
  return out;
}

/**
 * Build canonical SIWE (EVM) / SIWS (Solana) challenge message for `mode: 'any_wallet'`.
 * Binds expectedOrigin, expectedRedirectUri, clientDomain, nonce, stateHashHex, and time window.
 * @param {{
 *   chain: 'evm' | 'solana',
 *   address: string,
 *   clientDomain: string,
 *   expectedOrigin: string,
 *   expectedRedirectUri: string,
 *   nonce: string,
 *   stateHashHex: string,
 *   issuedAt: number | bigint,
 *   expiresAt: number | bigint,
 * }} params
 * @returns {string}
 */
export function buildMultichainAuthMessage({
  chain,
  address,
  clientDomain,
  expectedOrigin,
  expectedRedirectUri,
  nonce,
  stateHashHex,
  issuedAt,
  expiresAt,
}) {
  const normChain = String(chain || '').trim().toLowerCase();
  if (normChain !== 'evm' && normChain !== 'solana') {
    throw new XlmAuthError('UNSUPPORTED_CHAIN', `Unsupported multichain auth chain '${chain}'`);
  }
  const cleanAddr = normChain === 'evm' ? String(address || '').trim().toLowerCase() : String(address || '').trim();
  if (!cleanAddr) {
    throw new XlmAuthError('INVALID_SIGNER', 'Wallet address is required');
  }
  const normClient = normalizeDomainInput(clientDomain);
  if (!normClient.isRoot) {
    throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'clientDomain must be a root .xlm domain');
  }
  if (!ASCII_HEX_64_RE.test(String(stateHashHex || ''))) {
    throw new XlmAuthError('INVALID_STATE_HASH', 'stateHashHex must be a 64-char lowercase hex SHA-256 digest');
  }
  const iatNum = Number(issuedAt);
  const expNum = Number(expiresAt);
  if (!Number.isSafeInteger(iatNum) || !Number.isSafeInteger(expNum) || expNum <= iatNum) {
    throw new XlmAuthError('INVALID_TIMEBOUNDS', 'issuedAt and expiresAt must form a valid finite window');
  }
  const chainLabel = normChain === 'evm' ? 'Ethereum' : 'Solana';
  return [
    `${String(expectedOrigin || '').toLowerCase()} wants you to sign in with your ${chainLabel} account:`,
    cleanAddr,
    '',
    `Sign in via auth.xlm.domains (${normClient.rootDomain})`,
    `Client Domain: ${normClient.rootDomain}`,
    `Redirect URI: ${String(expectedRedirectUri || '')}`,
    `Nonce: ${String(nonce || '')}`,
    `State Hash: ${String(stateHashHex)}`,
    `Issued At: ${iatNum}`,
    `Expires At: ${expNum}`,
  ].join('\n');
}

/**
 * Build canonical Phase 2 SEP-0045 Soroban Smart Account (`C...`) challenge message.
 * Its SHA-256 digest is verified by `__check_auth(signature_payload, signature, auth_contexts)`.
 */
export function buildSmartAccountAuthMessage({
  smartAccountAddress,
  clientDomain,
  expectedOrigin,
  expectedRedirectUri,
  nonce,
  stateHashHex,
  issuedAt,
  expiresAt,
  networkPassphrase = MAINNET_PASSPHRASE,
  mode = 'any_wallet',
  subjectDomain = '',
}) {
  const cleanAddr = String(smartAccountAddress || '').trim();
  if (!/^C[A-Z2-7]{55}$/.test(cleanAddr)) {
    throw new XlmAuthError('INVALID_SIGNER', 'smartAccountAddress must be a valid Soroban C... contract address');
  }
  const normClient = normalizeDomainInput(clientDomain);
  if (!normClient.isRoot) {
    throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'clientDomain must be a root .xlm domain');
  }
  if (!ASCII_HEX_64_RE.test(String(stateHashHex || ''))) {
    throw new XlmAuthError('INVALID_STATE_HASH', 'stateHashHex must be a 64-char lowercase hex SHA-256 digest');
  }
  const iatNum = Number(issuedAt);
  const expNum = Number(expiresAt);
  if (!Number.isSafeInteger(iatNum) || !Number.isSafeInteger(expNum) || expNum <= iatNum) {
    throw new XlmAuthError('INVALID_TIMEBOUNDS', 'issuedAt and expiresAt must form a valid finite window');
  }
  const cleanMode = assertValidAuthMode(mode);
  const cleanNetwork = String(networkPassphrase || MAINNET_PASSPHRASE).trim() || MAINNET_PASSPHRASE;
  const normSubject = subjectDomain && String(subjectDomain).trim()
    ? normalizeDomainInput(subjectDomain).fullDomain
    : 'none';
  return [
    `${String(expectedOrigin || '').toLowerCase()} wants you to sign in with your Stellar Smart Account:`,
    cleanAddr,
    '',
    `Sign in via auth.xlm.domains (${normClient.rootDomain}) [SEP-0045]`,
    `Client Domain: ${normClient.rootDomain}`,
    `Redirect URI: ${String(expectedRedirectUri || '')}`,
    `Network: ${cleanNetwork}`,
    `Mode: ${cleanMode}`,
    `Subject Domain: ${normSubject}`,
    `Nonce: ${String(nonce || '')}`,
    `State Hash: ${String(stateHashHex)}`,
    `Issued At: ${iatNum}`,
    `Expires At: ${expNum}`,
  ].join('\n');
}

export { ASCII_HEX_64_RE, RFC1035_LABEL_RE };
