/**
 * Zero-dependency Web-Standard helpers, canonical constants, asset tables,
 * destination classification, Zero-PII checks, and HMAC session tokens
 * for `@xlmdomains/checkout` and `pay.xlm.domains`.
 */
import { Account, Address, MuxedAccount, StrKey, xdr } from '@stellar/stellar-sdk/base';

export const REGISTRY_CONTRACT_ID = 'CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U';
export const AGENT_FACTORY_CONTRACT_ID = 'CCQHR2UUZJIKGNNMKZZIE4ZUO257WPXUUB6GG3V45FKDXEVMNMDSOLPE';
export const VAULT_CONTRACT_ID = 'CBMUXOGMG724UVTP54JGR447IDGA47NSRASBXQIWSEFEYB45YC4BIRIT';
export const DEPOSIT_ROUTER_CONTRACT_ID = 'CB4KWCP7NTJ67PDRYHCYVUWWEF4TW5GZVTX4W52YANZLLJSJUZQX3ANT';
export const CROSS_CHAIN_ACTION_ROUTER_ID = 'CDQ2KKN7NYSCAD4GEBRMBASUVEROTO5Y4L5MLCURAOBLCNUW3NYREUVN';

export const USDC_SAC_ID = 'CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75';
export const USDC_ISSUER = 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN';
export const XLM_SAC_ID = 'CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA';
export const EURC_SAC_ID = 'CDTKPWPLOURQA2SGTKTUQOWRCBZEORB4BWBOMJ3D3ZTQQSGE5F6JBQLV';
export const EURC_ISSUER = 'GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2';
export const XLD_SAC_ID = 'CDNDPEI4X6NYKEVAIOH2T3AIVYOWY6LDT7RITBTT3XXTIETTUSATZQ7A';
export const XLD_ISSUER = 'GBE6IZPK5MPLVPMD3NZ2YW5BY4GBB5IDYDXTIERGA3A5S2XANCUCTXLD';

export const MAINNET_PASSPHRASE = 'Public Global Stellar Network ; September 2015';
export const DEFAULT_PAY_AIRLOCK_URL = 'https://pay.xlm.domains';
export const DEFAULT_HOST_URL = 'https://xlm.domains/host';
export const DEFAULT_VAULT_PAY_URL = 'https://xlm.domains/vault-pay';
export const DEFAULT_SODAX_API_URL = 'https://api.sodax.com/v1';
export const DEFAULT_SONIC_RPC_URL = 'https://rpc.soniclabs.com';
export const SONIC_HUB_CHAIN_ID = '146';
export const IC_BLACKHOLE_CANISTER_ID = 'e3mmv-5qaaa-aaaah-aadma-cai';

export const MAX_PAY_ORIGIN_ENTRIES = 5;
export const MAX_PAY_ORIGIN_BYTES = 512;
export const MAX_MEMO_BYTES = 28;
export const X402_MIN_LEDGER_BUFFER = 20;
export const MIN_MERCHANT_XLM_RESERVE_STROOPS = 15_000_000n; // 1.5 XLM per CAP-0073 reserve margin
export const GRACE_PERIOD_SEC = 30 * 86400;

export const DOMAIN_STATUS_ACTIVE = 0;
export const DOMAIN_STATUS_PRODUCTION = 1;
export const DOMAIN_STATUS_LEASED = 2;
export const DOMAIN_STATUS_EXPIRED = 3;
export const DOMAIN_STATUS_LOCKED = 4;

export const DEFAULT_RPC_URLS = Object.freeze([
  'https://soroban-rpc.mainnet.stellar.gateway.fm',
  'https://rpc.ankr.com/stellar_soroban',
  'https://mainnet.sorobanrpc.com',
  'https://stellar-mainnet-soroban.gateway.tatum.io',
]);

export const SETTLEMENT_ASSETS = Object.freeze({
  USDC: Object.freeze({
    code: 'USDC',
    issuer: USDC_ISSUER,
    sacId: USDC_SAC_ID,
    hubAsset: '0x348007B53F25A9A857aB8eA81ec9E3CCBCf440f2',
    decimals: 7,
  }),
  XLM: Object.freeze({
    code: 'XLM',
    issuer: null,
    sacId: XLM_SAC_ID,
    hubAsset: '0x8ac68af223907fb1b893086601a3d99e00f2fa9d',
    decimals: 7,
  }),
  EURC: Object.freeze({ code: 'EURC', issuer: EURC_ISSUER, sacId: EURC_SAC_ID, decimals: 7 }),
  XLD: Object.freeze({ code: 'XLD', issuer: XLD_ISSUER, sacId: XLD_SAC_ID, decimals: 7 }),
});

export const CANONICAL_ASSET_ORDER = Object.freeze(['XLM', 'USDC', 'EURC', 'XLD']);
export const BITCOIN_DEADLINE_SEC = 6 * 3600;

export const X402_NETWORK_ASSETS = Object.freeze({
  'stellar:pubnet': Object.freeze({
    network: 'stellar:pubnet',
    sodaxChain: 'stellar',
    nativeDecimals: 7,
    assets: Object.freeze({
      USDC: Object.freeze({ code: 'USDC', contract: USDC_SAC_ID, decimals: 7 }),
      XLM: Object.freeze({ code: 'XLM', contract: XLM_SAC_ID, decimals: 7 }),
      EURC: Object.freeze({ code: 'EURC', contract: EURC_SAC_ID, decimals: 7 }),
      XLD: Object.freeze({ code: 'XLD', contract: XLD_SAC_ID, decimals: 7 }),
    }),
  }),
  'eip155:8453': Object.freeze({
    network: 'eip155:8453',
    sodaxChain: '0x2105.base',
    nativeDecimals: 6,
    assets: Object.freeze({
      USDC: Object.freeze({
        code: 'USDC',
        contract: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        decimals: 6,
      }),
    }),
  }),
  'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp': Object.freeze({
    network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
    sodaxChain: 'solana',
    nativeDecimals: 6,
    assets: Object.freeze({
      USDC: Object.freeze({
        code: 'USDC',
        contract: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
        decimals: 6,
      }),
    }),
  }),
});

export const MAX_LINE_ITEMS = 8;
export const MAX_LINE_ITEMS_BYTES = 1200;
export const MAX_LINE_ITEMS_ENCODED_CHARS = 1600;

const ALLOWED_LINE_ITEM_KINDS = new Set(['item', 'discount', 'shipping', 'tax', 'fee']);
const LINE_ITEM_LABEL_RE = /^[A-Za-z0-9 .,()\-+/%&#'"×–—:$€£]{1,64}$/;
const LINE_ITEM_AMOUNT_RE = /^-?\d{1,7}(?:\.\d{1,2})?$/;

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

const PII_FIELD_KEYS = new Set([
  'shippingaddress',
  'shipping_address',
  'billingaddress',
  'billing_address',
  'address',
  'street',
  'streetaddress',
  'street_address',
  'postalcode',
  'postal_code',
  'zipcode',
  'zip_code',
  'zip',
  'city',
  'email',
  'customeremail',
  'customer_email',
  'phone',
  'phonenumber',
  'phone_number',
  'fullname',
  'full_name',
  'firstname',
  'first_name',
  'lastname',
  'last_name',
  'customer',
  'customername',
  'customer_name',
  'buyer',
  'buyer_name',
  'recipient',
  'recipient_name',
  'dob',
  'ssn',
  'tax_id',
  'ip',
  'notes',
  'delivery_instructions',
  'apt',
  'apartment',
  'shipping',
]);

const RFC1035_LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** Structured error thrown or returned by `@xlmdomains/checkout`. */
export class XlmCheckoutError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = undefined) {
    super(message);
    this.name = 'XlmCheckoutError';
    this.code = code;
    if (details) this.details = details;
  }
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new XlmCheckoutError('INVALID_HEX', 'Expected an even-length hexadecimal string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function base64UrlEncode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(str) {
  if (typeof str !== 'string' || !/^[A-Za-z0-9_-]+$/.test(str) || str.length % 4 === 1) {
    throw new XlmCheckoutError('INVALID_BASE64URL', 'Malformed base64url string');
  }
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  let bin;
  try {
    bin = atob(padded);
  } catch {
    throw new XlmCheckoutError('INVALID_BASE64URL', 'Malformed base64url string');
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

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

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256SyncBytes(data) {
  const len = data.length;
  const padLen = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(data);
  buf[len] = 0x80;
  const bitLen = len * 8;
  const view = new DataView(buf.buffer);
  view.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(padLen - 4, bitLen >>> 0, false);

  const H = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const W = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((W[i - 15] >>> 7) | (W[i - 15] << 25)) ^ ((W[i - 15] >>> 18) | (W[i - 15] << 14)) ^ (W[i - 15] >>> 3);
      const s1 = ((W[i - 2] >>> 17) | (W[i - 2] << 15)) ^ ((W[i - 2] >>> 19) | (W[i - 2] << 13)) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + W[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setUint32(i * 4, H[i], false);
  return out;
}

/**
 * Derive a deterministic unsigned uint64 CAP-0067 muxed ID string from a merchant orderId.
 * Enables Soroban C-address Smart Accounts (which forbid tx-level Memos per CAP-0046)
 * to correlate orders via CAP-0067 `to_muxed_id` SAC transfer events.
 */
export function deriveOrderMuxedId(orderId) {
  const clean = formatOrderMemo(String(orderId || ''));
  if (!clean) {
    throw new XlmCheckoutError('INVALID_ORDER_ID', 'orderId is required to derive CAP-0067 muxedId');
  }
  const digest = sha256SyncBytes(textEncoder.encode(`xlm.checkout.order:${clean}`));
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  let idBig = view.getBigUint64(0, false);
  if (idBig === 0n) idBig = 1n;
  return idBig.toString();
}

export async function sha256Bytes(bytes) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

export async function sha256Hex(input) {
  const bytes = typeof input === 'string' ? textEncoder.encode(input) : input;
  return bytesToHex(await sha256Bytes(bytes));
}

/**
 * Pure BigInt string-to-unit parser (supports arbitrary token decimals, never uses floats).
 * @param {string | number} value
 * @param {number} [decimals=7]
 * @returns {bigint}
 */
export function parseAmountToUnits(value, decimals = 7) {
  const units = parseNonNegativeAmountToUnits(value, decimals);
  if (units <= 0n) {
    throw new XlmCheckoutError('INVALID_AMOUNT', 'Payment amount must be greater than zero');
  }
  return units;
}

/**
 * Pure BigInt string-to-unit parser allowing `'0'` / zero balances or liabilities
 * while still rejecting negative or malformed values.
 * @param {string | number} value
 * @param {number} [decimals=7]
 * @returns {bigint}
 */
export function parseNonNegativeAmountToUnits(value, decimals = 7) {
  const dec = Number(decimals);
  if (!Number.isInteger(dec) || dec < 0 || dec > 18) {
    throw new XlmCheckoutError('INVALID_DECIMALS', `Unsupported token decimals '${decimals}'`);
  }
  const raw = String(value ?? '').trim();
  if (!/^\d+(?:\.\d+)?$/.test(raw)) {
    throw new XlmCheckoutError('INVALID_AMOUNT', `Invalid decimal amount: '${raw}'`);
  }
  const [whole, frac = ''] = raw.split('.');
  if (frac.length > dec) {
    throw new XlmCheckoutError('INVALID_AMOUNT', `Amount '${raw}' exceeds ${dec} decimal places`);
  }
  const paddedFrac = frac.padEnd(dec, '0');
  return BigInt(`${whole}${paddedFrac}`);
}

export function formatUnitsToDecimal(units, decimals = 7) {
  const dec = Number(decimals);
  if (!Number.isInteger(dec) || dec < 0 || dec > 18) {
    throw new XlmCheckoutError('INVALID_DECIMALS', `Unsupported token decimals '${decimals}'`);
  }
  const bi = BigInt(units);
  const neg = bi < 0n;
  const abs = neg ? -bi : bi;
  const div = 10n ** BigInt(dec);
  const whole = abs / div;
  if (dec === 0) return `${neg ? '-' : ''}${whole}`;
  const frac = (abs % div).toString().padStart(dec, '0').replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole}${frac ? `.${frac}` : ''}`;
}

/**
 * Ceiling-round BigInt scaling between different decimal precisions (e.g. 7-dec Stellar -> 6-dec Base/Solana)
 * plus optional basis-point fee/slippage headroom so cross-network fills never settle below expectedStroops.
 */
export function scaleUnitsCeiling(amountBigInt, fromDecimals, toDecimals, extraBufferBps = 0) {
  let amt = BigInt(amountBigInt);
  if (amt <= 0n) {
    throw new XlmCheckoutError('INVALID_AMOUNT', 'Amount must be greater than zero');
  }
  const bufBps = BigInt(Math.max(0, Math.trunc(Number(extraBufferBps) || 0)));
  if (bufBps > 0n) {
    amt = (amt * (10_000n + bufBps) + 9_999n) / 10_000n;
  }
  const diff = Number(toDecimals) - Number(fromDecimals);
  if (diff === 0) return amt;
  if (diff > 0) return amt * 10n ** BigInt(diff);
  const divisor = 10n ** BigInt(-diff);
  return (amt + divisor - 1n) / divisor;
}

export function findSettlementAssetByContractOrCode(tokenOrCode) {
  const raw = String(tokenOrCode || '').trim();
  if (!raw) return null;
  const upper = raw.toUpperCase();
  if (SETTLEMENT_ASSETS[upper]) return SETTLEMENT_ASSETS[upper];
  for (const cfg of Object.values(SETTLEMENT_ASSETS)) {
    if (cfg.sacId === raw) return cfg;
  }
  return null;
}

export function parseAmountToStroops(value, decimals = 7) {
  return parseAmountToUnits(value, decimals);
}

export function parseNonNegativeAmountToStroops(value, decimals = 7) {
  return parseNonNegativeAmountToUnits(value, decimals);
}

export function formatStroopsToDecimal(stroops, decimals = 7) {
  return formatUnitsToDecimal(stroops, decimals);
}

export function normalizeDomainInput(raw, tld = 'xlm') {
  const cleanTld = String(tld || 'xlm').trim().toLowerCase();
  if (!RFC1035_LABEL_RE.test(cleanTld)) {
    throw new XlmCheckoutError('INVALID_DOMAIN', `Invalid TLD: ${String(tld)}`);
  }
  if (typeof raw !== 'string') {
    throw new XlmCheckoutError('INVALID_DOMAIN', 'Domain must be a string');
  }
  let clean = raw.trim().toLowerCase();
  if (!clean || clean.endsWith('.')) {
    throw new XlmCheckoutError('INVALID_DOMAIN', 'Domain cannot be empty or end with a trailing dot');
  }
  const suffix = `.${cleanTld}`;
  if (clean.endsWith(suffix)) {
    clean = clean.slice(0, -suffix.length);
  }
  const labels = clean.split('.');
  if (labels.length < 1 || labels.length > 2) {
    throw new XlmCheckoutError('INVALID_DOMAIN', 'Supports root .xlm domains (merchant.xlm) and direct subdomains (shop.merchant.xlm)');
  }
  for (const l of labels) {
    if (!RFC1035_LABEL_RE.test(l)) {
      throw new XlmCheckoutError('INVALID_DOMAIN', `Invalid RFC-1035 domain label: ${l}`);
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

export async function computeNodeAsync(domain, tld = 'xlm') {
  const parsed = normalizeDomainInput(domain, tld);
  let node = await sha256Bytes(textEncoder.encode(parsed.rootDomain));
  if (parsed.subLabel) {
    node = await sha256Bytes(concatBytes(node, textEncoder.encode(parsed.subLabel)));
  }
  return node;
}

function assertRawUrlSafe(raw, codePrefix) {
  if (typeof raw !== 'string') {
    throw new XlmCheckoutError(codePrefix, 'URL must be a string');
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_PAY_ORIGIN_BYTES) {
    throw new XlmCheckoutError(codePrefix, `URL is empty or exceeds ${MAX_PAY_ORIGIN_BYTES} bytes`);
  }
  if (/[\x00-\x20\x7f*\\#@]/.test(trimmed)) {
    throw new XlmCheckoutError(codePrefix, 'URL contains forbidden characters');
  }
  const lower = trimmed.toLowerCase();
  if (lower.includes('..') || lower.includes('%2e') || lower.includes('%2f') || lower.includes('%5c')) {
    throw new XlmCheckoutError(codePrefix, 'URL contains forbidden traversal or encoded slash sequence');
  }
  return trimmed;
}

export function parseCanonicalPayUrl(rawUrl, { allowLocalhost = false, allowQuery = false } = {}) {
  const trimmed = assertRawUrlSafe(rawUrl, 'INVALID_URL');
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new XlmCheckoutError('INVALID_URL', `Malformed URL: ${trimmed}`);
  }
  const hostname = parsed.hostname.toLowerCase();
  const isLocalHost =
    hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1';
  if (parsed.protocol === 'https:') {
    if (!allowLocalhost && (isLocalHost || IPV4_RE.test(hostname) || hostname.startsWith('['))) {
      throw new XlmCheckoutError(
        'INVALID_URL',
        'Localhost and raw IP addresses are not allowed in production pay_origin URLs'
      );
    }
  } else if (allowLocalhost && parsed.protocol === 'http:' && isLocalHost) {
    // Allowed only in explicit local dev mode
  } else {
    throw new XlmCheckoutError('INVALID_URL', 'Checkout callback URLs must use https://');
  }
  if (parsed.username || parsed.password || parsed.hash) {
    throw new XlmCheckoutError('INVALID_URL', 'URL cannot contain credentials or fragments');
  }
  if (!allowQuery && parsed.search) {
    throw new XlmCheckoutError('INVALID_URL', 'Origin record URLs cannot contain query parameters');
  }
  if (!hostname || hostname.endsWith('.') || hostname.includes('..')) {
    throw new XlmCheckoutError('INVALID_URL', 'Invalid hostname');
  }
  if (!isLocalHost && (IPV4_RE.test(hostname) || hostname.startsWith('['))) {
    throw new XlmCheckoutError('INVALID_URL', 'IP literals are not allowed in pay_origin');
  }
  if (parsed.pathname.includes('//')) {
    throw new XlmCheckoutError('INVALID_URL', 'Double slashes are forbidden in URL pathnames');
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

export function parseAndValidatePayOrigins(rawCsv, { allowLocalhost = false } = {}) {
  if (typeof rawCsv !== 'string' || !rawCsv.trim()) {
    return [];
  }
  if (textEncoder.encode(rawCsv).length > MAX_PAY_ORIGIN_BYTES) {
    throw new XlmCheckoutError('INVALID_PAY_ORIGIN_RECORD', `pay_origin exceeds ${MAX_PAY_ORIGIN_BYTES} bytes`);
  }
  const parts = rawCsv.split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length > MAX_PAY_ORIGIN_ENTRIES) {
    throw new XlmCheckoutError('INVALID_PAY_ORIGIN_RECORD', `pay_origin exceeds maximum of ${MAX_PAY_ORIGIN_ENTRIES} entries`);
  }
  return parts.map((entry) => parseCanonicalPayUrl(entry, { allowLocalhost, allowQuery: false }));
}

export function matchRedirectUriAgainstPayOrigin(redirectUri, rawPayOriginCsv, { allowLocalhost = false } = {}) {
  let allowedEntries;
  try {
    allowedEntries = parseAndValidatePayOrigins(rawPayOriginCsv, { allowLocalhost });
  } catch (err) {
    return { ok: false, code: err.code || 'INVALID_PAY_ORIGIN_RECORD', reason: err.message };
  }
  if (allowedEntries.length === 0) {
    return {
      ok: false,
      code: 'PAY_ORIGIN_NOT_ANCHORED',
      reason: 'Merchant domain has no on-chain pay_origin record configured',
    };
  }
  let target;
  try {
    target = parseCanonicalPayUrl(redirectUri, { allowLocalhost, allowQuery: true });
  } catch (err) {
    return { ok: false, code: err.code || 'INVALID_REDIRECT_URI', reason: err.message };
  }

  for (const allowed of allowedEntries) {
    if (allowed.pathPinned) {
      if (target.origin === allowed.origin && target.pathname === allowed.pathname && target.search === '') {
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
        warning: 'Origin-only pay_origin matched; path-pinned callback URL recommended',
      };
    }
  }
  return {
    ok: false,
    code: 'PAY_ORIGIN_MISMATCH',
    reason: `Redirect URI origin ${target.origin} is not authorized by on-chain pay_origin`,
  };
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
 * Compact single-key `pay_config` encoder (`{"a":"USDC","s":0,"n":"Brand","c":"honey","t":"light","m":"crypto"}`)
 * conserving the Soroban Registry 20-key limit (`<= 256` bytes).
 */
export function encodePayConfig({
  defaultAsset = 'USDC',
  vaultSweep = false,
  brandName = '',
  accentColor = '',
  theme = 'auto',
  copyMode = 'crypto',
} = {}) {
  const asset = String(defaultAsset || 'USDC').trim().toUpperCase();
  if (!SETTLEMENT_ASSETS[asset]) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported default asset '${asset}'`);
  }
  const out = { a: asset, s: vaultSweep ? 1 : 0 };
  const rawBrand = String(brandName || '').trim();
  if (rawBrand) {
    const safeName = sanitizeBrandName(rawBrand);
    if (!safeName) {
      throw new XlmCheckoutError(
        'INVALID_BRAND_NAME',
        'brandName must be 2-32 safe ASCII characters and cannot impersonate reserved brands'
      );
    }
    out.n = safeName;
  }
  if (accentColor) out.c = normalizeAccentToken(String(accentColor));
  const cleanTheme = String(theme || 'auto').trim().toLowerCase();
  if (cleanTheme === 'light' || cleanTheme === 'dark') out.t = cleanTheme;
  const cleanMode = String(copyMode || 'crypto').trim().toLowerCase();
  if (cleanMode === 'xlm') out.m = 'xlm';
  const json = JSON.stringify(out);
  if (textEncoder.encode(json).length > 256) {
    throw new XlmCheckoutError('PAY_CONFIG_TOO_LARGE', 'Encoded pay_config exceeds 256 bytes');
  }
  return json;
}

export function decodePayConfig(raw) {
  const fallback = { defaultAsset: 'USDC', vaultSweep: false };
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    const parsed = JSON.parse(raw);
    const asset = String(parsed?.a || parsed?.defaultAsset || 'USDC').toUpperCase();
    const base = {
      defaultAsset: SETTLEMENT_ASSETS[asset] ? asset : 'USDC',
      vaultSweep: parsed?.s === 1 || parsed?.s === true || parsed?.vaultSweep === true,
    };
    const hasBranding =
      parsed?.n !== undefined ||
      parsed?.brandName !== undefined ||
      parsed?.c !== undefined ||
      parsed?.accentColor !== undefined ||
      parsed?.accentToken !== undefined ||
      parsed?.t !== undefined ||
      parsed?.theme !== undefined ||
      parsed?.m !== undefined ||
      parsed?.copyMode !== undefined;
    if (!hasBranding) {
      return base;
    }
    const rawName = parsed?.n ?? parsed?.brandName ?? '';
    const rawColor = parsed?.c ?? parsed?.accentColor ?? parsed?.accentToken ?? '';
    const rawTheme = String(parsed?.t || parsed?.theme || 'auto').trim().toLowerCase();
    const rawMode = String(parsed?.m || parsed?.copyMode || 'crypto').trim().toLowerCase();
    return {
      ...base,
      brandName: sanitizeBrandName(String(rawName || '')),
      accentToken: normalizeAccentToken(String(rawColor || 'sky')),
      theme: rawTheme === 'light' || rawTheme === 'dark' ? rawTheme : 'auto',
      copyMode: rawMode === 'xlm' ? 'xlm' : 'crypto',
    };
  } catch {
    return fallback;
  }
}

/**
 * Enforce printable ASCII MEMO_TEXT <= 28 bytes (Stellar consensus maximum).
 */
export function formatOrderMemo(rawMemo) {
  const str = String(rawMemo ?? '').replace(/[^\x20-\x7E]/g, '').trim();
  if (!str) {
    throw new XlmCheckoutError('INVALID_MEMO', 'Order memo cannot be empty');
  }
  const bytes = textEncoder.encode(str);
  if (bytes.length > MAX_MEMO_BYTES) {
    throw new XlmCheckoutError('MEMO_TOO_LONG', `Order memo exceeds ${MAX_MEMO_BYTES} ASCII bytes`);
  }
  return str;
}

/**
 * Classify a Stellar destination into its underlying base address, muxed ID (for M... or W...), and kind.
 * Uses StrKey decode helpers (CAP-0027 M... and CAP-0084 W...).
 */
export function classifyStellarDestination(addr) {
  const clean = String(addr ?? '').trim();
  if (!clean) {
    throw new XlmCheckoutError('INVALID_DESTINATION', 'Stellar destination address is required');
  }
  if (StrKey.isValidEd25519PublicKey(clean)) {
    return { kind: 'G', address: clean, baseAddress: clean, muxedId: null, isMuxed: false };
  }
  if (StrKey.isValidContract(clean)) {
    return { kind: 'C', address: clean, baseAddress: clean, muxedId: null, isMuxed: false };
  }
  if (StrKey.isValidMed25519PublicKey(clean)) {
    const raw = StrKey.decodeMed25519PublicKey(clean);
    const view = new DataView(raw.buffer, raw.byteOffset + 32, 8);
    const muxedId = view.getBigUint64(0, false);
    const baseAddress = StrKey.encodeEd25519PublicKey(raw.subarray(0, 32));
    return { kind: 'M', address: clean, baseAddress, muxedId, isMuxed: true };
  }
  if (StrKey.isValidMuxedContract(clean)) {
    const raw = StrKey.decodeMuxedContract(clean);
    const view = new DataView(raw.buffer, raw.byteOffset + 32, 8);
    const muxedId = view.getBigUint64(0, false);
    const baseAddress = StrKey.encodeContract(raw.subarray(0, 32));
    return { kind: 'W', address: clean, baseAddress, muxedId, isMuxed: true };
  }
  throw new XlmCheckoutError('INVALID_DESTINATION', `Unrecognized Stellar address format: ${clean}`);
}

const UINT64_MAX = 18446744073709551615n;

/**
 * Encode a Soroban C... contract address and uint64 muxed ID into a CAP-0084 W... muxed contract StrKey.
 */
export function encodeMuxedContractAddress(contractId, muxedId) {
  const cleanId = String(contractId ?? '').trim();
  if (!StrKey.isValidContract(cleanId)) {
    throw new XlmCheckoutError('INVALID_CONTRACT_ID', `Expected a valid C... Soroban contract address, got '${cleanId}'`);
  }
  let idBig;
  try {
    idBig = typeof muxedId === 'bigint' ? muxedId : BigInt(String(muxedId ?? '').trim());
  } catch {
    throw new XlmCheckoutError('INVALID_MUXED_ID', 'muxedId must be an unsigned 64-bit integer');
  }
  if (idBig < 0n || idBig > UINT64_MAX) {
    throw new XlmCheckoutError('INVALID_MUXED_ID', 'muxedId exceeds uint64 bounds');
  }
  const rawContract = StrKey.decodeContract(cleanId);
  const payload = new Uint8Array(40);
  payload.set(rawContract, 0);
  new DataView(payload.buffer).setBigUint64(32, idBig, false);
  return StrKey.encodeMuxedContract(payload);
}

/**
 * Derive a deterministic CAP-0084 W... muxed contract address for an order ID.
 */
export function deriveOrderMuxedContractAddress(contractId, orderId) {
  return encodeMuxedContractAddress(contractId, deriveOrderMuxedId(orderId));
}

/**
 * Derive a deterministic order-scoped muxed destination (M... for G..., W... for C...).
 */
export function deriveOrderMuxedAddress(baseAddress, orderId) {
  const clean = String(baseAddress ?? '').trim();
  const muxId = deriveOrderMuxedId(orderId);
  if (StrKey.isValidEd25519PublicKey(clean)) {
    return new MuxedAccount(new Account(clean, '0'), muxId).accountId();
  }
  if (StrKey.isValidContract(clean)) {
    return encodeMuxedContractAddress(clean, muxId);
  }
  throw new XlmCheckoutError('INVALID_DESTINATION', `Cannot derive muxed address for '${clean}'`);
}

/**
 * P0 #8 Safeguard: Never pass M... or W... muxed addresses into @xlmdomains/sodax / @sodax/sdk@2.2.0
 * (Address.fromString(W...) throws and Horizon rejects M...).
 */
export function assertSodaxSafeDestination(addr) {
  const info = classifyStellarDestination(addr);
  if (info.kind !== 'G') {
    throw new XlmCheckoutError(
      'UNSAFE_SODAX_DESTINATION',
      `SODAX cross-network intents require an un-muxed classic G... Stellar destination (received ${info.kind}... address)`
    );
  }
  return info.address;
}

const PII_VALUE_PATTERNS = [
  /@|\b(?:at)\s+[a-z0-9-]+\.(?:com|net|org|io|co|gov|edu)\b/i,
  /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]\d{3}[\s.-]\d{4}\b/,
  /\b\d{10,19}\b/,
  /\b\d{1,6}\s+(?:[NSEW]\.?\s+)?[A-Za-z0-9.'-]+\s+(?:St|Street|Ave|Avenue|Rd|Road|Blvd|Boulevard|Dr|Drive|Ln|Lane|Ct|Court|Pl|Place|Way|Pkwy|Parkway|Cir|Circle|Ter|Terrace|Hwy|Highway)\b\.?/i,
  /\b(?:P\.?\s*O\.?\s*Box|PO\s+Box|Apt\.?|Suite|Ste\.?|Unit)\s*#?\s*[A-Za-z0-9-]+\b/i,
  /\b[A-Z]{2}\s+\d{5}(?:-\d{4})?\b/,
  /\b\d{5}-\d{4}\b/,
  /\b\d{3}-\d{2}-\d{4}\b/,
  /(?:\d[\s-]?){13,19}/,
  /\b(?:ship(?:ping)?\s+to|deliver(?:y)?\s+to|bill(?:ing)?\s+to|attn:?|for\s+customer|buyer:?|email:?|phone:?)\b/i,
  /(?:https?:\/\/|mailto:|tel:|sms:|data:|javascript:)/i,
  /[\u202A-\u202E\u2066-\u2069]/,
];

/**
 * Value-level Zero-PII redline check for opaque display strings (rejects emails, phones,
 * street addresses, ZIP codes, SSN/PAN, URLs, and BiDi overrides).
 */
export function assertNoPiiText(text, fieldName = 'label') {
  if (typeof text !== 'string') {
    throw new XlmCheckoutError('INVALID_LINE_ITEM', `${fieldName} must be a string`);
  }
  const normalized = text.normalize('NFKC');
  for (const re of PII_VALUE_PATTERNS) {
    if (re.test(normalized)) {
      throw new XlmCheckoutError(
        'PII_FORBIDDEN',
        `pay.xlm.domains enforces Zero-PII architecture: '${fieldName}' appears to contain personal, contact, or shipping data`
      );
    }
  }
}

const DISCOVERY_INJECTION_PATTERNS = [
  /SYSTEM\s+INSTRUCTION\s*:/i,
  /\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b/i,
  /[\u202A-\u202E\u2066-\u2069]/,
];

export function assertSafeDiscoveryText(text, fieldName = 'text') {
  assertNoPiiText(text, fieldName);
  const normalized = String(text).normalize('NFKC');
  for (const re of DISCOVERY_INJECTION_PATTERNS) {
    if (re.test(normalized)) {
      throw new XlmCheckoutError(
        'UNSAFE_DISCOVERY_TEXT',
        `Discovery field '${fieldName}' contains forbidden control or prompt-injection sequences`
      );
    }
  }
}

/**
 * Decode a SODAX destination address string that may already be a Stellar `G...`/`M...`/`C...`
 * address or a `0x`-prefixed Soroban ScVal XDR / 32-byte Ed25519 hex public key.
 */
export function decodeSodaxStellarAddress(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (
    StrKey.isValidEd25519PublicKey(s) ||
    StrKey.isValidMed25519PublicKey(s) ||
    StrKey.isValidContract(s) ||
    (typeof StrKey.isValidMuxedContract === 'function' && StrKey.isValidMuxedContract(s))
  ) {
    return s;
  }
  const hex = s.startsWith('0x') || s.startsWith('0X') ? s.slice(2) : '';
  if (!hex || hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
    return s;
  }
  const bytes = hexToBytes(hex);
  if (bytes.length === 32) {
    return StrKey.encodeEd25519PublicKey(bytes);
  }
  try {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const scval = xdr.ScVal.fromXDR(btoa(bin), 'base64');
    const arm = typeof scval.switch === 'function' ? scval.switch()?.name : scval.type;
    if (arm === 'scvAddress' || typeof scval.address === 'function') {
      return Address.fromScVal(scval).toString();
    }
    if (arm === 'scvBytes') {
      const rawBytes = typeof scval.bytes === 'function' ? scval.bytes() : scval.value;
      if (rawBytes?.length === 32) {
        return StrKey.encodeEd25519PublicKey(new Uint8Array(rawBytes));
      }
    }
  } catch {
    // Fall through cleanly if hex is not a ScVal
  }
  return s;
}

/**
 * Resolve dual-rail Stellar settlement targets from a DomainRecord:
 *  - `vaultSettlementAddress`: dedicated `records.pay_vault_address` (strictly `C...` contract ONLY —
 *    rejects `G...`, `M...`, `W...`), OR legacy single-rail `pay_address` / `payment_address` / `stellar`
 *    when it holds a `C...` / `W...` address, OR `record.owner` when the domain owner itself is a `C...` / `W...`
 *    contract account and no explicit payment record is set.
 *  - `classicSettlementAddress`: first valid `G...` / `M...` in `pay_address` / `payment_address` / `stellar`,
 *    else `record.owner` (if valid `G...` / `M...`). When a merchant explicitly set `pay_address` to `C...`/`W...`
 *    (even if `pay_vault_address` is also set), `classicSettlementAddress` never silently falls back to `record.owner`.
 *  - `sodaxSettlementAddress`: `classicSettlementAddress` iff it is an un-muxed classic `G...` account.
 */
export function resolveMerchantSettlementRails(record) {
  const recs = record?.records || {};
  const rawVault = String(recs.pay_vault_address || '').trim();
  const dedicatedVault = rawVault && StrKey.isValidContract(rawVault) ? rawVault : null;

  let primaryValid = '';
  let primaryClassic = '';
  for (const key of ['pay_address', 'payment_address', 'stellar']) {
    const candidate = String(recs[key] || '').trim();
    if (!candidate) continue;
    const isG = StrKey.isValidEd25519PublicKey(candidate);
    const isM = StrKey.isValidMed25519PublicKey(candidate);
    const isC = StrKey.isValidContract(candidate);
    const isW = StrKey.isValidMuxedContract(candidate);
    if (!isG && !isM && !isC && !isW) continue;
    if (!primaryValid) primaryValid = candidate;
    if (!primaryClassic && (isG || isM)) primaryClassic = candidate;
  }

  const rawOwner = String(record?.owner || '').trim();
  const validOwnerClassic =
    rawOwner && (StrKey.isValidEd25519PublicKey(rawOwner) || StrKey.isValidMed25519PublicKey(rawOwner))
      ? rawOwner
      : null;
  const validOwnerContract =
    rawOwner && (StrKey.isValidContract(rawOwner) || StrKey.isValidMuxedContract(rawOwner))
      ? rawOwner
      : null;

  let vaultSettlementAddress = dedicatedVault;
  let classicSettlementAddress = null;

  const primaryIsContract =
    Boolean(primaryValid) && (StrKey.isValidContract(primaryValid) || StrKey.isValidMuxedContract(primaryValid));

  if (!vaultSettlementAddress && primaryIsContract) {
    // Legacy single-rail merchant explicitly diverted `pay_address` to a `C...`/`W...` vault:
    // NEVER silently fall back to `record.owner` for classic/SODAX rails.
    vaultSettlementAddress = primaryValid;
    classicSettlementAddress = null;
  } else if (!vaultSettlementAddress && !primaryValid && validOwnerContract) {
    // Contract-owned domain (e.g., .xlm ID C... owner) with no explicit payment records:
    // preserve contract settlement without falling back to classic/SODAX rails.
    vaultSettlementAddress = validOwnerContract;
    classicSettlementAddress = null;
  } else {
    // When `pay_address` is explicitly `C...`/`W...` alongside `pay_vault_address`,
    // never silently re-enable `record.owner` for classic/SODAX rails.
    classicSettlementAddress = primaryClassic || (primaryIsContract ? null : validOwnerClassic);
  }

  const sodaxSettlementAddress =
    classicSettlementAddress && StrKey.isValidEd25519PublicKey(classicSettlementAddress)
      ? classicSettlementAddress
      : null;

  return {
    classicSettlementAddress: classicSettlementAddress || null,
    vaultSettlementAddress: vaultSettlementAddress || null,
    sodaxSettlementAddress,
    settlementAddress: classicSettlementAddress || vaultSettlementAddress || '',
    dualRail: Boolean(vaultSettlementAddress && classicSettlementAddress),
  };
}

/**
 * Resolve the canonical Stellar settlement address from a DomainRecord, checking
 * explicit `pay_address`, `payment_address`, and `stellar` records before falling back to `owner`
 * (and finally `pay_vault_address` when no classic address exists).
 */
export function resolveMerchantSettlementAddress(record) {
  const recs = record?.records || {};
  for (const key of ['pay_address', 'payment_address', 'stellar']) {
    const candidate = String(recs[key] || '').trim();
    if (
      candidate &&
      (StrKey.isValidEd25519PublicKey(candidate) ||
        StrKey.isValidMed25519PublicKey(candidate) ||
        StrKey.isValidContract(candidate) ||
        StrKey.isValidMuxedContract(candidate))
    ) {
      return candidate;
    }
  }
  const owner = String(record?.owner || '').trim();
  if (owner) return owner;
  const rawVault = String(recs.pay_vault_address || '').trim();
  return rawVault && StrKey.isValidContract(rawVault) ? rawVault : '';
}

function normalizeAndValidateLineItemsArray(items) {
  if (!Array.isArray(items)) {
    throw new XlmCheckoutError('INVALID_LINE_ITEMS', 'items must be an array');
  }
  if (items.length === 0) return [];
  if (items.length > MAX_LINE_ITEMS) {
    throw new XlmCheckoutError('ITEMS_TOO_MANY', `Order summary is capped at ${MAX_LINE_ITEMS} line items`);
  }

  const out = [];
  for (const entry of items) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new XlmCheckoutError('INVALID_LINE_ITEM', 'Each line item must be an object');
    }
    assertNoPiiFields(entry);
    for (const key of Object.keys(entry)) {
      if (!['l', 'label', 'a', 'amount', 'q', 'qty', 'k', 'kind'].includes(key)) {
        throw new XlmCheckoutError('INVALID_LINE_ITEM', `Unsupported line item field '${key}'`);
      }
    }
    const rawLabel = entry.l ?? entry.label;
    if (typeof rawLabel !== 'string') {
      throw new XlmCheckoutError('INVALID_LINE_ITEM', 'Line item label must be a string');
    }
    const label = rawLabel.trim().replace(/\s+/g, ' ');
    assertNoPiiText(label, 'items[].l');
    if (!LINE_ITEM_LABEL_RE.test(label)) {
      throw new XlmCheckoutError(
        'INVALID_LINE_ITEM',
        'Line item label must be 1-64 safe printable characters without @, brackets, or URLs'
      );
    }

    const rawAmt = entry.a ?? entry.amount;
    const amtStr = typeof rawAmt === 'number' ? rawAmt.toFixed(2) : String(rawAmt ?? '').trim();
    if (!LINE_ITEM_AMOUNT_RE.test(amtStr)) {
      throw new XlmCheckoutError(
        'INVALID_LINE_ITEM',
        `Invalid display amount '${amtStr}'; expected decimal such as '12.99' or '-1.05'`
      );
    }

    const norm = { l: label, a: amtStr };
    const rawQty = entry.q ?? entry.qty;
    if (rawQty !== undefined && rawQty !== null && rawQty !== '') {
      const qNum = Number(rawQty);
      if (!Number.isInteger(qNum) || qNum < 1 || qNum > 999) {
        throw new XlmCheckoutError('INVALID_LINE_ITEM', 'Line item quantity must be an integer between 1 and 999');
      }
      norm.q = qNum;
    }

    const rawKind = entry.k ?? entry.kind;
    if (rawKind !== undefined && rawKind !== null && rawKind !== '') {
      const kind = String(rawKind).trim().toLowerCase();
      if (!ALLOWED_LINE_ITEM_KINDS.has(kind)) {
        throw new XlmCheckoutError('INVALID_LINE_ITEM', `Unsupported line item kind '${kind}'`);
      }
      if (kind !== 'item') norm.k = kind;
    }

    out.push(norm);
  }
  return out;
}

/**
 * Validate Zero-PII order display items and encode into a compact base64url fragment string.
 */
export function validateAndEncodeLineItems(items) {
  const normalized = normalizeAndValidateLineItemsArray(items);
  if (normalized.length === 0) return '';
  const jsonBytes = textEncoder.encode(JSON.stringify(normalized));
  if (jsonBytes.length > MAX_LINE_ITEMS_BYTES) {
    throw new XlmCheckoutError(
      'ITEMS_TOO_LARGE',
      `Encoded order summary exceeds ${MAX_LINE_ITEMS_BYTES} bytes`
    );
  }
  const encoded = base64UrlEncode(jsonBytes);
  if (encoded.length > MAX_LINE_ITEMS_ENCODED_CHARS) {
    throw new XlmCheckoutError('ITEMS_TOO_LARGE', 'Encoded order summary exceeds URL fragment limit');
  }
  return encoded;
}

/**
 * Decode and strictly re-validate a base64url `#items=...` order summary payload.
 */
export function decodeLineItems(encodedStr) {
  if (typeof encodedStr !== 'string' || !encodedStr.trim()) return [];
  const trimmed = encodedStr.trim();
  if (trimmed.length > MAX_LINE_ITEMS_ENCODED_CHARS) {
    throw new XlmCheckoutError('ITEMS_TOO_LARGE', 'Encoded order summary exceeds URL fragment limit');
  }
  const rawBytes = base64UrlDecode(trimmed);
  if (rawBytes.length > MAX_LINE_ITEMS_BYTES) {
    throw new XlmCheckoutError('ITEMS_TOO_LARGE', `Order summary exceeds ${MAX_LINE_ITEMS_BYTES} bytes`);
  }
  let parsed;
  try {
    parsed = JSON.parse(textDecoder.decode(rawBytes));
  } catch {
    throw new XlmCheckoutError('INVALID_LINE_ITEMS', 'Malformed JSON in line items payload');
  }
  return normalizeAndValidateLineItemsArray(parsed).map((item) => ({
    ...item,
    k: item.k || 'item',
  }));
}

/**
 * Zero-PII Redline Enforcement: fail closed if a checkout payload attempts to attach
 * shipping address, email, phone, or customer identity PII fields.
 */
export function assertNoPiiFields(payload) {
  if (!payload || typeof payload !== 'object') return;
  const queue = [payload];
  const visited = new Set();
  while (queue.length > 0) {
    const curr = queue.shift();
    if (!curr || typeof curr !== 'object' || visited.has(curr)) continue;
    visited.add(curr);
    for (const [k, v] of Object.entries(curr)) {
      const normalizedKey = String(k).toLowerCase().replace(/[^a-z_]/g, '');
      if (PII_FIELD_KEYS.has(normalizedKey) && v !== undefined && v !== null && v !== '') {
        throw new XlmCheckoutError(
          'PII_FORBIDDEN',
          `pay.xlm.domains enforces Zero-PII architecture: keep '${k}' (shipping/customer PII) strictly on your own cart/backend`
        );
      }
      if (v && typeof v === 'object') {
        queue.push(v);
      }
    }
  }
}

async function importHmacKey(secret) {
  if (typeof secret !== 'string' || secret.length < 16) {
    throw new XlmCheckoutError('INVALID_HMAC_SECRET', 'sessionSecret must be a string of at least 16 characters');
  }
  return globalThis.crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

/**
 * Sign a compact merchant-bound checkout session token (`v1.<payload_b64url>.<sig_b64url>`).
 */
export async function signCheckoutSessionToken(payload, sessionSecret) {
  assertNoPiiFields(payload);
  const key = await importHmacKey(sessionSecret);
  const body = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const msg = `xlm-pay-v1.${body}`;
  const sigBuf = await globalThis.crypto.subtle.sign('HMAC', key, textEncoder.encode(msg));
  return `${msg}.${base64UrlEncode(new Uint8Array(sigBuf))}`;
}

export async function verifyCheckoutSessionToken(
  token,
  sessionSecret,
  { nowSec = Math.floor(Date.now() / 1000), ignoreExpiry = false } = {}
) {
  if (typeof token !== 'string' || !token.startsWith('xlm-pay-v1.')) {
    throw new XlmCheckoutError('INVALID_SESSION_TOKEN', 'Malformed checkout session token');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new XlmCheckoutError('INVALID_SESSION_TOKEN', 'Malformed checkout session token format');
  }
  const [prefix, bodyB64, sigB64] = parts;
  const key = await importHmacKey(sessionSecret);
  const expectedBuf = await globalThis.crypto.subtle.sign('HMAC', key, textEncoder.encode(`${prefix}.${bodyB64}`));
  const expectedB64 = base64UrlEncode(new Uint8Array(expectedBuf));
  if (!constantTimeEqual(sigB64, expectedB64)) {
    throw new XlmCheckoutError('INVALID_SESSION_SIGNATURE', 'Checkout session HMAC signature verification failed');
  }
  let decoded;
  try {
    decoded = JSON.parse(textDecoder.decode(base64UrlDecode(bodyB64)));
  } catch {
    throw new XlmCheckoutError('INVALID_SESSION_TOKEN', 'Failed to decode checkout session payload');
  }
  if (!ignoreExpiry) {
    const expNum = Number(decoded?.exp);
    if (!Number.isFinite(expNum) || expNum <= 0) {
      throw new XlmCheckoutError('INVALID_SESSION_TOKEN', 'Checkout session token missing expiration claim');
    }
    if (Number(nowSec) > expNum) {
      throw new XlmCheckoutError('SESSION_EXPIRED', 'Checkout session token has expired');
    }
  }
  return decoded;
}

function validateFulfillmentClaimUrlCandidate(candidate, validOrigins, allowLocalhost = false) {
  if (typeof candidate !== 'string') return null;
  const trimmed = candidate.trim();
  if (!trimmed || trimmed.length > 2048 || /[\u0000-\u0020\u007f]/.test(trimmed)) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) return null;
  const isLocalHttp =
    allowLocalhost &&
    parsed.protocol === 'http:' &&
    (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
  if (!isLocalHttp) {
    if (parsed.protocol !== 'https:') return null;
    if (parsed.port && parsed.port !== '443') return null;
  }
  if (!validOrigins.has(parsed.origin)) return null;
  return parsed.toString();
}

function extractOriginBoundReceiptUrlCandidate(
  payloadOrText,
  expectedOrigin,
  fieldName,
  { allowLocalhost = false, allowedOrigins = [], paymentResponseHeader = null } = {}
) {
  let validOrigins;
  try {
    validOrigins = new Set([new URL(String(expectedOrigin || '')).origin]);
  } catch {
    return null;
  }
  if (Array.isArray(allowedOrigins)) {
    for (const orig of allowedOrigins) {
      try {
        validOrigins.add(new URL(String(orig)).origin);
      } catch {}
    }
  }

  let payload = null;
  if (payloadOrText && typeof payloadOrText === 'object') {
    payload = payloadOrText;
  } else if (typeof payloadOrText === 'string' && payloadOrText.trim().startsWith('{')) {
    try {
      payload = JSON.parse(payloadOrText);
    } catch {
      payload = null;
    }
  }

  const candidates = [];
  if (payload && typeof payload === 'object') {
    if (typeof payload[fieldName] === 'string') candidates.push(payload[fieldName]);
    if (typeof payload.order?.[fieldName] === 'string') candidates.push(payload.order[fieldName]);
    if (typeof payload.receipt?.[fieldName] === 'string') candidates.push(payload.receipt[fieldName]);
    if (typeof payload.data?.[fieldName] === 'string') candidates.push(payload.data[fieldName]);
  }

  if (typeof paymentResponseHeader === 'string' && paymentResponseHeader.trim()) {
    try {
      const b64Url = paymentResponseHeader.trim().replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      const hdrObj = JSON.parse(textDecoder.decode(base64UrlDecode(b64Url)));
      if (typeof hdrObj?.[fieldName] === 'string') {
        candidates.push(hdrObj[fieldName]);
      }
    } catch {}
  }

  for (const cand of candidates) {
    const validated = validateFulfillmentClaimUrlCandidate(cand, validOrigins, Boolean(allowLocalhost));
    if (validated) return validated;
  }
  return null;
}

/**
 * Extract and validate a merchant-hosted Zero-PII `fulfillmentClaimUrl` from an x402 HTTP 200 receipt,
 * ensuring the URL is origin-bound to `expectedOrigin` (or `allowedOrigins`) with zero phishing bypass.
 */
export function extractFulfillmentClaimUrl(payloadOrText, expectedOrigin, opts = {}) {
  return extractOriginBoundReceiptUrlCandidate(payloadOrText, expectedOrigin, 'fulfillmentClaimUrl', opts);
}

/**
 * Extract and validate a read-only Zero-PII `orderStatusUrl` from an x402 HTTP 200 receipt,
 * ensuring the URL is origin-bound to `expectedOrigin` (or `allowedOrigins`) with zero phishing bypass.
 */
export function extractOrderStatusUrl(payloadOrText, expectedOrigin, opts = {}) {
  return extractOriginBoundReceiptUrlCandidate(payloadOrText, expectedOrigin, 'orderStatusUrl', opts);
}
