export const REGISTRY_CONTRACT_ID: string;
export const AGENT_FACTORY_CONTRACT_ID: string;
export const VAULT_CONTRACT_ID: string;
export const DEPOSIT_ROUTER_CONTRACT_ID: string;
export const CROSS_CHAIN_ACTION_ROUTER_ID: string;
export const IC_BLACKHOLE_CANISTER_ID: string;
export const USDC_SAC_ID: string;
export const USDC_ISSUER: string;
export const XLM_SAC_ID: string;
export const EURC_SAC_ID: string;
export const EURC_ISSUER: string;
export const XLD_SAC_ID: string;
export const XLD_ISSUER: string;
export const MAINNET_PASSPHRASE: string;
export const DEFAULT_PAY_AIRLOCK_URL: string;
export const DEFAULT_HOST_URL: string;
export const DEFAULT_VAULT_PAY_URL: string;
export const DEFAULT_SODAX_API_URL: string;
export const DEFAULT_SONIC_RPC_URL: string;
export const SONIC_HUB_CHAIN_ID: string;
export const MAX_PAY_ORIGIN_ENTRIES: number;
export const MAX_PAY_ORIGIN_BYTES: number;
export const MAX_MEMO_BYTES: number;
export const X402_MIN_LEDGER_BUFFER: number;
export const MIN_MERCHANT_XLM_RESERVE_STROOPS: bigint;
export const GRACE_PERIOD_SEC: number;
export const DOMAIN_STATUS_ACTIVE: number;
export const DOMAIN_STATUS_PRODUCTION: number;
export const DOMAIN_STATUS_LEASED: number;
export const DOMAIN_STATUS_EXPIRED: number;
export const DOMAIN_STATUS_LOCKED: number;
export const DEFAULT_RPC_URLS: readonly string[];

export interface SettlementAssetConfig {
  readonly code: string;
  readonly issuer: string | null;
  readonly sacId: string;
  readonly hubAsset?: string;
  readonly decimals: number;
}

export const SETTLEMENT_ASSETS: Readonly<Record<'USDC' | 'XLM' | 'EURC' | 'XLD', SettlementAssetConfig>>;
export const X402_NETWORK_ASSETS: Readonly<Record<string, any>>;
export const CANONICAL_ASSET_ORDER: readonly ['XLM', 'USDC', 'EURC', 'XLD'];
export const BITCOIN_DEADLINE_SEC: number;
export const MAX_LINE_ITEMS: number;
export const MAX_LINE_ITEMS_BYTES: number;
export const MAX_LINE_ITEMS_ENCODED_CHARS: number;

export type BrandAccentToken =
  | 'sky'
  | 'honey'
  | 'amber'
  | 'emerald'
  | 'teal'
  | 'cyan'
  | 'indigo'
  | 'violet'
  | 'rose'
  | 'crimson'
  | 'coral'
  | 'lime'
  | 'forest'
  | 'slate'
  | 'gold'
  | 'magenta';

export const BRAND_ACCENT_PALETTE: Readonly<Record<BrandAccentToken, { readonly r: number; readonly g: number; readonly b: number }>>;

export interface CheckoutLineItem {
  l?: string;
  label?: string;
  a: string | number;
  amount?: string | number;
  q?: number;
  qty?: number;
  k?: 'item' | 'discount' | 'shipping' | 'tax' | 'fee';
  kind?: 'item' | 'discount' | 'shipping' | 'tax' | 'fee';
}

export class XlmCheckoutError extends Error {
  readonly code: string;
  readonly details?: Record<string, unknown>;
  constructor(code: string, message: string, details?: Record<string, unknown>);
}

export function bytesToHex(bytes: Uint8Array): string;
export function hexToBytes(hex: string): Uint8Array;
export function concatBytes(...arrays: Uint8Array[]): Uint8Array;
export function base64UrlEncode(bytes: Uint8Array): string;
export function base64UrlDecode(str: string): Uint8Array;
export function constantTimeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean;
export function deriveOrderMuxedId(orderId: string): string;
export function sha256Bytes(bytes: Uint8Array): Promise<Uint8Array>;
export function sha256Hex(input: Uint8Array | string): Promise<string>;
export function parseAmountToStroops(value: string | number, decimals?: number): bigint;
export function formatStroopsToDecimal(stroops: bigint | string | number, decimals?: number): string;
export function parseAmountToUnits(value: string | number, decimals?: number): bigint;
export function formatUnitsToDecimal(units: bigint | string | number, decimals?: number): string;
export function scaleUnitsCeiling(amountBigInt: bigint | string | number, fromDecimals: number, toDecimals: number, extraBufferBps?: number): bigint;
export function findSettlementAssetByContractOrCode(tokenOrCode: string): SettlementAssetConfig | null;
export function assertSafeDiscoveryText(text: string, fieldName?: string): void;
export function normalizeDomainInput(raw: string, tld?: string): {
  fullDomain: string;
  rootDomain: string;
  rootLabel: string;
  subLabel: string | null;
  isRoot: boolean;
  isSubdomain: boolean;
  labels: string[];
};
export function computeNodeAsync(domain: string, tld?: string): Promise<Uint8Array>;
export function parseCanonicalPayUrl(rawUrl: string, opts?: { allowLocalhost?: boolean; allowQuery?: boolean }): any;
export function parseAndValidatePayOrigins(rawCsv: string, opts?: { allowLocalhost?: boolean }): any[];
export function matchRedirectUriAgainstPayOrigin(
  redirectUri: string,
  rawPayOriginCsv: string,
  opts?: { allowLocalhost?: boolean }
): { ok: boolean; code?: string; reason?: string; normalizedRedirectUri?: string; origin?: string; hostname?: string; isPunycode?: boolean; pathPinned?: boolean; warning?: string | null };
export function sanitizeBrandName(raw: string): string;
export function normalizeAccentToken(raw: string): BrandAccentToken;
export function encodePayConfig(opts?: {
  defaultAsset?: string;
  vaultSweep?: boolean;
  brandName?: string;
  accentColor?: string;
  theme?: 'auto' | 'light' | 'dark';
  copyMode?: 'crypto' | 'xlm';
}): string;
export function decodePayConfig(raw: string): {
  defaultAsset: string;
  vaultSweep: boolean;
  brandName?: string;
  accentToken?: BrandAccentToken;
  theme?: 'auto' | 'light' | 'dark';
  copyMode?: 'crypto' | 'xlm';
};
export function formatOrderMemo(rawMemo: string): string;
export function classifyStellarDestination(addr: string): { kind: 'G' | 'M' | 'W' | 'C'; address: string; baseAddress: string; muxedId: bigint | null; isMuxed: boolean };
export function encodeMuxedContractAddress(contractId: string, muxedId: bigint | string | number): string;
export function deriveOrderMuxedContractAddress(contractId: string, orderId: string): string;
export function deriveOrderMuxedAddress(baseAddress: string, orderId: string): string;
export function assertSodaxSafeDestination(addr: string): string;
export function assertNoPiiText(text: string, fieldName?: string): void;
export function validateAndEncodeLineItems(items: CheckoutLineItem[]): string;
export function decodeLineItems(encodedStr: string): Array<{ l: string; a: string; q?: number; k: 'item' | 'discount' | 'shipping' | 'tax' | 'fee' }>;
export function assertNoPiiFields(payload: unknown): void;
export function signCheckoutSessionToken(payload: Record<string, unknown>, sessionSecret: string): Promise<string>;
export function verifyCheckoutSessionToken(token: string, sessionSecret: string, opts?: { nowSec?: number; ignoreExpiry?: boolean }): Promise<any>;
export function decodeSodaxStellarAddress(raw: string): string;
export interface MerchantSettlementRails {
  classicSettlementAddress: string | null;
  vaultSettlementAddress: string | null;
  sodaxSettlementAddress: string | null;
  settlementAddress: string;
  dualRail: boolean;
}
export function resolveMerchantSettlementRails(record: { owner?: string; records?: Record<string, unknown> } | null | undefined): MerchantSettlementRails;
export function resolveMerchantSettlementAddress(record: { owner?: string; records?: Record<string, unknown> } | null | undefined): string;
export function extractFulfillmentClaimUrl(
  payloadOrText: unknown,
  expectedOrigin: string,
  opts?: { allowLocalhost?: boolean; allowedOrigins?: string[]; paymentResponseHeader?: string | null }
): string | null;
export function extractOrderStatusUrl(
  payloadOrText: unknown,
  expectedOrigin: string,
  opts?: { allowLocalhost?: boolean; allowedOrigins?: string[]; paymentResponseHeader?: string | null }
): string | null;
