export declare const REGISTRY_CONTRACT_ID: string;
export declare const AGENT_FACTORY_CONTRACT_ID: string;
export declare const XLD_ISSUER: string;
export declare const XLD_SAC_ID: string;
export declare const MAINNET_PASSPHRASE: string;
export declare const DEFAULT_AIRLOCK_URL: string;
export declare const PASSKEY_ORIGIN: string;
export declare const PASSKEY_RP_ID: string;
export declare const DEFAULT_RPC_URLS: readonly string[];
export declare const AUTH_MODES: readonly ['owner', 'subdomain', 'any_xlm', 'any_wallet', 'minXldShares'];
export declare const MAX_CHALLENGE_TTL_SEC: number;
export declare const MIN_CHALLENGE_TTL_SEC: number;
export declare const MAX_CLOCK_SKEW_SEC: number;
export declare const MAX_RP_HOST_LEN: number;
export declare const MAX_AUTH_ORIGIN_ENTRIES: number;
export declare const MAX_AUTH_ORIGIN_BYTES: number;
export declare const GRACE_PERIOD_SEC: number;
export declare const SUBDOMAIN_COMMITMENT_TIER: number;

export type AuthMode = 'owner' | 'subdomain' | 'any_xlm' | 'any_wallet' | 'minXldShares';

export declare class XlmAuthError extends Error {
  code: string;
  details?: Record<string, unknown>;
  constructor(code: string, message: string, details?: Record<string, unknown>);
}

export interface NormalizedDomain {
  fullDomain: string;
  rootDomain: string;
  rootLabel: string;
  subLabel: string | null;
  isRoot: boolean;
  isSubdomain: boolean;
  labels: string[];
}

export interface ParsedAuthUrl {
  url: URL;
  origin: string;
  hostname: string;
  pathname: string;
  search: string;
  normalized: string;
  pathPinned: boolean;
  isPunycode: boolean;
}

export interface RedirectOriginMatch {
  ok: boolean;
  code?: string;
  reason?: string;
  normalizedRedirectUri?: string;
  origin?: string;
  hostname?: string;
  isPunycode?: boolean;
  pathPinned?: boolean;
  warning?: string | null;
}

export interface ChallengeDigestParams {
  networkPassphrase?: string;
  mode: AuthMode;
  clientDomain: string;
  expectedOrigin: string;
  expectedRedirectUri: string;
  subjectDomain?: string;
  signerG: string;
  nonce: string;
  stateHashHex: string;
  issuedAt: number | bigint;
  expiresAt: number | bigint;
}

export interface MerchantBrandConfig {
  brandName: string;
  accentToken: string;
  theme: 'auto' | 'light' | 'dark';
}

export declare const BRAND_ACCENT_PALETTE: Readonly<Record<string, Readonly<{ r: number; g: number; b: number }>>>;

export interface MultichainAuthMessageParams {
  chain: 'evm' | 'solana';
  address: string;
  clientDomain: string;
  expectedOrigin: string;
  expectedRedirectUri: string;
  nonce: string;
  stateHashHex: string;
  issuedAt: number | bigint;
  expiresAt: number | bigint;
}

export declare function bytesToHex(bytes: Uint8Array): string;
export declare function hexToBytes(hex: string): Uint8Array;
export declare function decodeBase58(str: string): Uint8Array;
export declare function encodeBase58(source: Uint8Array): string;
export interface SmartAccountAuthMessageParams {
  smartAccountAddress: string;
  clientDomain: string;
  expectedOrigin: string;
  expectedRedirectUri: string;
  nonce: string;
  stateHashHex: string;
  issuedAt: number | bigint;
  expiresAt: number | bigint;
  networkPassphrase?: string;
  mode?: AuthMode;
  subjectDomain?: string;
}

export declare function buildMultichainAuthMessage(params: MultichainAuthMessageParams): string;
export declare function buildSmartAccountAuthMessage(params: SmartAccountAuthMessageParams): string;
export declare function concatBytes(...arrays: Uint8Array[]): Uint8Array;
export declare function base64UrlEncode(bytes: Uint8Array): string;
export declare function base64UrlDecode(str: string): Uint8Array;
export declare function constantTimeEqual(a: string | Uint8Array, b: string | Uint8Array): boolean;
export declare function sha256Bytes(bytes: Uint8Array): Promise<Uint8Array>;
export declare function sha256Hex(input: Uint8Array | string): Promise<string>;
export declare function computeNodeAsync(domain: string, tld?: string): Promise<Uint8Array>;
export declare function normalizeDomainInput(raw: string, tld?: string): NormalizedDomain;
export declare function parseCanonicalAuthUrl(rawUrl: string, opts?: { allowLocalhost?: boolean; allowQuery?: boolean }): ParsedAuthUrl;
export declare function parseAndValidateAuthOrigins(rawCsv: string, opts?: { allowLocalhost?: boolean }): ParsedAuthUrl[];
export declare function matchRedirectUriAgainstAuthOrigin(redirectUri: string, rawAuthOriginCsv: string, opts?: { allowLocalhost?: boolean }): RedirectOriginMatch;
export declare function assertValidAuthMode(mode: string): AuthMode;
export declare function buildManageDataOpName(expectedOrigin: string): string;
export declare function encodeLengthPrefixedPreimage(params: ChallengeDigestParams): Uint8Array;
export declare function computeCanonicalChallengeDigest(params: ChallengeDigestParams): Promise<string>;
export declare function sanitizeBrandName(raw: string): string;
export declare function normalizeAccentToken(raw: string): string;
export declare function decodeMerchantBrandConfig(rawPayConfig: string): MerchantBrandConfig;
