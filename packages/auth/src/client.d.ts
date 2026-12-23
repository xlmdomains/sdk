import type { AuthMode } from './shared.js';
export { DEFAULT_AIRLOCK_URL, AUTH_MODES, XlmAuthError } from './shared.js';

export interface StartSignInOptions {
  clientDomain: string;
  mode?: AuthMode;
  redirectUri: string;
  nonce: string;
  state: string;
  loginHint?: string;
  minXldShares?: string | number | bigint;
  airlockUrl?: string;
  allowLocalhost?: boolean;
}

export interface CallbackParseSuccess {
  ok: true;
  signedXdr: string;
  state: string;
  domain: string;
  address: string;
  proofType?: 'sep0045' | 'siwe' | 'siws' | string;
  chain?: 'stellar_soroban' | 'evm' | 'solana' | string;
  message?: string;
  signature?: string;
  signatureScValXdr?: string;
  issuedAt?: number;
  expiresAt?: number;
}

export interface CallbackParseFailure {
  ok: false;
  code: string;
  error: string;
  state?: string;
  status?: number;
}

export declare function buildXlmSignInUrl(opts: StartSignInOptions): string;
export declare function startXlmSignIn(opts: StartSignInOptions): string;
export declare function parseXlmAuthCallback(opts?: { scrubHistory?: boolean; hash?: string }): CallbackParseSuccess | CallbackParseFailure;
export declare function handleXlmAuthCallback<T = Record<string, unknown>>(opts: {
  verifyEndpoint: string;
  scrubHistory?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<T | CallbackParseFailure>;
