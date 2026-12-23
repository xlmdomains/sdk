import type { AuthMode } from './shared.js';
export { XlmAuthError, AUTH_MODES, REGISTRY_CONTRACT_ID, XLD_ISSUER, XLD_SAC_ID } from './shared.js';

export interface AuthChallenge {
  nonce: string;
  state: string;
  stateHashHex: string;
  issuedAt: number;
  expiresAt: number;
  clientDomain: string;
  mode: AuthMode;
  expectedOrigin: string;
  expectedRedirectUri: string;
}

export interface VerifyProofOptions {
  signedXdr: string;
  mode?: AuthMode;
  clientDomain: string;
  expectedOrigin: string;
  expectedRedirectUri: string;
  expectedNonce: string;
  expectedState: string;
  subjectDomain?: string;
  pinnedOwner?: string;
  minXldShares?: string | number | bigint;
  minSubdomainRegisteredAt?: number | bigint;
  allowGracePeriod?: boolean;
  allowSubdomains?: boolean;
  allowLocalhost?: boolean;
  thresholdLevel?: 'low' | 'med';
  deductSellingLiabilities?: boolean;
  networkPassphrase?: string;
  registryId?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  nowSec?: number;
}

export interface VerifiedXlmAuthResult {
  ok: true;
  sub: string;
  address: string;
  domain: string | null;
  node: string | null;
  tokenId: string | null;
  expiresAt: number | null;
  pfp: string | null;
  authEpoch: string | null;
  xldShares: string | null;
  clientDomain: string;
  expectedOrigin: string;
  mode: AuthMode;
  issuedAt: number;
  expiresAtChallenge: number;
  originWarning: string | null;
}

export declare function createAuthChallenge(opts: {
  clientDomain: string;
  mode?: AuthMode;
  expectedOrigin: string;
  expectedRedirectUri: string;
  ttlSeconds?: number;
  allowLocalhost?: boolean;
  nowSec?: number;
}): Promise<AuthChallenge>;

export declare function buildAuthChallengeXdr(opts: {
  signerG: string;
  expectedOrigin: string;
  digestHex64: string;
  issuedAt: number;
  expiresAt: number;
  networkPassphrase?: string;
}): string;

export interface VerifyMultichainProofOptions {
  chain: 'evm' | 'solana';
  chainId?: number;
  address: string;
  message: string;
  signature: string;
  mode?: AuthMode;
  clientDomain: string;
  expectedOrigin: string;
  expectedRedirectUri: string;
  expectedNonce: string;
  expectedState: string;
  issuedAt: number;
  expiresAt: number;
  minXldShares?: string | number | bigint;
  allowLocalhost?: boolean;
  networkPassphrase?: string;
  registryId?: string;
  rpcUrls?: readonly string[];
  evmRpcUrls?: Record<number, string>;
  fetchImpl?: typeof fetch;
  nowSec?: number;
}

export interface VerifiedMultichainAuthResult extends VerifiedXlmAuthResult {
  proofType: 'siwe' | 'siws';
  chain: 'evm' | 'solana';
}

export declare const AGENT_FACTORY_CONTRACT_ID: string;

export interface VerifySmartAccountProofOptions {
  smartAccountAddress: string;
  signatureScValXdr: string;
  mode?: AuthMode;
  clientDomain: string;
  expectedOrigin: string;
  expectedRedirectUri: string;
  expectedNonce: string;
  expectedState: string;
  issuedAt: number;
  expiresAt: number;
  subjectDomain?: string;
  pinnedOwner?: string;
  minXldShares?: string | number | bigint;
  deductSellingLiabilities?: boolean;
  minSubdomainRegisteredAt?: number | bigint;
  expectedPasskeyOrigin?: string;
  expectedPasskeyRpId?: string;
  allowGracePeriod?: boolean;
  allowSubdomains?: boolean;
  allowLocalhost?: boolean;
  networkPassphrase?: string;
  registryId?: string;
  agentFactoryId?: string;
  xldSacId?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  nowSec?: number;
}

export interface VerifiedSmartAccountAuthResult extends VerifiedXlmAuthResult {
  proofType: 'sep0045';
  chain: 'stellar_soroban';
}

export interface MemberPerksResult {
  ok: true;
  address: string;
  addressType: 'G' | 'C' | 'non_stellar';
  hasActiveXlm: boolean;
  primaryDomain: string | null;
  primaryDomainExpiresAt: number | null;
  primaryDomainPfp: string | null;
  vipSubdomain: string | null;
  hasVipSubdomain: boolean;
  xldShares: string;
  xldAuthorized: boolean;
  hasXld: boolean;
  meetsXldThreshold: boolean | null;
}

export declare function buildSacBalanceLedgerKeyB64(address: string, sacId?: string): string;
export declare function verifyXlmAuthProof(opts: VerifyProofOptions): Promise<VerifiedXlmAuthResult>;
export declare function verifyMultichainAuthProof(opts: VerifyMultichainProofOptions): Promise<VerifiedMultichainAuthResult>;
export declare function verifySmartAccountAuthProof(opts: VerifySmartAccountProofOptions): Promise<VerifiedSmartAccountAuthResult>;
export declare function fetchMemberPerks(opts: {
  address: string;
  merchantDomain?: string;
  subdomain?: string;
  minXldShares?: string | number | bigint | null;
  deductSellingLiabilities?: boolean;
  allowGracePeriod?: boolean;
  registryId?: string;
  agentFactoryId?: string;
  xldSacId?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  nowSec?: number;
}): Promise<MemberPerksResult>;
export declare function inspectAuthConfig(domain: string, opts?: {
  registryId?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  networkPassphrase?: string;
  nowSec?: number;
}): Promise<Record<string, unknown>>;
