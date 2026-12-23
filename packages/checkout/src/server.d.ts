import type { BrandAccentToken, CheckoutLineItem } from './shared.js';
export {
  AGENT_FACTORY_CONTRACT_ID,
  XlmCheckoutError,
  SETTLEMENT_ASSETS,
  REGISTRY_CONTRACT_ID,
  VAULT_CONTRACT_ID,
  DEPOSIT_ROUTER_CONTRACT_ID,
  decodeSodaxStellarAddress,
  resolveMerchantSettlementAddress,
  resolveMerchantSettlementRails,
} from './shared.js';

export function createSorobanRpcClient(opts?: {
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
}): {
  call: (method: string, params: unknown) => Promise<any>;
  getLedgerEntries: (keys: string[]) => Promise<any>;
  getTransaction: (hash: string) => Promise<any>;
  getLatestLedger: () => Promise<any>;
  simulateTransaction: (transaction: string) => Promise<any>;
};

export function createCheckoutSession(opts: {
  merchantDomain: string;
  orderId: string;
  amount: string | number;
  asset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  redirectUri: string;
  sessionSecret: string;
  ttlSeconds?: number;
  vaultSweep?: boolean;
  allowCrossChain?: boolean;
  items?: CheckoutLineItem[];
  airlockUrl?: string;
  allowLocalhost?: boolean;
  nowSec?: number;
}): Promise<{
  sessionToken: string;
  state: string;
  orderId: string;
  authorizeUrl: string;
  memo: string;
  amount: string;
  amountStroops: string;
  asset: string;
  merchantDomain: string;
  expiresAt: number;
  allowLocalhost: boolean;
}>;

export function inspectPayConfig(domain: string, opts?: {
  tld?: string;
  registryId?: string;
  rpcUrls?: readonly string[];
  allowLocalhost?: boolean;
  allowGracePeriod?: boolean;
  nowSec?: number;
  fetchImpl?: typeof fetch;
}): Promise<any>;

export function buildSetPayOriginParams(opts: {
  domain: string;
  origins: string[] | string;
  callerAddress?: string;
  payConfig?: {
    defaultAsset?: string;
    vaultSweep?: boolean;
    brandName?: string;
    accentColor?: string | BrandAccentToken;
    theme?: 'auto' | 'light' | 'dark';
    copyMode?: 'crypto' | 'xlm';
  } | null;
  registryId?: string;
  allowLocalhost?: boolean;
}): Promise<any>;

export function verifyCheckoutSettlement(opts: {
  txHash: string;
  merchantDomain?: string;
  merchantAddress?: string;
  expectedAmount: string | number;
  expectedAsset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  expectedOrderId?: string;
  expectedMemo?: string;
  expectedMuxedId?: string | number | bigint | null;
  requireVaultSettlement?: boolean;
  maxAgeSeconds?: number;
  minCreatedAtSec?: number;
  sessionToken?: string;
  sessionSecret?: string;
  nullifierStore?: { claim: (key: string, meta?: any) => Promise<boolean> } | null;
  networkPassphrase?: string;
  registryId?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  nowSec?: number;
}): Promise<any>;

export function verifyCrossChainSodaxSettlement(opts: {
  sessionToken?: string;
  sessionSecret?: string;
  allowStatelessInspection?: boolean;
  allowExpiredSessionForPending?: boolean;
  pendingDeadlineSec?: number | null;
  intentHash: string;
  dstTxHash?: string;
  nullifierStore?: { claim?: (key: string, meta?: any) => Promise<boolean>; claimAtomic?: (keys: string[], meta?: any) => Promise<boolean> } | null;
  merchantDomain?: string;
  merchantAddress?: string;
  expectedAmount?: string | number;
  expectedAsset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  expectedOrderId?: string;
  sodaxApiUrl?: string;
  sonicRpcUrl?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  nowSec?: number;
}): Promise<any>;

export function createVaultAutoSweepTx(opts: {
  payerAddress: string;
  merchantAddress: string;
  asset?: 'USDC' | 'XLM' | 'EURC';
  amount: string | number;
  minUstryOut?: string | number;
  swapsChain?: string[];
  depositRouterId?: string;
  networkPassphrase?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  simulate?: boolean;
  maxResourceFeeStroops?: number | bigint;
}): Promise<{ unsignedXdr: string; depositRouterId: string; payer: string; recipient: string; asset: string; amountStroops: string }>;

export function createRefundXdr(opts: {
  merchantAddress: string;
  buyerAddress: string;
  amount: string | number;
  asset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  memo?: string;
  muxedId?: string | number | bigint | null;
  sequence?: string;
  networkPassphrase?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  simulate?: boolean;
  maxResourceFeeStroops?: number | bigint;
}): Promise<{
  unsignedXdr: string;
  amount: string;
  asset: string;
  destination: string;
  muxedDestination?: string | null;
  muxedId?: string | null;
  rail?: 'stellar_classic' | 'soroban_sac';
  sacId?: string;
}>;

export function createX402Challenge(opts: {
  resource: string;
  merchantDomain: string;
  merchantAddress?: string;
  vaultAddress?: string;
  classicAddress?: string;
  amount: string | number;
  asset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  orderId: string;
  latestLedger: number;
  ledgerBuffer?: number;
  challengeToken?: string;
  feeBumpEnabled?: boolean;
  feePayer?: string;
  facilitatorUrl?: string;
  enableBaseUsdc?: boolean;
  enableSolanaUsdc?: boolean;
  sodaxFeeBufferBps?: number;
  crossChainTtlSec?: number;
  nowSec?: number;
}): { status: 402; headers: Record<string, string>; payload: Record<string, any> };

export function parseX402PaymentHeader(headerValue: string): Record<string, any>;

export function resolveAgentDomainPayers(agentDomain: string, opts?: {
  registryId?: string;
  agentFactoryId?: string;
  xldSacId?: string;
  deductSellingLiabilities?: boolean;
  allowGracePeriod?: boolean;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  nowSec?: number;
}): Promise<{
  ok: true;
  domain: string;
  isSubdomain: boolean;
  owner: string;
  smartAccount: string | null;
  expectedPayers: string[];
  xldShares: string;
  xldAuthorized: boolean;
  expiresAt: number;
}>;

export function sponsorMerchantFeeBump(opts: {
  innerTxXdr: string;
  feePayerSecretKey: string;
  merchantAddress: string;
  expectedAmount: string | number;
  expectedAsset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  expectedOrderId?: string;
  maxOuterFeeStroops?: number;
  networkPassphrase?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
}): Promise<{ feeBumpXdr: string; txHash: string; feePayer: string }>;
