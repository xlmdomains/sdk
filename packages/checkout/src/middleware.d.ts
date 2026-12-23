import type { CheckoutLineItem } from './shared.js';

export function createMemoryNullifierStore(maxEntries?: number): {
  claim: (key: string, meta?: Record<string, unknown>) => Promise<boolean>;
  claimAtomic: (keys: string[], meta?: Record<string, unknown>) => Promise<boolean>;
  has: (key: string) => Promise<boolean>;
};

export function createEdgeCheckoutHandlers(config: {
  merchantDomain: string;
  merchantAddress?: string;
  vaultAddress?: string;
  classicAddress?: string;
  requireVaultSettlement?: boolean;
  redirectUri: string;
  expectedOrigin?: string;
  sessionSecret: string;
  defaultAsset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  vaultSweep?: boolean;
  allowCrossChain?: boolean;
  allowLocalhost?: boolean;
  airlockUrl?: string;
  cookieName?: string;
  ttlSeconds?: number;
  nullifierStore?: {
    claim?: (key: string, meta?: any) => Promise<boolean>;
    claimAtomic?: (keys: string[], meta?: any) => Promise<boolean>;
    has?: (key: string) => Promise<boolean>;
  };
  resolveOrder?: (
    orderId: string,
    req: Request
  ) => Promise<{
    orderId?: string;
    amount: string | number;
    asset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
    merchantAddress?: string;
    merchantDomain?: string;
    requireVaultSettlement?: boolean;
    createdAtSec?: number;
    status?: string;
    txHash?: string;
    intentHash?: string;
    items?: CheckoutLineItem[];
  } | null>;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  onSettled?: (result: any, req: Request) => Promise<Response | void>;
  onPendingIntent?: ((pending: {
    orderId: string;
    merchantDomain: string;
    merchantAddress: string;
    expectedAmount: string | number;
    expectedAsset: string;
    intentHash: string;
    srcChain: string;
    srcTxHash: string;
    hubAddress: string;
    sessionToken: string;
    pendingDeadlineSec: number;
  }, req: Request) => Promise<void> | void) | null;
}): {
  handleCreateSession: (req: Request) => Promise<Response>;
  handleVerifyCallback: (req: Request) => Promise<Response>;
  handleX402Protected: (opts: {
    amount?: string | number;
    asset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
    getLatestLedger?: () => Promise<number>;
    handler: (req: Request, settlement: any) => Promise<Response>;
    resolveChallenge?: (req: Request) => Promise<Response | {
      amount: string | number;
      asset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
      orderId?: string;
      expectedPayers?: string[];
      promoCode?: string;
      referralCode?: string;
      agentDomain?: string;
      loyaltyTier?: string;
      quote?: Record<string, unknown>;
      enableBaseUsdc?: boolean;
      enableSolanaUsdc?: boolean;
    }>;
    expectedPayers?: string[];
    feeBumpEnabled?: boolean;
    feePayer?: string;
    facilitatorUrl?: string;
    enableBaseUsdc?: boolean;
    enableSolanaUsdc?: boolean;
    sodaxApiUrl?: string;
    sonicRpcUrl?: string;
    sodaxFeeBufferBps?: number;
  }) => (req: Request) => Promise<Response>;
  nullifierStore: ReturnType<typeof createMemoryNullifierStore>;
};
