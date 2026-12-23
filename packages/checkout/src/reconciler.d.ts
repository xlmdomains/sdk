export interface PendingSodaxOrder {
  orderId: string;
  sessionToken: string;
  merchantDomain?: string;
  merchantAddress: string;
  expectedAmount: string | number;
  expectedAsset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  intentHash?: string;
  hubAddress?: string;
  srcChain?: string;
  srcTxHash?: string;
  createdAtSec?: number;
  pendingDeadlineSec?: number;
}

export function reconcilePendingSodaxOrders(opts: {
  pendingOrders: PendingSodaxOrder[];
  sessionSecret: string;
  nullifierStore?: { claim?: (key: string, meta?: any) => Promise<boolean>; claimAtomic?: (keys: string[], meta?: any) => Promise<boolean> } | null;
  onIntentDiscovered?: ((order: PendingSodaxOrder, intentHash: string) => Promise<void> | void) | null;
  onOrderSettled?: ((order: PendingSodaxOrder, result: any) => Promise<void> | void) | null;
  onOrderExpired?: ((order: PendingSodaxOrder, reason: string) => Promise<void> | void) | null;
  sodaxApiUrl?: string;
  sonicRpcUrl?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  nowSec?: number;
  maxBatch?: number;
}): Promise<{
  processed: number;
  settled: Array<{ orderId: string; intentHash: string; dstTxHash: string }>;
  pending: Array<{ orderId: string; status: string }>;
  expired: Array<{ orderId: string; reason: string }>;
  errors: Array<{ orderId: string; code: string; message: string }>;
}>;
