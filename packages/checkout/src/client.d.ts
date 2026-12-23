import type { CheckoutLineItem } from './shared.js';
export { DEFAULT_HOST_URL, DEFAULT_PAY_AIRLOCK_URL, SETTLEMENT_ASSETS, XlmCheckoutError } from './shared.js';

export function buildXlmCheckoutUrl(opts: {
  merchantDomain: string;
  orderId: string;
  amount: string | number;
  asset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  redirectUri: string;
  state: string;
  memo?: string;
  vaultSweep?: boolean;
  allowCrossChain?: boolean;
  items?: CheckoutLineItem[];
  airlockUrl?: string;
  allowLocalhost?: boolean;
}): string;

export function startXlmCheckout(opts: Parameters<typeof buildXlmCheckoutUrl>[0]): string;

export function openXlmCheckoutSheet(opts: Parameters<typeof buildXlmCheckoutUrl>[0] & { timeoutMs?: number }): {
  mode: 'popup' | 'redirect';
  url: string;
  close: () => void;
  promise: Promise<any>;
};

export function buildSep0007PayUri(opts: {
  destination: string;
  amount: string | number;
  asset?: 'USDC' | 'XLM' | 'EURC' | 'XLD';
  memo?: string;
  callbackUrl?: string;
}): string;

export function parseXlmCheckoutCallback(opts?: {
  scrubHistory?: boolean;
  hash?: string;
}): {
  ok: boolean;
  code?: string;
  error?: string;
  status?: string;
  txHash?: string;
  intentHash?: string;
  state?: string;
  orderId?: string;
  rail?: string;
  payer?: string;
  srcChain?: string;
  srcTxHash?: string;
  hubAddress?: string;
};

export function handleXlmCheckoutCallback(opts: {
  verifyEndpoint?: string;
  scrubHistory?: boolean;
  closeSheetOnComplete?: boolean;
  relayOnly?: boolean;
  fetchImpl?: typeof fetch;
}): Promise<any>;

export type X402FetchResponse = Response & {
  fulfillmentClaimUrl?: string;
  orderStatusUrl?: string;
};

export function fetchWithX402(
  url: string,
  fetchInit?: RequestInit,
  opts?: {
    airlockUrl?: string;
    redirectUri?: string;
    onSignX402Challenge?: (ctx: {
      challenge: Record<string, any>;
      accept: Record<string, any>;
      challengeToken: string;
      resolvedTerms: { amountDisplay: string; decimals: number; assetCode: string };
      url: string;
    }) => Promise<{ txHash?: string; intentHash?: string; payer?: string; challengeToken?: string }>;
    onFulfillmentClaimUrl?: (ctx: {
      fulfillmentClaimUrl: string;
      orderId: string;
      txHash: string;
      intentHash: string;
      merchantOrigin: string;
    }) => void | Promise<void>;
    onOrderStatusUrl?: (ctx: {
      orderStatusUrl: string;
      orderId: string;
      txHash: string;
      intentHash: string;
      merchantOrigin: string;
    }) => void | Promise<void>;
    headerFormat?: 'x402-v2' | 'mpp';
    fetchImpl?: typeof fetch;
    allowLocalhost?: boolean;
  }
): Promise<X402FetchResponse>;

export function openXlmRefuelSheet(opts: {
  target?: string;
  domain?: string;
  canisterId?: string;
  mode?: 'cycles' | 'endowment' | 'boost' | 'endow';
  fiat?: boolean;
  amountUsd?: number;
  cyclesTC?: number;
  state?: string;
  returnOrigin?: string;
  hostUrl?: string;
  allowLocalhost?: boolean;
  timeoutMs?: number;
}): {
  mode: 'popup' | 'redirect';
  url: string;
  close: () => void;
  promise: Promise<any>;
};
