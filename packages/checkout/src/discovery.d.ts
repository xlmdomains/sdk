export function createMerchantDiscoveryHandlers(opts: {
  merchantDomain: string;
  merchantAddress?: string;
  storeName?: string;
  storeOrigin: string;
  catalog?: Array<{
    sku: string;
    name: string;
    description?: string;
    category?: string;
    priceUsdc?: string | number;
    priceUsd?: string | number;
    price?: string | number;
    currency?: string;
    inStock?: boolean;
  }>;
  shippingRules?: Array<{
    zone?: string;
    country?: string;
    method?: string;
    rateUsdc?: string | number;
    rate?: string | number;
    freeOverUsdc?: string | number;
  }>;
  x402Endpoint?: string;
  checkoutCreateEndpoint?: string;
  mcpEndpoint?: string;
  enableMcp?: boolean;
  supportsPromoCode?: boolean;
  supportsReferralCode?: boolean;
  supportsAgentLoyalty?: boolean;
  loyaltyTiers?: Array<{
    id: string;
    label: string;
    requirement?: string;
    benefit?: string;
  }>;
  accepts?: string[];
  quoteShipping?: (args: any, ctx: { catalog: any[]; shippingRules: any[] }) => Promise<any> | any;
  createOrderChallenge?: (args: any, ctx: { catalog: any[]; shippingRules: any[] }) => Promise<any> | any;
  allowLocalhost?: boolean;
}): {
  x402Manifest: Record<string, any>;
  handleWellKnownX402: () => Promise<Response>;
  handleLlmsTxt: () => Promise<Response>;
  handleMcp: (req: Request) => Promise<Response>;
  handleRequest: (req: Request) => Promise<Response | null>;
};
