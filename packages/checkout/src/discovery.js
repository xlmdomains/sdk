/**
 * Turnkey Zero-PII Agent Discovery handlers for `@xlmdomains/checkout/discovery`.
 * Auto-serves `/.well-known/x402.json`, `/llms.txt`, and an optional stateless read-only
 * `/mcp` discovery + challenge endpoint — keeping all buyer shipping PII strictly off
 * shared protocol rails and establishing the merchant as sole seller of record.
 */
import {
  CROSS_CHAIN_ACTION_ROUTER_ID,
  X402_NETWORK_ASSETS,
  XlmCheckoutError,
  assertNoPiiFields,
  assertSafeDiscoveryText,
  normalizeDomainInput,
  parseAmountToUnits,
  parseCanonicalPayUrl,
} from './shared.js';

function jsonReply(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=60',
      'Access-Control-Allow-Origin': '*',
      ...extraHeaders,
    },
  });
}

function normalizeCatalog(catalog = []) {
  if (!Array.isArray(catalog)) {
    throw new XlmCheckoutError('INVALID_CATALOG', 'catalog must be an array');
  }
  return catalog.map((item, idx) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw new XlmCheckoutError('INVALID_CATALOG', `Catalog item at index ${idx} must be an object`);
    }
    assertNoPiiFields(item);
    const sku = String(item.sku || item.id || '').trim();
    const name = String(item.name || item.title || '').trim();
    const description = String(item.description || '').trim();
    const category = String(item.category || 'general').trim();
    if (!sku || !/^[A-Za-z0-9._-]{1,64}$/.test(sku)) {
      throw new XlmCheckoutError('INVALID_CATALOG', `Invalid SKU identifier at index ${idx}`);
    }
    assertSafeDiscoveryText(name, 'catalog[].name');
    if (description) assertSafeDiscoveryText(description, 'catalog[].description');
    if (category) assertSafeDiscoveryText(category, 'catalog[].category');
    const unitPrice = String(item.priceUsdc ?? item.priceUsd ?? item.price ?? '').trim();
    parseAmountToUnits(unitPrice, 6);
    const currency = String(item.currency || 'USDC').trim().toUpperCase();
    return {
      sku,
      name,
      ...(description ? { description } : {}),
      category,
      price: unitPrice,
      currency,
      inStock: item.inStock !== false,
    };
  });
}

function normalizeShippingRules(shippingRules = []) {
  if (!Array.isArray(shippingRules)) {
    throw new XlmCheckoutError('INVALID_SHIPPING_RULES', 'shippingRules must be an array');
  }
  return shippingRules.map((r) => {
    assertNoPiiFields(r);
    const zone = String(r.zone || r.country || 'US').trim().toUpperCase();
    const method = String(r.method || 'standard').trim();
    const rate = String(r.rateUsdc ?? r.rate ?? '0').trim();
    const freeOver = r.freeOverUsdc !== undefined ? String(r.freeOverUsdc).trim() : null;
    assertSafeDiscoveryText(method, 'shippingRules[].method');
    return { zone, method, rateUsdc: rate, ...(freeOver ? { freeOverUsdc: freeOver } : {}) };
  });
}

function normalizeLoyaltyTiers(loyaltyTiers = []) {
  if (!Array.isArray(loyaltyTiers)) {
    throw new XlmCheckoutError('INVALID_LOYALTY_TIERS', 'loyaltyTiers must be an array');
  }
  return loyaltyTiers.map((tier, idx) => {
    if (!tier || typeof tier !== 'object' || Array.isArray(tier)) {
      throw new XlmCheckoutError('INVALID_LOYALTY_TIERS', `Loyalty tier at index ${idx} must be an object`);
    }
    assertNoPiiFields(tier);
    const id = String(tier.id || '').trim();
    const label = String(tier.label || '').trim();
    const requirement = String(tier.requirement || '').trim();
    const benefit = String(tier.benefit || '').trim();
    if (!id || !/^[A-Za-z0-9._-]{1,48}$/.test(id)) {
      throw new XlmCheckoutError('INVALID_LOYALTY_TIERS', `Invalid loyalty tier identifier at index ${idx}`);
    }
    assertSafeDiscoveryText(id, 'loyaltyTiers[].id');
    if (!label) {
      throw new XlmCheckoutError('INVALID_LOYALTY_TIERS', `Loyalty tier '${id}' requires a label`);
    }
    assertSafeDiscoveryText(label, 'loyaltyTiers[].label');
    if (requirement) assertSafeDiscoveryText(requirement, 'loyaltyTiers[].requirement');
    if (benefit) assertSafeDiscoveryText(benefit, 'loyaltyTiers[].benefit');
    return {
      id,
      label,
      ...(requirement ? { requirement } : {}),
      ...(benefit ? { benefit } : {}),
    };
  });
}

export function createMerchantDiscoveryHandlers({
  merchantDomain,
  merchantAddress,
  storeName,
  storeOrigin,
  catalog = [],
  shippingRules = [],
  x402Endpoint = '/api/x402/order',
  checkoutCreateEndpoint = '/api/checkout/session',
  mcpEndpoint = '/mcp',
  enableMcp = false,
  supportsPromoCode = false,
  supportsReferralCode = false,
  supportsAgentLoyalty = false,
  loyaltyTiers = [],
  accepts = ['stellar:pubnet', 'eip155:8453', 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'],
  quoteShipping = null,
  createOrderChallenge = null,
  allowLocalhost = false,
} = {}) {
  const norm = normalizeDomainInput(merchantDomain);
  const cleanStoreName = String(storeName || norm.rootDomain).trim();
  assertSafeDiscoveryText(cleanStoreName, 'storeName');
  const parsedOrigin = parseCanonicalPayUrl(storeOrigin, { allowLocalhost, allowQuery: false });
  const cleanCatalog = normalizeCatalog(catalog);
  const cleanShipping = normalizeShippingRules(shippingRules);
  const cleanLoyaltyTiers = normalizeLoyaltyTiers(loyaltyTiers);

  const railDescriptors = [];
  for (const net of accepts) {
    const cfg = X402_NETWORK_ASSETS[net];
    if (!cfg) continue;
    railDescriptors.push({
      network: cfg.network,
      scheme: net === 'stellar:pubnet' ? 'exact' : 'sodax-intent',
      asset: cfg.assets.USDC?.code || 'USDC',
      assetContract: cfg.assets.USDC?.contract || '',
      decimals: cfg.nativeDecimals,
      payTo: net === 'stellar:pubnet' ? String(merchantAddress || '') : CROSS_CHAIN_ACTION_ROUTER_ID,
      ...(net !== 'stellar:pubnet' ? { routingProtocol: 'SODAX cross-network solver execution' } : {}),
    });
  }

  const sellerDisclosure = `${cleanStoreName} (${norm.rootDomain}) operates independently as the sole seller of record responsible for order fulfillment, buyer PII isolation, taxes, refunds, and consumer compliance. Payment settlement uses non-custodial Stellar x402 / @stellar/mpp and SODAX cross-network solver rails with Zero-PII transport.`;

  const x402Manifest = {
    x402Version: 2,
    protocols: ['x402-v2', 'stellar-mpp', 'pay-with-xlm'],
    merchantDomain: norm.rootDomain,
    storeName: cleanStoreName,
    origin: parsedOrigin.origin,
    sellerOfRecord: cleanStoreName,
    zeroPiiPolicy: true,
    disclosure: sellerDisclosure,
    endpoints: {
      x402Order: `${parsedOrigin.origin}${x402Endpoint}`,
      checkoutSession: `${parsedOrigin.origin}${checkoutCreateEndpoint}`,
      llmsTxt: `${parsedOrigin.origin}/llms.txt`,
      ...(enableMcp ? { mcp: `${parsedOrigin.origin}${mcpEndpoint}` } : {}),
    },
    accepts: railDescriptors,
    catalogCount: cleanCatalog.length,
    capabilities: {
      promoCode: Boolean(supportsPromoCode),
      referralCode: Boolean(supportsReferralCode),
      agentLoyalty: Boolean(supportsAgentLoyalty),
    },
    ...(cleanLoyaltyTiers.length > 0 ? { loyaltyTiers: cleanLoyaltyTiers } : {}),
  };

  function buildLlmsTxt() {
    const capFlags = [
      supportsPromoCode ? '`promoCode`' : null,
      supportsReferralCode ? '`referralCode`' : null,
      supportsAgentLoyalty ? '`agentDomain` loyalty verification' : null,
    ].filter(Boolean);
    const lines = [
      `# ${cleanStoreName} (${norm.rootDomain}) — Agentic Commerce & x402 Discovery`,
      '',
      `> **Zero-PII & Seller-of-Record Disclosure:** ${sellerDisclosure}`,
      '',
      '## Payment & Protocol Rails',
      `- **x402 v2 Order Endpoint:** \`POST ${parsedOrigin.origin}${x402Endpoint}\` (emits \`PAYMENT-REQUIRED\` + \`WWW-Authenticate: Payment\`)`,
      `- **Accepted Networks:** ${railDescriptors.map((r) => `${r.network} (${r.scheme}, ${r.decimals} dec)`).join(', ')}`,
      '- **Cross-Network Settlement:** Powered by SODAX cross-network solver execution directly to the merchant Stellar USDC address.',
      '- **Browser Checkout Session:** `' + `${parsedOrigin.origin}${checkoutCreateEndpoint}` + '` (redirect-based Pay with `.xlm`).',
      ...(enableMcp ? [`- **Stateless Read-Only / Quoting MCP:** \`POST ${parsedOrigin.origin}${mcpEndpoint}\` (\`list_catalog\`, \`quote_shipping\`, \`create_order_challenge\`)`] : []),
      ...(capFlags.length > 0 ? [`- **Supported Agentic Quote Modifiers (Zero-PII):** ${capFlags.join(', ')}`] : []),
      ...(cleanLoyaltyTiers.length > 0
        ? [
            '',
            '## Agent & Member Loyalty Tiers',
            ...cleanLoyaltyTiers.map(
              (t) => `- \`${t.id}\` (${t.label})${t.requirement ? ` — ${t.requirement}` : ''}${t.benefit ? ` → ${t.benefit}` : ''}`
            ),
          ]
        : []),
      '',
      '## Catalog SKUs',
      ...cleanCatalog.map(
        (c) => `- \`${c.sku}\` — **${c.name}** — ${c.price} ${c.currency}${c.inStock ? ' (in stock)' : ' (out of stock)'}${c.description ? ` — ${c.description}` : ''}`
      ),
      '',
      '## Shipping Quote Rules',
      ...(cleanShipping.length > 0
        ? cleanShipping.map((s) => `- Zone \`${s.zone}\` (${s.method}): ${s.rateUsdc} USDC${s.freeOverUsdc ? ` (free >= ${s.freeOverUsdc} USDC)` : ''}`)
        : ['- Calculate via `quote_shipping` using coarse destination country/region only (never transmit street addresses in discovery URLs).']),
      '',
    ];
    return lines.join('\n');
  }

  async function handleWellKnownX402() {
    return jsonReply(x402Manifest);
  }

  async function handleLlmsTxt() {
    return new Response(buildLlmsTxt(), {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'public, max-age=60',
        'Access-Control-Allow-Origin': '*',
      },
    });
  }

  const mcpTools = [
    {
      name: 'list_catalog',
      description: `List active Zero-PII catalog SKUs and USDC pricing from ${norm.rootDomain}.`,
      inputSchema: {
        type: 'object',
        properties: {
          category: { type: 'string', description: 'Optional category filter' },
        },
      },
    },
    {
      name: 'quote_shipping',
      description: 'Quote shipping cost using coarse destination zone/country only (NO street address, email, or name PII).',
      inputSchema: {
        type: 'object',
        properties: {
          country: { type: 'string', description: 'ISO country code (e.g. US)' },
          region: { type: 'string', description: 'State or province code (e.g. NY)' },
          items: { type: 'array', description: 'Array of { sku, qty }' },
        },
        required: ['items'],
      },
    },
    {
      name: 'create_order_challenge',
      description: 'Generate an unsigned x402 v2 / @stellar/mpp quote challenge for selected SKUs (no buyer PII accepted).',
      inputSchema: {
        type: 'object',
        properties: {
          items: { type: 'array', description: 'Array of { sku, qty }' },
          country: { type: 'string' },
          region: { type: 'string' },
          promoCode: { type: 'string', description: 'Optional promotional code (Zero-PII, 1-32 safe chars)' },
          referralCode: { type: 'string', description: 'Optional affiliate .xlm domain or campaign tag (Zero-PII)' },
          agentDomain: { type: 'string', description: 'Optional buyer .xlm agent domain for loyalty tier quoting (cryptographically verified at settlement)' },
        },
        required: ['items'],
      },
    },
  ];

  async function handleMcp(req) {
    if (!enableMcp) {
      return jsonReply({ ok: false, code: 'MCP_DISABLED', error: 'Merchant MCP discovery is disabled' }, 404);
    }
    if (req.method === 'GET') {
      return jsonReply({
        name: `${norm.rootLabel}-store-mcp`,
        version: '0.1.0-beta.14',
        merchantDomain: norm.rootDomain,
        sellerOfRecord: cleanStoreName,
        zeroPiiPolicy: true,
        tools: mcpTools.map((t) => ({ name: t.name, description: t.description })),
      });
    }
    if (req.method !== 'POST') {
      return jsonReply({ ok: false, code: 'METHOD_NOT_ALLOWED', error: 'Use POST for JSON-RPC 2.0 MCP calls' }, 405);
    }
    const rpcReq = await req.json().catch(() => null);
    if (!rpcReq || typeof rpcReq !== 'object') {
      return jsonReply({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }, 400);
    }
    const { id = null, method, params = {} } = rpcReq;
    try {
      assertNoPiiFields(params);
      if (method === 'initialize') {
        return jsonReply({
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2024-11-05',
            serverInfo: { name: `${norm.rootLabel}-store-mcp`, version: '0.1.0-beta.14' },
            capabilities: { tools: {} },
          },
        });
      }
      if (method === 'ping') {
        return jsonReply({ jsonrpc: '2.0', id, result: {} });
      }
      if (method === 'tools/list') {
        return jsonReply({ jsonrpc: '2.0', id, result: { tools: mcpTools } });
      }
      if (method === 'tools/call') {
        const toolName = String(params?.name || '').trim();
        const args = params?.arguments || {};
        assertNoPiiFields(args);
        if (toolName === 'list_catalog') {
          const catFilter = String(args?.category || '').trim().toLowerCase();
          const filtered = catFilter
            ? cleanCatalog.filter((c) => c.category.toLowerCase() === catFilter)
            : cleanCatalog;
          return jsonReply({
            jsonrpc: '2.0',
            id,
            result: {
              content: [{
                type: 'text',
                text: JSON.stringify({ merchantDomain: norm.rootDomain, sellerOfRecord: cleanStoreName, items: filtered }, null, 2),
              }],
            },
          });
        }
        if (toolName === 'quote_shipping') {
          const quote = typeof quoteShipping === 'function'
            ? await quoteShipping(args, { catalog: cleanCatalog, shippingRules: cleanShipping })
            : {
                country: String(args?.country || 'US').toUpperCase(),
                region: String(args?.region || '').toUpperCase(),
                shippingUsdc: cleanShipping[0]?.rateUsdc || '0',
                method: cleanShipping[0]?.method || 'standard',
              };
          assertNoPiiFields(quote);
          return jsonReply({
            jsonrpc: '2.0',
            id,
            result: { content: [{ type: 'text', text: JSON.stringify(quote, null, 2) }] },
          });
        }
        if (toolName === 'create_order_challenge') {
          if (typeof createOrderChallenge !== 'function') {
            return jsonReply({
              jsonrpc: '2.0',
              id,
              result: {
                isError: true,
                content: [{ type: 'text', text: 'createOrderChallenge callback not configured; call x402Order endpoint directly.' }],
              },
            });
          }
          const normalizedArgs = { ...args };
          if (args?.promoCode !== undefined && args?.promoCode !== null && String(args.promoCode).trim() !== '') {
            const cleanPromo = String(args.promoCode).trim();
            if (!/^[A-Za-z0-9._-]{1,32}$/.test(cleanPromo)) {
              throw new XlmCheckoutError('INVALID_PROMO_CODE', 'promoCode must be 1-32 safe characters [A-Za-z0-9._-]');
            }
            assertSafeDiscoveryText(cleanPromo, 'promoCode');
            normalizedArgs.promoCode = cleanPromo;
          }
          if (args?.referralCode !== undefined && args?.referralCode !== null && String(args.referralCode).trim() !== '') {
            const cleanRef = String(args.referralCode).trim();
            if (!/^[A-Za-z0-9._-]{1,64}$/.test(cleanRef)) {
              throw new XlmCheckoutError('INVALID_REFERRAL_CODE', 'referralCode must be 1-64 safe characters [A-Za-z0-9._-]');
            }
            assertSafeDiscoveryText(cleanRef, 'referralCode');
            normalizedArgs.referralCode = cleanRef;
          }
          if (args?.agentDomain !== undefined && args?.agentDomain !== null && String(args.agentDomain).trim() !== '') {
            normalizedArgs.agentDomain = normalizeDomainInput(String(args.agentDomain)).fullDomain;
          }
          const challenge = await createOrderChallenge(normalizedArgs, { catalog: cleanCatalog, shippingRules: cleanShipping });
          assertNoPiiFields(challenge);
          return jsonReply({
            jsonrpc: '2.0',
            id,
            result: { content: [{ type: 'text', text: JSON.stringify(challenge, null, 2) }] },
          });
        }
        return jsonReply({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown MCP tool '${toolName}'` } }, 404);
      }
      return jsonReply({ jsonrpc: '2.0', id, error: { code: -32601, message: `Method '${method}' not found` } }, 404);
    } catch (err) {
      const invalidParamsCodes = new Set([
        'PII_FORBIDDEN',
        'UNSAFE_DISCOVERY_TEXT',
        'INVALID_PROMO_CODE',
        'INVALID_REFERRAL_CODE',
        'INVALID_DOMAIN',
      ]);
      const isInvalidParams = invalidParamsCodes.has(err?.code);
      return jsonReply({
        jsonrpc: '2.0',
        id,
        error: { code: isInvalidParams ? -32602 : -32000, message: err?.message || 'Discovery MCP error' },
      }, isInvalidParams ? 400 : 500);
    }
  }

  async function handleRequest(req) {
    const pathname = new URL(req.url).pathname;
    if (pathname === '/.well-known/x402.json') return handleWellKnownX402();
    if (pathname === '/llms.txt') return handleLlmsTxt();
    if (enableMcp && pathname === mcpEndpoint) return handleMcp(req);
    return null;
  }

  return {
    x402Manifest,
    handleWellKnownX402,
    handleLlmsTxt,
    handleMcp,
    handleRequest,
  };
}
