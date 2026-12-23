import * as StellarSdk from '@stellar/stellar-sdk';

/**
 * Helper hooks for cross-network intent builders (routing via independent solvers on the SODAX network)
 * targeting the Soroban CrossChainActionRouter.
 */

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function parseNonNegativeBigInt(value, fieldName) {
    if (typeof value === 'bigint') {
        if (value < 0n) {
            throw new Error(`Invalid ${fieldName}: expected non-negative integer, got ${value}`);
        }
        return value;
    }
    if (typeof value === 'number') {
        if (!Number.isFinite(value) || !Number.isInteger(value) || value < 0) {
            throw new Error(`Invalid ${fieldName}: expected non-negative integer, got ${value}`);
        }
        return BigInt(value);
    }
    if (typeof value === 'string') {
        const trimmed = value.trim();
        if (!/^\d+$/.test(trimmed)) {
            throw new Error(`Invalid ${fieldName}: expected non-negative integer string, got '${value}'`);
        }
        return BigInt(trimmed);
    }
    throw new Error(`Invalid ${fieldName}: expected non-negative bigint, integer, or digit string`);
}

function parsePositiveBigInt(value, fieldName) {
    const parsed = parseNonNegativeBigInt(value, fieldName);
    if (parsed <= 0n) {
        throw new Error(`Invalid ${fieldName}: must be strictly greater than 0`);
    }
    return parsed;
}

function validateStellarRecipient(address, fieldName = 'depositAddress') {
    if (typeof address !== 'string' || !address.trim()) {
        throw new Error(`Invalid ${fieldName}: expected valid Stellar G... or C... address`);
    }
    const clean = address.trim();
    const isValid = StellarSdk.StrKey.isValidEd25519PublicKey(clean)
        || StellarSdk.StrKey.isValidContract(clean);
    if (!isValid) {
        throw new Error(`Invalid ${fieldName}: '${clean}' is not a valid Stellar public key or contract ID`);
    }
    return clean;
}

/**
 * Builds the `Action` parameter for a RegisterDomain intent.
 * 
 * @param {Object} params
 * @param {string} params.domain - The domain name (e.g. 'sodax')
 * @param {string} params.tld - The top level domain (e.g. 'xlm')
 * @param {number} params.durationYears - Number of years to register
 * @param {Array<Object>} params.swapsChainToUsdc - Array of SwapSteps for USDC routing
 * @param {Array<Object>} params.swapsChainToUstry - Array of SwapSteps for USTRY routing
 * @param {bigint|number|string} params.minUstryOut - Minimum USTRY tokens expected out (slippage protection)
 * @returns {Array} The formatted Action parameter for the Soroban contract
 */
export function buildRegisterDomainIntent({
    domain,
    tld = 'xlm',
    durationYears = 1,
    swapsChainToUsdc = [],
    swapsChainToUstry = [],
    minUstryOut = 0n
}) {
    if (typeof domain !== 'string' || !domain.trim() || FORBIDDEN_PROTO_KEYS.has(domain.trim())) {
        throw new Error('Invalid domain: expected non-empty domain string');
    }
    if (!Number.isInteger(durationYears) || durationYears <= 0 || durationYears > 100) {
        throw new Error(`Invalid durationYears: expected integer in [1, 100], got ${durationYears}`);
    }
    // In Stellar SDK, enums with tuple variants are represented as an array
    // with the variant name as a string first, followed by the tuple arguments.
    // Our contract expects: Action::RegisterDomain(RegisterDomainArgs)
    return [
        "RegisterDomain",
        {
            domain: domain.trim(),
            tld: (tld || 'xlm').trim(),
            duration_years: durationYears,
            swaps_chain_to_usdc: swapsChainToUsdc,
            swaps_chain_to_ustry: swapsChainToUstry,
            min_ustry_out: parseNonNegativeBigInt(minUstryOut, 'minUstryOut')
        }
    ];
}

/**
 * Builds the `Action` parameter for a Swap intent.
 * 
 * @param {Object} params
 * @param {Array<Object>} params.swapsChain - Array of SwapSteps for routing
 * @param {string} params.tokenOut - The target token address
 * @param {bigint|number|string} params.minOut - Minimum tokens expected out (slippage protection)
 * @param {string} [params.referrer] - Optional partner referrer (.xlm domain or Stellar G/C address)
 * @param {number} [params.partnerFeeBps] - Optional atomic partner fee markup (integer 0..=100)
 * @returns {Array} The formatted Action parameter for the Soroban contract
 */
export function buildSwapIntent({
    swapsChain = [],
    tokenOut,
    minOut = 0n,
    referrer = undefined,
    partnerFeeBps = undefined
}) {
    if (typeof tokenOut !== 'string' || !tokenOut.trim()) {
        throw new Error('Invalid tokenOut: expected non-empty token contract address');
    }
    const payload = {
        swaps_chain: swapsChain,
        token_out: tokenOut.trim(),
        min_out: parseNonNegativeBigInt(minOut, 'minOut')
    };
    if (partnerFeeBps !== undefined) {
        const bps = Number(partnerFeeBps);
        if (!Number.isInteger(bps) || bps < 0 || bps > 100) {
            throw new Error(`Invalid partnerFeeBps (${partnerFeeBps}): expected integer 0..=100`);
        }
        payload.partner_fee_bps = bps;
    }
    if (referrer !== undefined && String(referrer).trim()) {
        payload.referrer = String(referrer).trim();
    }
    return [
        "Swap",
        payload
    ];
}

/**
 * Builds the `Action` parameter for an x402 Payment intent.
 * Used by AI agents to pay for paywalled API data via cross-network routing.
 * 
 * Under the hood this constructs a DepositVault action, routing the bridged
 * payment token into the yield vault on behalf of the API domain owner.
 * 
 * @param {Object} params
 * @param {string} params.depositAddress - The Stellar address of the API domain owner (from x402 challenge)
 * @param {string} params.paymentToken - The bridged token address the agent is paying with
 * @param {string} [params.targetToken] - The token the domain owner accepts (e.g. USDC address)
 * @param {Array<Object>} [params.swapsChain] - Array of SwapSteps to route paymentToken → targetToken
 * @param {bigint|number|string} [params.minOut] - Minimum tokens expected out (slippage protection)
 * @param {Object} [params.metadata] - Optional metadata about the x402 challenge
 * @param {string} [params.metadata.domain] - The .xlm domain being paid
 * @param {string} [params.metadata.endpoint] - The API endpoint that returned the 402
 * @param {string} [params.metadata.currency] - The requested currency (e.g. "USDC")
 * @param {number} [params.metadata.amount] - The requested amount in human units (must be > 0 and finite if provided)
 * @returns {Object} An object containing the Action intent, validated recipient, and metadata for audit trail
 */
export function buildX402Intent({
    depositAddress,
    paymentToken,
    targetToken,
    swapsChain = [],
    minOut = 0n,
    metadata = {}
}) {
    const cleanRecipient = validateStellarRecipient(depositAddress, 'depositAddress');
    const parsedMinOut = parseNonNegativeBigInt(minOut, 'minOut');

    let requestedAmount = null;
    if (metadata && metadata.amount !== undefined && metadata.amount !== null) {
        const numericAmount = Number(metadata.amount);
        if (!Number.isFinite(numericAmount) || numericAmount <= 0) {
            throw new Error(`Invalid x402 metadata.amount: expected finite positive number, got ${metadata.amount}`);
        }
        requestedAmount = numericAmount;
    }

    // x402 payments route through DepositVault — the domain owner receives
    // the payment as a vault deposit, which earns yield until claimed.
    const action = [
        "DepositVault",
        {
            swaps_chain: swapsChain,
            min_amount_out: parsedMinOut
        }
    ];

    return {
        action,
        recipient: cleanRecipient,
        token: paymentToken || targetToken || null,
        metadata: {
            type: "x402_payment",
            domain: metadata?.domain || null,
            endpoint: metadata?.endpoint || null,
            currency: metadata?.currency || null,
            requestedAmount
        }
    };
}

/**
 * Builds the `Action` parameter for a RenewDomain intent.
 * 
 * @param {Object} params
 * @param {Uint8Array|string} params.node - The domain node hash (32 bytes)
 * @param {number} params.durationYears - Number of years to renew
 * @param {Array<Object>} params.swapsChainToUsdc - Array of SwapSteps for USDC routing
 * @param {Array<Object>} params.swapsChainToUstry - Array of SwapSteps for USTRY routing
 * @param {bigint|number|string} params.minUstryOut - Minimum USTRY tokens expected out
 * @returns {Array} The formatted Action parameter for the Soroban contract
 */
export function buildRenewDomainIntent({
    node,
    durationYears = 1,
    swapsChainToUsdc = [],
    swapsChainToUstry = [],
    minUstryOut = 0n
}) {
    if (!node) {
        throw new Error('Invalid node: expected 32-byte domain node hash');
    }
    if (!Number.isInteger(durationYears) || durationYears <= 0 || durationYears > 100) {
        throw new Error(`Invalid durationYears: expected integer in [1, 100], got ${durationYears}`);
    }
    return [
        "RenewDomain",
        {
            node,
            duration_years: durationYears,
            swaps_chain_to_usdc: swapsChainToUsdc,
            swaps_chain_to_ustry: swapsChainToUstry,
            min_ustry_out: parseNonNegativeBigInt(minUstryOut, 'minUstryOut')
        }
    ];
}

/**
 * Builds the `Action` parameter for a DepositVault intent.
 * 
 * @param {Object} params
 * @param {Array<Object>} params.swapsChain - Array of SwapSteps for routing
 * @param {bigint|number|string} params.minAmountOut - Minimum tokens expected out
 * @returns {Array} The formatted Action parameter for the Soroban contract
 */
export function buildDepositVaultIntent({
    swapsChain = [],
    minAmountOut = 0n
}) {
    return [
        "DepositVault",
        {
            swaps_chain: swapsChain,
            min_amount_out: parseNonNegativeBigInt(minAmountOut, 'minAmountOut')
        }
    ];
}

/**
 * Builds the `Action` parameter for a BuyDomain intent (marketplace purchase).
 * 
 * @param {Object} params
 * @param {Uint8Array|string} params.node - The domain node hash (32 bytes)
 * @param {Array<Object>} params.swapsChain - Array of SwapSteps for routing
 * @param {bigint|number|string} params.minUstryOut - Minimum USTRY expected out
 * @param {bigint|number|string} params.maxXldAmount - Maximum XLD the buyer is willing to pay
 * @returns {Array} The formatted Action parameter for the Soroban contract
 */
export function buildBuyDomainIntent({
    node,
    swapsChain = [],
    minUstryOut = 0n,
    maxXldAmount
}) {
    if (!node) {
        throw new Error('Invalid node: expected 32-byte domain node hash');
    }
    return [
        "BuyDomain",
        {
            node,
            swaps_chain: swapsChain,
            min_ustry_out: parseNonNegativeBigInt(minUstryOut, 'minUstryOut'),
            max_xld_amount: parsePositiveBigInt(maxXldAmount, 'maxXldAmount')
        }
    ];
}

/**
 * Builds the `Action` parameter for a BuyNft intent (marketplace purchase).
 * 
 * @param {Object} params
 * @param {string} params.nftContract - The NFT contract address
 * @param {number} params.tokenId - The token ID being purchased
 * @param {Array<Object>} params.swapsChain - Array of SwapSteps for routing
 * @param {bigint|number|string} params.minUstryOut - Minimum USTRY expected out
 * @param {bigint|number|string} params.maxXldAmount - Maximum XLD the buyer is willing to pay
 * @returns {Array} The formatted Action parameter for the Soroban contract
 */
export function buildBuyNftIntent({
    nftContract,
    tokenId,
    swapsChain = [],
    minUstryOut = 0n,
    maxXldAmount
}) {
    if (typeof nftContract !== 'string' || !nftContract.trim()) {
        throw new Error('Invalid nftContract: expected non-empty contract address');
    }
    const isValidTokenId = typeof tokenId === 'bigint'
        ? tokenId >= 0n
        : (Number.isInteger(tokenId) && tokenId >= 0);
    if (!isValidTokenId) {
        throw new Error(`Invalid tokenId: expected non-negative integer or bigint, got ${tokenId}`);
    }
    return [
        "BuyNft",
        {
            nft_contract: nftContract.trim(),
            token_id: tokenId,
            swaps_chain: swapsChain,
            min_ustry_out: parseNonNegativeBigInt(minUstryOut, 'minUstryOut'),
            max_xld_amount: parsePositiveBigInt(maxXldAmount, 'maxXldAmount')
        }
    ];
}

/**
 * Builds the `Action` parameter for a MintPfp intent.
 * 
 * @param {Object} params
 * @param {string} params.uri - The IPFS URI of the PFP
 * @param {boolean} params.isPfp - Is it a PFP?
 * @param {boolean} params.isSoulbound - Is it soulbound?
 * @param {boolean} params.isGif - Is it a GIF?
 * @param {number} params.sizeTier - The size tier
 * @param {number} params.royaltyBps - Royalties in basis points
 * @param {Array<Object>} params.swapsChainToXld - Swaps chain to get XLD
 * @param {bigint|number|string} params.minXldOut - Minimum XLD out
 * @returns {Array} The formatted Action parameter for the Soroban contract
 */
export function buildMintPfpIntent({
    uri,
    isPfp = true,
    isSoulbound = false,
    isGif = false,
    sizeTier = 1,
    royaltyBps = 0,
    swapsChainToXld = [],
    minXldOut = 0n
}) {
    if (typeof uri !== 'string' || !uri.trim()) {
        throw new Error('Invalid uri: expected non-empty metadata URI');
    }
    if (!Number.isInteger(royaltyBps) || royaltyBps < 0 || royaltyBps > 10000) {
        throw new Error(`Invalid royaltyBps: expected integer in [0, 10000], got ${royaltyBps}`);
    }
    return [
        "MintPfp",
        {
            uri: uri.trim(),
            is_pfp: Boolean(isPfp),
            is_soulbound: Boolean(isSoulbound),
            is_gif: Boolean(isGif),
            size_tier: sizeTier,
            royalty_bps: royaltyBps,
            swaps_chain_to_xld: swapsChainToXld,
            min_xld_out: parseNonNegativeBigInt(minXldOut, 'minXldOut')
        }
    ];
}

const AUTH_ORIGIN_LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const AUTH_ORIGIN_IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Build validated parameters to anchor `records["auth_origin"]` via Soroban Registry `set_records`.
 * @param {object} params
 * @param {string} params.domain - Target `.xlm` domain or direct subdomain (e.g. `merchant.xlm` or `ops.merchant.xlm`)
 * @param {string | string[]} params.origins - Up to 5 canonical HTTPS origins or path-pinned callback URLs
 * @param {string} [params.tld='xlm'] - Domain TLD
 * @returns {{ contractId: string, method: string, domain: string, tld: string, key: string, value: string, origins: string[] }}
 */
export function buildSetAuthOriginParams({ domain, origins, tld = 'xlm' } = {}) {
    const cleanTld = String(tld || 'xlm').trim().toLowerCase();
    if (!AUTH_ORIGIN_LABEL_RE.test(cleanTld)) {
        throw new Error(`Invalid TLD: ${String(tld)}`);
    }
    if (typeof domain !== 'string' || !domain.trim() || domain.trim().endsWith('.')) {
        throw new Error('domain must be a non-empty .xlm domain string without a trailing dot');
    }
    let cleanDomain = domain.trim().toLowerCase();
    const tldSuffix = `.${cleanTld}`;
    if (cleanDomain.endsWith(tldSuffix)) {
        cleanDomain = cleanDomain.slice(0, -tldSuffix.length);
    }
    const labels = cleanDomain.split('.');
    if (labels.length < 1 || labels.length > 2 || !labels.every((l) => AUTH_ORIGIN_LABEL_RE.test(l))) {
        throw new Error('domain must be a valid root .xlm name or direct subdomain (1-2 RFC-1035 labels)');
    }
    const fullDomain = `${cleanDomain}.${cleanTld}`;

    const rawEntries = Array.isArray(origins)
        ? origins
        : (typeof origins === 'string' ? origins.split(',') : []);
    const trimmedEntries = rawEntries.map((entry) => String(entry || '').trim()).filter(Boolean);
    if (trimmedEntries.length === 0) {
        throw new Error('origins must contain at least one canonical https:// origin or callback URL');
    }
    if (trimmedEntries.length > 5) {
        throw new Error('auth_origin supports at most 5 comma-separated origins');
    }

    const normalizedOrigins = [];
    const seen = new Set();
    for (const raw of trimmedEntries) {
        if (/[\x00-\x20\x7f*\\#@]/.test(raw)) {
            throw new Error(`Origin contains forbidden characters: ${raw}`);
        }
        const lower = raw.toLowerCase();
        if (lower.includes('..') || lower.includes('%2e') || lower.includes('%2f') || lower.includes('%5c')) {
            throw new Error(`Origin contains forbidden traversal sequence: ${raw}`);
        }
        let parsed;
        try {
            parsed = new URL(raw);
        } catch {
            throw new Error(`Malformed origin URL: ${raw}`);
        }
        const hostname = parsed.hostname.toLowerCase();
        if (parsed.protocol !== 'https:') {
            throw new Error(`auth_origin entries on mainnet must use https:// (got ${raw})`);
        }
        if (AUTH_ORIGIN_IPV4_RE.test(hostname) || hostname.startsWith('[')) {
            throw new Error(`IP literals are not allowed in auth_origin: ${raw}`);
        }
        if (parsed.username || parsed.password || parsed.hash || parsed.search) {
            throw new Error(`auth_origin entries cannot include credentials, query strings, or fragments: ${raw}`);
        }
        if (parsed.pathname.includes('//')) {
            throw new Error(`auth_origin pathname cannot contain double slashes: ${raw}`);
        }
        const canonical = parsed.pathname && parsed.pathname !== '/'
            ? `${parsed.origin.toLowerCase()}${parsed.pathname}`
            : parsed.origin.toLowerCase();
        if (!seen.has(canonical)) {
            seen.add(canonical);
            normalizedOrigins.push(canonical);
        }
    }

    const originsCsv = normalizedOrigins.join(',');
    if (new TextEncoder().encode(originsCsv).length > 512) {
        throw new Error('Comma-separated auth_origin value exceeds 512 bytes');
    }

    return {
        contractId: 'CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U',
        method: 'set_records',
        domain: fullDomain,
        tld: cleanTld,
        key: 'auth_origin',
        value: originsCsv,
        origins: normalizedOrigins
    };
}

export const hooks = {
    buildRegisterDomainIntent,
    buildSwapIntent,
    buildX402Intent,
    buildRenewDomainIntent,
    buildDepositVaultIntent,
    buildBuyDomainIntent,
    buildBuyNftIntent,
    buildMintPfpIntent,
    buildSetAuthOriginParams
};
