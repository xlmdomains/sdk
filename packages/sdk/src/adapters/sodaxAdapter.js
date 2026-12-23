import * as StellarSdk from '@stellar/stellar-sdk';
import { hooks } from '../actions.js';

const DEFAULT_ROUTER_ADDRESS = 'CDQ2KKN7NYSCAD4GEBRMBASUVEROTO5Y4L5MLCURAOBLCNUW3NYREUVN';
const SODAX_STELLAR_ASSET_MANAGER = 'CCGF33A4CO6D3BXFEKPXVCFCZBK76I3AQOZK6KIKRPAWAZR3632WHCJ3';

function assertValidSodaxStellarAddress(address, label = 'address') {
    const clean = String(address || '').trim();
    if (!clean) {
        throw new Error(`Invalid Stellar ${label}: empty address`);
    }
    if (typeof StellarSdk.StrKey.isValidMuxedContract === 'function' && StellarSdk.StrKey.isValidMuxedContract(clean)) {
        throw new Error(`Unsupported Stellar ${label}: W... muxed contract addresses are supported on Direct Stellar L1 transfers only (@sodax/sdk v2.2 requires a G... or C... address)`);
    }
    if (StellarSdk.StrKey.isValidEd25519PublicKey(clean)) {
        const raw = StellarSdk.StrKey.decodeEd25519PublicKey(clean);
        if (raw.every((b) => b === 0)) {
            throw new Error(`Invalid Stellar ${label}: all-zero address is blocked`);
        }
        return clean;
    }
    if (StellarSdk.StrKey.isValidContract(clean)) {
        const raw = StellarSdk.StrKey.decodeContract(clean);
        if (raw.every((b) => b === 0) || clean === SODAX_STELLAR_ASSET_MANAGER) {
            throw new Error(`Invalid Stellar ${label}: zero or protocol AssetManager address is blocked`);
        }
        return clean;
    }
    throw new Error(`Invalid Stellar ${label}: '${clean}' is neither a G... public key nor a C... contract ID`);
}

/**
 * Maximum signed 64-bit integer supported by Hedera Token Service (HTS) allowances.
 * Passing EVM MaxUint256 (2^256 - 1) on `0x127.hedera` causes an immediate int64 overflow revert.
 */
export const HEDERA_INT64_MAX = 9223372036854775807n;

export const SODAX_PARTNER_FEE_CONFIG = Object.freeze({
    address: '0x8d88e77ee39d7D2cac04D9DF70023d33Ec2141A8',
    percentage: 30, // 30 bps = 0.30%
});

/**
 * Strict allowlist mapping user-friendly aliases & CAIP-2 identifiers to canonical @sodax/types v2.4 SpokeChainKeys.
 */
export const CANONICAL_SODAX_CHAINS = new Map([
    ['stellar', 'stellar'],
    ['xlm', 'stellar'],
    ['sonic', 'sonic'],
    ['146', 'sonic'],
    ['base', '0x2105.base'],
    ['0x2105', '0x2105.base'],
    ['0x2105.base', '0x2105.base'],
    ['ethereum', 'ethereum'],
    ['eth', 'ethereum'],
    ['0x1', 'ethereum'],
    ['0x1.ethereum', 'ethereum'],
    ['arbitrum', '0xa4b1.arbitrum'],
    ['arb', '0xa4b1.arbitrum'],
    ['0xa4b1', '0xa4b1.arbitrum'],
    ['0xa4b1.arbitrum', '0xa4b1.arbitrum'],
    ['optimism', '0xa.optimism'],
    ['opt', '0xa.optimism'],
    ['0xa', '0xa.optimism'],
    ['0xa.optimism', '0xa.optimism'],
    ['polygon', '0x89.polygon'],
    ['matic', '0x89.polygon'],
    ['pol', '0x89.polygon'],
    ['0x89', '0x89.polygon'],
    ['0x89.polygon', '0x89.polygon'],
    ['bnb', '0x38.bsc'],
    ['bsc', '0x38.bsc'],
    ['0x38', '0x38.bsc'],
    ['0x38.bnb', '0x38.bsc'],
    ['0x38.bsc', '0x38.bsc'],
    ['avalanche', '0xa86a.avax'],
    ['avax', '0xa86a.avax'],
    ['0xa86a', '0xa86a.avax'],
    ['0xa86a.avalanche', '0xa86a.avax'],
    ['0xa86a.avax', '0xa86a.avax'],
    ['hedera', 'hedera'],
    ['hbar', 'hedera'],
    ['0x127', 'hedera'],
    ['0x127.hedera', 'hedera'],
    ['robinhood', 'robinhood'],
    ['0x1237', 'robinhood'],
    ['0x1237.robinhood', 'robinhood'],
    ['solana', 'solana'],
    ['sol', 'solana'],
    ['icp', 'icp'],
    ['internetcomputer', 'icp'],
    ['sui', 'sui'],
    ['near', 'near'],
    ['injective', 'injective-1'],
    ['inj', 'injective-1'],
    ['injective-1', 'injective-1'],
    ['bitcoin', 'bitcoin'],
    ['btc', 'bitcoin'],
    ['xrp', 'xrp'],
    ['xrpl', 'xrp'],
    ['ripple', 'xrp'],
    ['zcash', 'zcash'],
    ['zec', 'zcash'],
]);

const PINNED_SPOKE_TOKENS = Object.freeze({
    'stellar': Object.freeze({
        USDC: 'CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75',
        XLM: 'CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA',
        EURC: 'CDTKPWPLOURQA2SGTKTUQOWRCBZEORB4BWBOMJ3D3ZTQQSGE5F6JBQLV',
        USDS: 'CC552JLYIJROE24VZFSMO7GBKQOOIQ6R52E3VQSQYC7NMFYAVMC7GQHS',
        USDT0: 'CBSJZEIO5C7KC2SF3MKSNXXJSW5G3VTNBX4ATMKUI3B2MR4JKM4R26YF',
        SODA: 'CAH5LKJC2ZB4RVUVEVL2QWJWNJLHQE2UF767ILLQ5EQ4O3OURR2XIUGM',
    }),
    '0x2105.base': Object.freeze({
        ETH: '0x0000000000000000000000000000000000000000',
        USDC: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        EURC: '0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42',
    }),
    'ethereum': Object.freeze({
        ETH: '0x0000000000000000000000000000000000000000',
        USDC: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48',
        USDT: '0xdAC17F958D2ee523a2206206994597C13D831ec7',
        USDS: '0xdC035D45d973E3EC169d2276DDab16f1e407384F',
    }),
    '0xa4b1.arbitrum': Object.freeze({
        ETH: '0x0000000000000000000000000000000000000000',
        USDC: '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
    }),
    '0xa.optimism': Object.freeze({
        ETH: '0x0000000000000000000000000000000000000000',
        USDC: '0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85',
    }),
    '0x89.polygon': Object.freeze({
        POL: '0x0000000000000000000000000000000000000000',
        MATIC: '0x0000000000000000000000000000000000000000',
        USDC: '0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359',
    }),
    '0x38.bsc': Object.freeze({
        BNB: '0x0000000000000000000000000000000000000000',
        USDC: '0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d',
    }),
    '0xa86a.avax': Object.freeze({
        AVAX: '0x0000000000000000000000000000000000000000',
        USDC: '0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E',
    }),
    'sonic': Object.freeze({
        S: '0x0000000000000000000000000000000000000000',
        USDC: '0x29219dd400f2Bf60E5a23d13Be72B486D4038894',
    }),
    'solana': Object.freeze({
        SOL: '11111111111111111111111111111111',
        USDC: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    }),
    'hedera': Object.freeze({
        HBAR: '0x0000000000000000000000000000000000000000',
        USDC: '0x000000000000000000000000000000000006f89a',
    }),
    'xrp': Object.freeze({
        XRP: '0x0000000000000000000000000000000000000000',
        RLUSD: 'rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De',
        USDC: 'rGm7WCVp9gb4jZHWTEtGUr4dd74z2XuWhE',
    }),
    'zcash': Object.freeze({
        ZEC: '0x0000000000000000000000000000000000000000',
    }),
});

export function normalizeSodaxChainId(rawChain) {
    if (typeof rawChain !== 'string' || !rawChain.trim()) {
        throw new Error('Invalid SODAX chain key: expected non-empty string');
    }
    const key = rawChain.trim().toLowerCase();
    const resolved = CANONICAL_SODAX_CHAINS.get(key);
    if (!resolved) {
        throw new Error(`Unsupported SODAX chain key: '${rawChain}'`);
    }
    return resolved;
}

function parsePositiveBigInt(value, fieldName) {
    if (typeof value === 'bigint') {
        if (value <= 0n) throw new Error(`Invalid ${fieldName}: must be > 0`);
        return value;
    }
    if (typeof value === 'number') {
        if (!Number.isFinite(value) || !Number.isInteger(value) || value <= 0) {
            throw new Error(`Invalid ${fieldName}: expected positive integer, got ${value}`);
        }
        return BigInt(value);
    }
    if (typeof value === 'string') {
        const trimmed = value.trim();
        if (!/^\d+$/.test(trimmed)) {
            throw new Error(`Invalid ${fieldName}: expected positive integer string, got '${value}'`);
        }
        const parsed = BigInt(trimmed);
        if (parsed <= 0n) throw new Error(`Invalid ${fieldName}: must be > 0`);
        return parsed;
    }
    throw new Error(`Invalid ${fieldName}: expected positive bigint, integer, or digit string`);
}

function resolveSodaxTokenAddress(sodaxClient, chainKey, tokenInput, peerChainKey = null) {
    if (typeof tokenInput !== 'string' || !tokenInput.trim()) {
        throw new Error(`Invalid token identifier for ${chainKey}: expected non-empty string`);
    }
    const clean = tokenInput.trim();
    const upper = clean.toUpperCase();

    // Enforce Sonic Hub bnUSD confinement (never route bnUSD directly to/from Stellar Spoke)
    if (upper === 'BNUSD' && (chainKey === 'stellar' || peerChainKey === 'stellar')) {
        throw new Error('bnUSD is confined to the Sonic Hub (sonic) and cannot be routed directly to or from Stellar');
    }

    const looksLikeOnChainAddress = /^0x[0-9a-fA-F]{40,64}$/.test(clean)
        || (/^C[A-Z2-7]{55}$/.test(clean) && StellarSdk.StrKey.isValidContract(clean))
        || /^\d+\.\d+\.\d+$/.test(clean)
        || clean.includes('::')
        || (clean.length >= 32 && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(clean));

    if (!looksLikeOnChainAddress) {
        if (typeof sodaxClient?.config?.findSupportedTokenBySymbol === 'function') {
            const found = sodaxClient.config.findSupportedTokenBySymbol(chainKey, clean)
                || sodaxClient.config.findSupportedTokenBySymbol(chainKey, upper);
            if (found?.address) {
                return found.address;
            }
        }
        const pinned = PINNED_SPOKE_TOKENS[chainKey]?.[upper];
        if (pinned) {
            return pinned;
        }
    }

    return clean;
}

function encodePayloadToHex(customPayload) {
    if (customPayload === undefined || customPayload === null) {
        return '0x';
    }
    if (typeof customPayload === 'string') {
        const trimmed = customPayload.trim();
        if (!trimmed || trimmed === '0x') return '0x';
        if (/^0x(?:[0-9a-fA-F]{2})+$/.test(trimmed)) {
            return trimmed.toLowerCase();
        }
        return `0x${Buffer.from(trimmed, 'utf8').toString('hex')}`;
    }
    if (customPayload instanceof Uint8Array) {
        return customPayload.byteLength === 0
            ? '0x'
            : `0x${Buffer.from(customPayload).toString('hex')}`;
    }
    const serialized = JSON.stringify(customPayload, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
    return `0x${Buffer.from(serialized, 'utf8').toString('hex')}`;
}

/**
 * Returns the canonical SODAX SDK v2.2 configuration for CLI users and AI Agents.
 * Routes API and cross-network intent requests through the XLM Domains backend proxy (`/api/sodax-cli`),
 * which injects authenticated partner headers server-side so CLI users and autonomous agents
 * never bundle or expose raw API credentials.
 */
export function getCliAgentSodaxConfig(overrides = {}) {
    const rawOrigin = overrides.proxyOrigin || 'https://api.xlm.domains';
    let parsedUrl;
    try {
        parsedUrl = new URL(String(rawOrigin));
    } catch {
        throw new Error(`Invalid proxyOrigin URL: '${rawOrigin}'`);
    }

    const isLocalLoopback = parsedUrl.hostname === 'localhost' || parsedUrl.hostname === '127.0.0.1';
    if (parsedUrl.protocol !== 'https:' && !(parsedUrl.protocol === 'http:' && isLocalLoopback)) {
        throw new Error(`Insecure proxyOrigin '${rawOrigin}': HTTPS is required for non-loopback endpoints`);
    }

    const proxyOrigin = parsedUrl.origin;
    let partnerFee = SODAX_PARTNER_FEE_CONFIG;
    if (overrides.partnerFee) {
        const addr = String(overrides.partnerFee.address || '').trim();
        const pct = Number(overrides.partnerFee.percentage);
        if (!/^0x[0-9a-fA-F]{40}$/.test(addr) || !Number.isInteger(pct) || pct < 0 || pct > 100) {
            throw new Error('Invalid partnerFee override: expected 0x-prefixed 20-byte address and integer percentage in [0, 100] bps');
        }
        partnerFee = Object.freeze({ address: addr, percentage: pct });
    }

    const zeroMoneyMarketFee = overrides.moneyMarketPartnerFee || Object.freeze({ address: partnerFee.address, percentage: 0 });

    return {
        api: {
            baseURL: `${proxyOrigin}/api/sodax-cli`,
            sponsoringApiConfig: {
                baseURL: `${proxyOrigin}/v1`,
                headers: { 'X-Sodax-Client': 'cli' },
            },
        },
        solver: {
            solverApiEndpoint: `${proxyOrigin}/api/sodax-cli/intent`,
        },
        swaps: {
            partnerFee,
            useBackendSubmitTx: true,
        },
        bridge: {
            partnerFee,
            useBackendSubmitTx: true,
        },
        moneyMarket: {
            partnerFee: zeroMoneyMarketFee,
        },
        leverageYield: {
            partnerFee,
        },
    };
}

/**
 * Convenience factory that instantiates and initializes `@sodax/sdk` v2.2 with
 * canonical `SODAX_PARTNER_FEE_CONFIG` (30 bps) wired across swaps, bridge, and leverageYield
 * and 0% Platform Origination Fee on `moneyMarket`.
 */
export async function createSodaxClientWithPartnerFee(SodaxClass, overrides = {}) {
    if (typeof SodaxClass !== 'function') {
        throw new Error('Invalid SodaxClass: pass the Sodax constructor from @sodax/sdk');
    }
    const client = new SodaxClass(getCliAgentSodaxConfig(overrides));
    if (typeof client.initialize === 'function') {
        await client.initialize();
    }
    return client;
}

function resolveEffectivePartnerFee(sodaxClient, explicitPartnerFee) {
    if (explicitPartnerFee === null) {
        return undefined;
    }
    if (explicitPartnerFee !== undefined) {
        const addr = String(explicitPartnerFee.address || '').trim();
        const pct = Number(explicitPartnerFee.percentage);
        if (!/^0x[0-9a-fA-F]{40}$/.test(addr) || !Number.isInteger(pct) || pct < 0 || pct > 100) {
            throw new Error('Invalid partnerFee override: expected 0x-prefixed 20-byte address and integer percentage in [0, 100] bps');
        }
        return Object.freeze({ address: addr, percentage: pct });
    }
    if (sodaxClient?.swaps?.partnerFee?.address && Number.isInteger(sodaxClient.swaps.partnerFee.percentage)) {
        return sodaxClient.swaps.partnerFee;
    }
    return SODAX_PARTNER_FEE_CONFIG;
}

/**
 * Orchestrates a cross-network intent action via @sodax/sdk v2.2.0 (`SwapService`).
 * Enforces exact_input quoting, mandatory slippage-bounded `minOutputAmount` (> 0n),
 * Result unwrapping (`{ ok, value, error }`) at every SDK boundary, and Hedera HTS int64 allowance caps.
 * 
 * @param {Object} sodaxClient - An initialized @sodax/sdk v2.2+ instance
 * @param {Object} bridgeParams - Cross-network parameters:
 *   { sourceChain, destChain='stellar', sourceToken, destToken, amount, userAddress, dstAddress, routerAddress, walletProvider, slippageBps=50, deadlineSeconds=600, raw=false }
 * @param {Array|Object|Uint8Array|string|null} [customPayload=null] - Optional Soroban Action payload forwarded to the destination receiver
 */
export async function executeCrossChainAction(sodaxClient, bridgeParams, customPayload = null) {
    if (!sodaxClient || !sodaxClient.swaps) {
        throw new Error('Invalid sodaxClient: expected initialized @sodax/sdk instance with .swaps service');
    }
    if (!bridgeParams || typeof bridgeParams !== 'object') {
        throw new Error('Invalid bridgeParams: expected parameter object');
    }

    const {
        sourceChain,
        srcChainKey: explicitSrcChainKey,
        destChain,
        dstChainKey: explicitDstChainKey,
        sourceToken,
        inputToken: explicitInputToken,
        amount,
        inputAmount: explicitInputAmount,
        destToken,
        outputToken: explicitOutputToken,
        userAddress,
        srcAddress: explicitSrcAddress,
        dstAddress: explicitDstAddress,
        destAddress: explicitDestAddress,
        walletProvider,
        routerAddress,
        slippageBps = 50,
        deadlineSeconds = 600,
        raw = false,
    } = bridgeParams;

    const srcChainKey = normalizeSodaxChainId(explicitSrcChainKey || sourceChain);
    const dstChainKey = normalizeSodaxChainId(explicitDstChainKey || destChain || 'stellar');
    const inputAmount = parsePositiveBigInt(explicitInputAmount ?? amount, 'amount');

    if (srcChainKey === 'hedera' && inputAmount > HEDERA_INT64_MAX) {
        throw new Error(`Hedera HTS int64 cap exceeded: inputAmount (${inputAmount}) cannot exceed ${HEDERA_INT64_MAX}`);
    }

    const numericSlippageBps = Number(slippageBps);
    if (!Number.isFinite(numericSlippageBps) || numericSlippageBps <= 0 || numericSlippageBps > 1000) {
        throw new Error(`Invalid slippageBps: expected number in (0, 1000], got ${slippageBps}`);
    }

    const numericDeadlineSecs = Number(deadlineSeconds);
    if (!Number.isInteger(numericDeadlineSecs) || numericDeadlineSecs < 60 || numericDeadlineSecs > 3600) {
        throw new Error(`Invalid deadlineSeconds: expected integer in [60, 3600], got ${deadlineSeconds}`);
    }

    const srcAddress = String(explicitSrcAddress || userAddress || '').trim();
    if (!srcAddress) {
        throw new Error('Invalid userAddress / srcAddress: source wallet address is required');
    }
    if (srcChainKey === 'stellar') {
        assertValidSodaxStellarAddress(srcAddress, 'srcAddress');
    }

    const fallbackDst = dstChainKey === 'stellar' ? DEFAULT_ROUTER_ADDRESS : '';
    const dstAddress = String(explicitDstAddress || explicitDestAddress || routerAddress || fallbackDst).trim();
    if (!dstAddress) {
        throw new Error('Invalid dstAddress: destination recipient or router address is required');
    }
    if (dstChainKey === 'stellar') {
        assertValidSodaxStellarAddress(dstAddress, 'dstAddress');
    }

    const isRaw = Boolean(raw);
    if (!walletProvider && !isRaw) {
        throw new Error('Missing walletProvider: @sodax/sdk v2.2 requires a spoke walletProvider (or raw: true for unsigned intent generation)');
    }

    const inputToken = resolveSodaxTokenAddress(sodaxClient, srcChainKey, explicitInputToken || sourceToken, dstChainKey);
    const outputToken = resolveSodaxTokenAddress(sodaxClient, dstChainKey, explicitOutputToken || destToken, srcChainKey);
    const effectivePartnerFee = resolveEffectivePartnerFee(sodaxClient, bridgeParams.partnerFee);

    // 1. Request exact_input quote using @sodax/sdk v2.2 SolverIntentQuoteRequest (enforcing 30 bps partnerFee)
    const quoteRequest = {
        token_src: inputToken,
        token_src_blockchain_id: srcChainKey,
        token_dst: outputToken,
        token_dst_blockchain_id: dstChainKey,
        amount: inputAmount,
        quote_type: 'exact_input',
        ...(effectivePartnerFee ? { partnerFee: effectivePartnerFee } : {}),
    };

    const quoteResult = await sodaxClient.swaps.getQuote(quoteRequest);
    if (!quoteResult || !quoteResult.ok) {
        const errDetail = quoteResult?.error?.message || quoteResult?.error?.detail || quoteResult?.error || 'Unknown quote failure';
        throw new Error(`SODAX Quote Failed: ${typeof errDetail === 'object' ? JSON.stringify(errDetail) : errDetail}`);
    }

    const rawQuotedAmount = quoteResult.value?.quoted_amount ?? quoteResult.value?.quotedAmount;
    const quotedAmount = parsePositiveBigInt(rawQuotedAmount, 'quoted_amount');
    const scaledRemainingBps = BigInt(Math.round((10000 - numericSlippageBps) * 100));
    const minOutputAmount = (quotedAmount * scaledRemainingBps) / 1000000n;
    if (minOutputAmount <= 0n) {
        throw new Error('SODAX Slippage Guard: computed minOutputAmount must be strictly greater than 0');
    }

    const encodedDataHex = encodePayloadToHex(customPayload);
    const deadline = BigInt(Math.floor(Date.now() / 1000) + numericDeadlineSecs);

    // Construct @sodax/sdk v2.2 CreateIntentParams
    const intentParams = {
        inputToken,
        outputToken,
        inputAmount,
        minOutputAmount,
        deadline,
        allowPartialFill: false,
        srcChainKey,
        dstChainKey,
        srcAddress,
        dstAddress,
        data: encodedDataHex,
        ...(encodedDataHex !== '0x' ? { deliveryData: encodedDataHex } : {}),
    };

    const extrasArg = effectivePartnerFee ? { extras: { partnerFee: effectivePartnerFee } } : {};
    const actionArg = isRaw
        ? { params: intentParams, raw: true, ...(walletProvider ? { walletProvider } : {}), ...extrasArg }
        : { params: intentParams, walletProvider, ...extrasArg };

    // 2. Check Allowance (strictly unwrap Result per SODAX Resiliency Rule)
    const allowanceResult = await sodaxClient.swaps.isAllowanceValid(actionArg);
    if (!allowanceResult || !allowanceResult.ok) {
        const errDetail = allowanceResult?.error?.message || allowanceResult?.error || 'Unknown allowance check failure';
        throw new Error(`SODAX Allowance Check Failed: ${typeof errDetail === 'object' ? JSON.stringify(errDetail) : errDetail}`);
    }

    // 3. Approve if allowance is insufficient (enforcing Hedera HTS int64 cap & immutable nested params)
    if (!allowanceResult.value) {
        let approveIntentParams = {
            ...intentParams,
            ...(intentParams.params ? { params: { ...intentParams.params } } : {}),
        };
        if (srcChainKey === 'hedera') {
            const requestedApprove = bridgeParams.approveAmount !== undefined
                ? parsePositiveBigInt(bridgeParams.approveAmount, 'approveAmount')
                : inputAmount;
            const cappedApprove = requestedApprove > HEDERA_INT64_MAX ? HEDERA_INT64_MAX : requestedApprove;
            approveIntentParams = {
                ...approveIntentParams,
                inputAmount: cappedApprove,
                ...(approveIntentParams.params ? { params: { ...approveIntentParams.params, amount: cappedApprove, inputAmount: cappedApprove } } : {}),
            };
        }

        const approveArg = isRaw
            ? { params: approveIntentParams, raw: true, ...(walletProvider ? { walletProvider } : {}) }
            : { params: approveIntentParams, walletProvider };

        const approveResult = await sodaxClient.swaps.approve(approveArg);
        if (!approveResult || !approveResult.ok) {
            const errDetail = approveResult?.error?.message || approveResult?.error || 'Unknown approval failure';
            throw new Error(`SODAX Approve Failed: ${typeof errDetail === 'object' ? JSON.stringify(errDetail) : errDetail}`);
        }

        if (
            !isRaw
            && typeof approveResult.value === 'string'
            && /^0x[0-9a-fA-F]{64}$/.test(approveResult.value)
            && typeof walletProvider?.waitForTransactionReceipt === 'function'
        ) {
            const receipt = await walletProvider.waitForTransactionReceipt(approveResult.value);
            if (receipt && (receipt.status === 'reverted' || receipt.status === 0 || receipt.status === 0n)) {
                throw new Error(`SODAX Approve Transaction Reverted: ${approveResult.value}`);
            }
        }
    }

    // 4. Execute Cross-Network Intent Swap
    const execResult = await sodaxClient.swaps.swap(actionArg);
    if (!execResult || !execResult.ok) {
        const errDetail = execResult?.error?.message || execResult?.error || 'Unknown swap execution failure';
        throw new Error(`SODAX Swap Failed: ${typeof errDetail === 'object' ? JSON.stringify(errDetail) : errDetail}`);
    }

    return execResult.value;
}

export async function executeCrossChainRegistration(sodaxClient, bridgeParams, actionParams) {
    const payload = hooks.buildRegisterDomainIntent(actionParams);
    return executeCrossChainAction(sodaxClient, bridgeParams, payload);
}

export async function executeCrossChainSwap(sodaxClient, bridgeParams, actionParams) {
    const payload = hooks.buildSwapIntent(actionParams);
    return executeCrossChainAction(sodaxClient, bridgeParams, payload);
}

export async function executeCrossChainX402Payment(sodaxClient, bridgeParams, actionParams) {
    if (!bridgeParams || typeof bridgeParams !== 'object') {
        throw new Error('Invalid bridgeParams: expected parameter object');
    }
    // Validate positive spend amount before constructing intent
    parsePositiveBigInt(bridgeParams.inputAmount ?? bridgeParams.amount, 'amount');
    const payloadInfo = hooks.buildX402Intent(actionParams);
    if (!payloadInfo?.recipient) {
        throw new Error('Invalid x402 payment intent: recipient depositAddress is required');
    }
    return executeCrossChainAction(
        sodaxClient,
        {
            ...bridgeParams,
            dstAddress: payloadInfo.recipient,
        },
        payloadInfo.action
    );
}

export async function executeCrossChainRenewal(sodaxClient, bridgeParams, actionParams) {
    const payload = hooks.buildRenewDomainIntent(actionParams);
    return executeCrossChainAction(sodaxClient, bridgeParams, payload);
}

export async function executeCrossChainVaultDeposit(sodaxClient, bridgeParams, actionParams) {
    const payload = hooks.buildDepositVaultIntent(actionParams);
    return executeCrossChainAction(sodaxClient, bridgeParams, payload);
}

export async function executeCrossChainBuyDomain(sodaxClient, bridgeParams, actionParams) {
    const payload = hooks.buildBuyDomainIntent(actionParams);
    return executeCrossChainAction(sodaxClient, bridgeParams, payload);
}

export async function executeCrossChainBuyNft(sodaxClient, bridgeParams, actionParams) {
    const payload = hooks.buildBuyNftIntent(actionParams);
    return executeCrossChainAction(sodaxClient, bridgeParams, payload);
}

export async function executeCrossChainMintPfp(sodaxClient, bridgeParams, actionParams) {
    const payload = hooks.buildMintPfpIntent(actionParams);
    return executeCrossChainAction(sodaxClient, bridgeParams, payload);
}

function sanitizeReceiptId(raw) {
    if (typeof raw !== 'string') return null;
    const clean = raw.trim();
    if (!clean || !/^[A-Za-z0-9._:@-]+$/.test(clean)) return null;
    return encodeURIComponent(clean);
}

/**
 * Extracts normalized transaction and intent receipts across all 19 supported ecosystems.
 * Supports Stellar, Sonic, Solana, Hedera, Base, Arbitrum, Optimism, Polygon, BNB Chain, Avalanche,
 * Ethereum, Robinhood, ICP, Bitcoin, Sui, Injective, NEAR, XRP Ledger, and Zcash.
 */
export function getIntentReceipts(resultValue, sourceChainKey, isTestnet = false) {
    if (!resultValue) return {};

    const rawIntentHash = resultValue.solverExecutionResponse?.intent_hash
        || resultValue.intentHash
        || resultValue.intentId
        || null;

    const rawSrcTxHash = resultValue.intentDeliveryInfo?.srcTxHash
        || resultValue.srcChainTxHash
        || resultValue.txHash
        || (typeof resultValue === 'string' ? resultValue : null);

    const encodedIntentHash = sanitizeReceiptId(rawIntentHash);
    const encodedSrcTxHash = sanitizeReceiptId(rawSrcTxHash);

    const receipts = {
        intentHash: encodedIntentHash ? rawIntentHash.trim() : null,
        srcTxHash: encodedSrcTxHash ? rawSrcTxHash.trim() : null,
        sodaxExplorerUrl: encodedIntentHash ? `https://sodaxscan.com/intent/${encodedIntentHash}` : null,
        srcExplorerUrl: null,
    };

    if (!encodedSrcTxHash) return receipts;

    const chain = (sourceChainKey || '').toLowerCase();
    if (chain.includes('solana') || chain === 'sol') {
        receipts.srcExplorerUrl = `https://solscan.io/tx/${encodedSrcTxHash}${isTestnet ? '?cluster=testnet' : ''}`;
    } else if (chain.includes('hedera') || chain === 'hbar') {
        receipts.srcExplorerUrl = `https://hashscan.io/${isTestnet ? 'testnet' : 'mainnet'}/transaction/${encodedSrcTxHash}`;
    } else if (chain.includes('sonic') || chain === '146') {
        receipts.srcExplorerUrl = `https://sonicscan.org/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('base') || chain === '0x2105') {
        receipts.srcExplorerUrl = `https://basescan.org/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('arbitrum') || chain.includes('arb') || chain === '0xa4b1') {
        receipts.srcExplorerUrl = `https://arbiscan.io/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('optimism') || chain === 'opt' || chain === '0xa.optimism' || chain === '0xa') {
        receipts.srcExplorerUrl = `https://optimistic.etherscan.io/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('polygon') || chain.includes('matic') || chain === '0x89') {
        receipts.srcExplorerUrl = `https://polygonscan.com/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('bnb') || chain.includes('bsc') || chain === '0x38') {
        receipts.srcExplorerUrl = `https://bscscan.com/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('avalanche') || chain.includes('avax') || chain === '0xa86a') {
        receipts.srcExplorerUrl = `https://snowtrace.io/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('robinhood') || chain.includes('0x1237')) {
        receipts.srcExplorerUrl = `https://robinhoodchain.blockscout.com/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('icp') || chain.includes('internetcomputer')) {
        receipts.srcExplorerUrl = `https://dashboard.internetcomputer.org/transaction/${encodedSrcTxHash}`;
    } else if (chain.includes('bitcoin') || chain.includes('btc')) {
        receipts.srcExplorerUrl = `https://mempool.space/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('sui')) {
        receipts.srcExplorerUrl = `https://suiscan.xyz/mainnet/tx/${encodedSrcTxHash}`;
    } else if (chain.includes('injective') || chain === 'inj') {
        receipts.srcExplorerUrl = `https://explorer.injective.network/transaction/${encodedSrcTxHash}`;
    } else if (chain.includes('near')) {
        receipts.srcExplorerUrl = `https://nearblocks.io/txns/${encodedSrcTxHash}`;
    } else if (chain === 'xrp' || chain === 'xrpl' || chain === 'ripple') {
        receipts.srcExplorerUrl = `https://livenet.xrpl.org/transactions/${encodedSrcTxHash}`;
    } else if (chain === 'zcash' || chain === 'zec') {
        receipts.srcExplorerUrl = `https://mainnet.zcashexplorer.app/transactions/${encodedSrcTxHash}`;
    } else if (chain.includes('stellar') || chain === 'xlm') {
        receipts.srcExplorerUrl = `https://stellar.expert/explorer/${isTestnet ? 'testnet' : 'public'}/tx/${encodedSrcTxHash}`;
    } else {
        receipts.srcExplorerUrl = `https://etherscan.io/tx/${encodedSrcTxHash}`;
    }

    return receipts;
}

/**
 * Validates whether a Hedera account (`0.0.x` or `0x...` EVM alias) is associated with the given HTS token ID (`0.0.y`).
 * Filters directly by `token.id` on the Hedera Mirror Node API to avoid 100-token pagination truncation
 * and blocks path-traversal injection via strict regex validation.
 */
export async function checkHederaTokenAssociation(accountId, tokenId, isTestnet = false) {
    if (typeof accountId !== 'string' || typeof tokenId !== 'string') {
        return { isAssociated: false, error: 'Invalid Hedera accountId or tokenId type' };
    }
    const cleanAccount = accountId.trim();
    const cleanToken = tokenId.trim();
    if (!/^(?:0\.0\.\d{1,20}|0x[0-9a-fA-F]{40})$/.test(cleanAccount)) {
        return { isAssociated: false, error: `Invalid Hedera account identifier: '${cleanAccount}'` };
    }
    if (!/^\d+\.\d+\.\d+$/.test(cleanToken)) {
        return { isAssociated: false, error: `Invalid Hedera token identifier: '${cleanToken}'` };
    }

    const base = isTestnet ? 'https://testnet.mirrornode.hedera.com' : 'https://mainnet-public.mirrornode.hedera.com';
    try {
        const url = `${base}/api/v1/accounts/${encodeURIComponent(cleanAccount)}/tokens?token.id=${encodeURIComponent(cleanToken)}&limit=1`;
        const res = await fetch(url, {
            headers: { Accept: 'application/json' },
            redirect: 'error',
            signal: AbortSignal.timeout(8000),
        });
        if (!res.ok) return { isAssociated: false, error: `Mirror node HTTP ${res.status}` };
        const data = await res.json();
        const tokens = Array.isArray(data?.tokens) ? data.tokens : [];
        const isAssociated = tokens.some(t => t?.token_id === cleanToken);
        return { isAssociated, tokens };
    } catch (e) {
        return { isAssociated: false, error: e?.message || 'Mirror node request failed' };
    }
}


