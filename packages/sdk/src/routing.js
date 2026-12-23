import * as StellarSdk from '@stellar/stellar-sdk';

/**
 * Fetches the optimal multi-hop swap path and XDR from the Aquarius router API.
 * 
 * @param {string} tokenIn - The Soroban contract address of the input token.
 * @param {string} tokenOut - The Soroban contract address of the output token.
 * @param {string|number|BigInt} amountStroops - The amount in stroops (1e7).
 * @param {boolean} isExactOut - If true, the amount is the exact output desired. If false, it's the exact input.
 * @returns {Promise<Object>} An object containing the path, pools, swapsChainXdr (as ScVal), amountIn, and amountOut.
 */
const SDK_BANNED_SWAP_TOKENS = new Set([
    'CBAPZAZNNB4X3VPXV2LYA5RMV7XHXIVREES2GG7R5GUXDZ4R4CKOY4EU', // HITZ
    'CDJQXBQO5ICVQUPHZHW7SHOM56K2UNNPPAIXUUSA3XACEI6Q4JQLXNVI', // XCR
    'CBP7NO6F7FRDHSOFQBT2L2UWYIZ2PU76JKVRYAQTG3KZSQLYAOKIF2WB', // YieldBlox quarantined pool
]);
const SDK_BANNED_TOKEN_SYMBOLS = new Set(['USDY', 'DEJTRSY', 'DEJAAA', 'HITZ', 'XCR']);

export async function getOptimalPathAndQuote(tokenIn, tokenOut, amountStroops, isExactOut = false) {
    if (SDK_BANNED_TOKEN_SYMBOLS.has(String(tokenIn || '').toUpperCase()) || SDK_BANNED_TOKEN_SYMBOLS.has(String(tokenOut || '').toUpperCase())) {
        throw new Error('Aquarius router error: banned token symbol');
    }
    if (SDK_BANNED_SWAP_TOKENS.has(tokenIn) || SDK_BANNED_SWAP_TOKENS.has(tokenOut)) {
        throw new Error('Aquarius router error: banned token contract');
    }
    if (tokenIn === tokenOut) {
        return {
            path: [tokenIn],
            swapsChainXdr: StellarSdk.xdr.ScVal.scvVec([]), // Empty swaps chain
            amountIn: BigInt(amountStroops),
            amountOut: BigInt(amountStroops)
        };
    }

    const endpoint = isExactOut ? '/api/external/v2/find-path-strict-receive/' : '/api/external/v2/find-path/';

    const response = await fetch(`https://amm-api.aqua.network${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            token_in_address: tokenIn,
            token_out_address: tokenOut,
            amount: Number(amountStroops),
            ignore_tokens: Array.from(SDK_BANNED_SWAP_TOKENS),
        })
    });

    const data = await response.json();
    if (!data.success) {
        throw new Error(`Aquarius router error: ${data.error || 'No path found'}`);
    }
    for (const addr of Array.isArray(data.tokens_addresses) ? data.tokens_addresses : []) {
        if (SDK_BANNED_SWAP_TOKENS.has(addr)) {
            throw new Error(`Aquarius router error: banned token ${addr} in route`);
        }
    }
    for (const pool of Array.isArray(data.pools) ? data.pools : []) {
        if (SDK_BANNED_SWAP_TOKENS.has(pool)) {
            throw new Error(`Aquarius router error: blacklisted pool ${pool} in route`);
        }
    }

    // Parse the pre-compiled XDR from Aquarius directly into an ScVal!
    const swapsChainXdr = StellarSdk.xdr.ScVal.fromXDR(data.swap_chain_xdr, 'base64');

    return {
        path: data.tokens_addresses,
        pools: data.pools,
        swapsChainXdr: swapsChainXdr,
        amountIn: isExactOut ? BigInt(data.amount_with_fee || data.amount) : BigInt(amountStroops),
        amountOut: isExactOut ? BigInt(amountStroops) : BigInt(data.amount_with_fee || data.amount)
    };
}

function validateSdkSplitStages(stages, tokenIn, tokenOut) {
    if (!Array.isArray(stages) || stages.length < 1 || stages.length > 4) {
        throw new Error('Aquarius split router error: invalid stages length');
    }
    let expectedIn = tokenIn;
    for (const stage of stages) {
        if (!Array.isArray(stage) || stage.length < 1 || stage.length > 4) {
            throw new Error('Aquarius split router error: invalid stage part count');
        }
        let shareSum = 0;
        let stageOut = null;
        for (const part of stage) {
            const share = Number(part?.share);
            if (!Number.isInteger(share) || share <= 0) {
                throw new Error('Aquarius split router error: invalid part share');
            }
            shareSum += share;
            const addrs = Array.isArray(part?.tokens_addresses) ? part.tokens_addresses : [];
            if (addrs.length < 2) {
                throw new Error('Aquarius split router error: malformed tokens_addresses');
            }
            for (const addr of addrs) {
                if (SDK_BANNED_SWAP_TOKENS.has(addr)) {
                    throw new Error(`Aquarius split router error: banned token ${addr} in route`);
                }
            }
            if (addrs[0] !== expectedIn) {
                throw new Error('Aquarius split router error: stage start token mismatch');
            }
            const partOut = addrs[addrs.length - 1];
            if (stageOut === null) {
                stageOut = partOut;
            } else if (stageOut !== partOut) {
                throw new Error('Aquarius split router error: stage output token mismatch');
            }
        }
        if (shareSum !== 10000 || !stageOut) {
            throw new Error('Aquarius split router error: stage shares must sum to 10000');
        }
        expectedIn = stageOut;
    }
    if (expectedIn !== tokenOut) {
        throw new Error('Aquarius split router error: final output token mismatch');
    }
}

/**
 * Fetches an optimal multi-path split swap plan and XDR from the Aquarius v2 split router API.
 *
 * @param {string} tokenIn - Soroban contract address of the input token.
 * @param {string} tokenOut - Soroban contract address of the output token.
 * @param {string|number|BigInt} amountStroops - Exact input amount in stroops (1e7).
 * @param {Object} [opts] - Optional settings (`resourceBudgetBps`, `providerFee`, `slippage`).
 * @returns {Promise<Object>} Split stages metadata, `stagesXdr` ScVal, `amountIn`, `amountOut`, `amountOutNet`, `amountOutMin`.
 */
export async function getOptimalSplitPathAndQuote(tokenIn, tokenOut, amountStroops, opts = {}) {
    const amountBig = BigInt(amountStroops);
    if (tokenIn === tokenOut) {
        return {
            stages: [],
            stagesXdr: StellarSdk.xdr.ScVal.scvVec([]),
            amountIn: amountBig,
            amountOut: amountBig,
            amountOutNet: amountBig,
            amountOutMin: amountBig,
            isMultiLeg: false,
        };
    }

    if (SDK_BANNED_TOKEN_SYMBOLS.has(String(tokenIn || '').toUpperCase()) || SDK_BANNED_TOKEN_SYMBOLS.has(String(tokenOut || '').toUpperCase())) {
        throw new Error('Aquarius split router error: banned token symbol');
    }
    if (SDK_BANNED_SWAP_TOKENS.has(tokenIn) || SDK_BANNED_SWAP_TOKENS.has(tokenOut)) {
        throw new Error('Aquarius split router error: banned token contract');
    }
    const payload = {
        token_in_address: tokenIn,
        token_out_address: tokenOut,
        amount: amountBig.toString(),
        resource_budget_bps: opts.resourceBudgetBps ?? 5000,
        ignore_tokens: Array.from(SDK_BANNED_SWAP_TOKENS),
    };
    if (opts.providerFee !== undefined && opts.providerFee !== null) {
        payload.provider_fee = String(opts.providerFee);
    }
    if (opts.slippage !== undefined && opts.slippage !== null) {
        payload.slippage = String(opts.slippage);
    }

    const response = await fetch('https://amm-api.aqua.network/api/external/v2/find-path-split/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
    });

    const data = await response.json();
    if (!data?.success || typeof data?.stages_xdr !== 'string') {
        throw new Error(`Aquarius split router error: ${data?.error || 'No split path found'}`);
    }
    validateSdkSplitStages(data.stages, tokenIn, tokenOut);

    return {
        stages: data.stages,
        stagesXdr: StellarSdk.xdr.ScVal.fromXDR(data.stages_xdr, 'base64'),
        amountIn: amountBig,
        amountOut: BigInt(String(data.amount_out || 0)),
        amountOutNet: BigInt(String(data.amount_out_net ?? data.amount_out ?? 0)),
        amountOutMin: BigInt(String(data.amount_out_min ?? data.amount_out ?? 0)),
        isMultiLeg: data.stages.length > 1 || data.stages[0].length > 1,
    };
}
