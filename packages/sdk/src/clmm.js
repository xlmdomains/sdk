/**
 * ═══════════════════════════════════════════════════════════
 * XLM-DOMAINS — Concentrated Liquidity (CLMM) Math Engine
 * ═══════════════════════════════════════════════════════════
 *
 * Implements high-precision Uniswap V3 / Aquarius concentrated liquidity
 * math for Soroban CLMM pools:
 * - Tick <-> Price conversions with exact decimal normalization
 * - Tick spacing boundary alignment
 * - Curve token ratio balancing (Delta Y / Delta X)
 * - Capital efficiency multipliers vs classic AMMs
 * - Preset range calculators (Full, Wide, Medium, Tight, Single-Sided)
 * - Histogram reconstruction from on-chain tick maps
 */

export const TICK_BASE = 1.0001;
export const MIN_TICK = -887220;
export const MAX_TICK = 887220;
export const DEFAULT_TICK_SPACING = 60;

/**
 * Align a tick to the nearest valid spacing boundary below it.
 * @param {number} tick - Raw integer tick
 * @param {number} spacing - Pool tick spacing (e.g. 60)
 * @returns {number} Aligned tick
 */
export function alignTick(tick, spacing = DEFAULT_TICK_SPACING) {
    const remainder = ((tick % spacing) + spacing) % spacing;
    return tick - remainder;
}

/**
 * Convert an integer tick to human-readable price: Token1 per Token0.
 * In SODA / XLD: Token0 is SODA, Token1 is XLD, so Price = XLD per 1 SODA.
 * @param {number} tick - Integer tick
 * @param {number} decimals0 - Decimals of token 0 (default 7)
 * @param {number} decimals1 - Decimals of token 1 (default 7)
 * @returns {number} Price as float
 */
export function tickToPrice(tick, decimals0 = 7, decimals1 = 7) {
    if (tick <= MIN_TICK) return 0;
    if (tick >= MAX_TICK) return Infinity;
    const rawPrice = Math.pow(TICK_BASE, tick);
    const decimalShift = Math.pow(10, decimals0 - decimals1);
    return rawPrice * decimalShift;
}

/**
 * Convert a human-readable price to the nearest valid aligned tick.
 * @param {number} price - Token1 per Token0 (XLD per SODA)
 * @param {number} spacing - Tick spacing (default 60)
 * @param {number} decimals0 - Decimals of token 0 (default 7)
 * @param {number} decimals1 - Decimals of token 1 (default 7)
 * @returns {number} Aligned integer tick within [MIN_TICK, MAX_TICK]
 */
export function priceToTick(price, spacing = DEFAULT_TICK_SPACING, decimals0 = 7, decimals1 = 7) {
    if (!price || price <= 0) return MIN_TICK;
    const decimalShift = Math.pow(10, decimals0 - decimals1);
    const rawPrice = price / decimalShift;
    const rawTick = Math.round(Math.log(rawPrice) / Math.log(TICK_BASE));
    const aligned = alignTick(rawTick, spacing);
    return Math.max(MIN_TICK, Math.min(MAX_TICK, aligned));
}

/**
 * Convert sqrtPriceX96 from pool slot0 into human price.
 * @param {bigint|string} sqrtPriceX96 - Slot0 sqrtPriceX96
 * @param {number} decimals0 - Decimals of token 0
 * @param {number} decimals1 - Decimals of token 1
 * @returns {number} Current price
 */
export function sqrtPriceX96ToPrice(sqrtPriceX96, decimals0 = 7, decimals1 = 7) {
    const sqrt = BigInt(sqrtPriceX96 || 0);
    if (sqrt === 0n) return 0;
    const Q96 = 2n ** 96n;
    const ratio = Number(sqrt) / Number(Q96);
    const rawPrice = ratio * ratio;
    const decimalShift = Math.pow(10, decimals0 - decimals1);
    return rawPrice * decimalShift;
}

/**
 * Compute the required ratio of Token1 (XLD) to Token0 (SODA) for a range [tickLower, tickUpper]
 * at currentTick.
 * Returns:
 * - { mode: 'both', ratio: number } if current price is inside range
 * - { mode: 'token0-only', ratio: 0 } if current price is below range (deposit 100% SODA)
 * - { mode: 'token1-only', ratio: Infinity } if current price is above range (deposit 100% XLD)
 * @param {number} currentTick
 * @param {number} tickLower
 * @param {number} tickUpper
 * @returns {{ mode: 'both'|'token0-only'|'token1-only', ratio: number }}
 */
export function computeTokenRatio(currentTick, tickLower, tickUpper) {
    if (currentTick <= tickLower) {
        return { mode: 'token0-only', ratio: 0 };
    }
    if (currentTick >= tickUpper) {
        return { mode: 'token1-only', ratio: Infinity };
    }

    const sqrtP = Math.pow(TICK_BASE, currentTick / 2);
    const sqrtPa = Math.pow(TICK_BASE, tickLower / 2);
    const sqrtPb = Math.pow(TICK_BASE, tickUpper / 2);

    const numerator = sqrtP * sqrtPb * (sqrtP - sqrtPa);
    const denominator = sqrtPb - sqrtP;

    if (denominator <= 0) {
        return { mode: 'token1-only', ratio: Infinity };
    }

    const ratio = numerator / denominator;
    return { mode: 'both', ratio };
}

/**
 * Given user input for one token, calculate the exact required amount for the other token.
 * @param {number} currentTick
 * @param {number} tickLower
 * @param {number} tickUpper
 * @param {number|null} amount0 - Token0 (SODA) amount entered
 * @param {number|null} amount1 - Token1 (XLD) amount entered
 * @returns {{ amount0: number, amount1: number, mode: string }}
 */
export function calculatePairedAmount(currentTick, tickLower, tickUpper, amount0, amount1) {
    const { mode, ratio } = computeTokenRatio(currentTick, tickLower, tickUpper);

    if (mode === 'token0-only') {
        return {
            amount0: amount0 || 0,
            amount1: 0,
            mode
        };
    }
    if (mode === 'token1-only') {
        return {
            amount0: 0,
            amount1: amount1 || 0,
            mode
        };
    }

    if (amount0 !== null && amount0 !== undefined && amount0 > 0) {
        return {
            amount0,
            amount1: amount0 * ratio,
            mode
        };
    }

    if (amount1 !== null && amount1 !== undefined && amount1 > 0) {
        return {
            amount0: ratio > 0 ? (amount1 / ratio) : 0,
            amount1,
            mode
        };
    }

    return { amount0: 0, amount1: 0, mode };
}

/**
 * Calculate the capital efficiency multiplier of concentrated range [tickLower, tickUpper]
 * compared to a standard constant-product full-range AMM (0 to infinity).
 * Formula: 1 / (1 - sqrt(PriceLower / PriceUpper))
 * @param {number} tickLower
 * @param {number} tickUpper
 * @returns {number} Multiplier (e.g. 1.0 to 300.0)
 */
export function calculateCapitalEfficiency(tickLower, tickUpper) {
    if (tickLower <= MIN_TICK && tickUpper >= MAX_TICK) {
        return 1.0;
    }
    const deltaTick = tickUpper - tickLower;
    if (deltaTick <= 0) return 1.0;

    // sqrt(Pa / Pb) = 1.0001^( (tickLower - tickUpper)/2 ) = 1.0001^(-deltaTick/2)
    const sqrtRatio = Math.pow(TICK_BASE, -deltaTick / 2);
    const denom = 1 - sqrtRatio;
    if (denom <= 0.00001) return 1000.0;
    const efficiency = 1 / denom;
    return Math.min(1000.0, Math.max(1.0, efficiency));
}

/**
 * Preset price range configurations.
 * Each preset returns { tickLower, tickUpper, name, subtitle, efficiency }
 * @param {number} currentTick
 * @param {number} spacing - Tick spacing (default 60)
 * @returns {Array<Object>} List of presets
 */
export function getRangePresets(currentTick, spacing = DEFAULT_TICK_SPACING) {
    const currentPrice = tickToPrice(currentTick);
    const alignedCurrent = alignTick(currentTick, spacing);

    // Full Range: All ticks
    const fullLower = MIN_TICK;
    const fullUpper = MAX_TICK;

    // Wide: -50% to +100% (0.5x to 2.0x current price)
    const wideLower = priceToTick(currentPrice * 0.5, spacing);
    const wideUpper = priceToTick(currentPrice * 2.0, spacing);

    // Medium: -20% to +20% (0.8x to 1.2x current price)
    const medLower = priceToTick(currentPrice * 0.8, spacing);
    const medUpper = priceToTick(currentPrice * 1.2, spacing);

    // Tight: -5% to +5% (0.95x to 1.05x current price)
    const tightLower = priceToTick(currentPrice * 0.95, spacing);
    const tightUpper = priceToTick(currentPrice * 1.05, spacing);

    // Bull: 0% to +50% (Deposit only XLD to buy SODA as price rises/dips)
    const bullLower = alignedCurrent;
    const bullUpper = priceToTick(currentPrice * 1.5, spacing);

    // Bear: -50% to 0% (Deposit only SODA to sell SODA as price rises)
    const bearLower = priceToTick(currentPrice * 0.5, spacing);
    const bearUpper = alignedCurrent;

    return [
        {
            id: 'full',
            name: 'Full Range',
            badge: 'Classic AMM',
            desc: 'Covers 0 to ∞. Never goes out of range. Zero management.',
            tickLower: fullLower,
            tickUpper: fullUpper,
            priceLower: 0,
            priceUpper: Infinity,
            efficiency: 1.0
        },
        {
            id: 'wide',
            name: 'Wide Range',
            badge: 'Low Maintenance',
            desc: '-50% to +100% buffer. Broad coverage against market swings.',
            tickLower: wideLower,
            tickUpper: wideUpper,
            priceLower: tickToPrice(wideLower),
            priceUpper: tickToPrice(wideUpper),
            efficiency: calculateCapitalEfficiency(wideLower, wideUpper)
        },
        {
            id: 'medium',
            name: 'Medium Range',
            badge: 'Balanced Yield',
            desc: '±20% around spot. Sweet spot for active liquidity providers.',
            tickLower: medLower,
            tickUpper: medUpper,
            priceLower: tickToPrice(medLower),
            priceUpper: tickToPrice(medUpper),
            efficiency: calculateCapitalEfficiency(medLower, medUpper)
        },
        {
            id: 'tight',
            name: 'Tight Range',
            badge: 'Max Fee Capture',
            desc: '±5% around spot. Ultra-concentrated liquidity for highest APY.',
            tickLower: tightLower,
            tickUpper: tightUpper,
            priceLower: tickToPrice(tightLower),
            priceUpper: tickToPrice(tightUpper),
            efficiency: calculateCapitalEfficiency(tightLower, tightUpper)
        },
        {
            id: 'bull',
            name: 'Buy Dip (Bull)',
            badge: '100% XLD',
            desc: 'Spot to +50%. Deposits only XLD. Automatically accumulates SODA on dips.',
            tickLower: bullLower,
            tickUpper: bullUpper,
            priceLower: tickToPrice(bullLower),
            priceUpper: tickToPrice(bullUpper),
            efficiency: calculateCapitalEfficiency(bullLower, bullUpper)
        },
        {
            id: 'bear',
            name: 'Take Profit (Bear)',
            badge: '100% SODA',
            desc: '-50% to Spot. Deposits only SODA. Automatically sells into XLD as price rises.',
            tickLower: bearLower,
            tickUpper: bearUpper,
            priceLower: tickToPrice(bearLower),
            priceUpper: tickToPrice(bearUpper),
            efficiency: calculateCapitalEfficiency(bearLower, bearUpper)
        }
    ];
}

/**
 * Reconstructs a stepped liquidity depth distribution histogram from the on-chain tickMap.
 * @param {Object<string, string>} tickMap - e.g. { "-48900": "1615347920", "-34980": "-1615347920", ... }
 * @param {number} currentTick
 * @returns {Array<{ tickLower: number, tickUpper: number, priceLower: number, priceUpper: number, liquidity: number, isCurrent: boolean }>}
 */
export function buildLiquidityDistribution(tickMap, currentTick) {
    if (!tickMap || Object.keys(tickMap).length === 0) return [];

    const sortedTicks = Object.keys(tickMap)
        .map(t => parseInt(t, 10))
        .sort((a, b) => a - b);

    let runningLiquidity = 0n;
    const intervals = [];

    for (let i = 0; i < sortedTicks.length; i++) {
        const tick = sortedTicks[i];
        const netDelta = BigInt(tickMap[tick.toString()] || '0');
        runningLiquidity += netDelta;

        const nextTick = i + 1 < sortedTicks.length ? sortedTicks[i + 1] : tick + 3000;
        const liqNum = Math.max(0, Number(runningLiquidity) / 1e7);

        intervals.push({
            tickLower: tick,
            tickUpper: nextTick,
            priceLower: tickToPrice(tick),
            priceUpper: tickToPrice(nextTick),
            liquidity: liqNum,
            isCurrent: currentTick >= tick && currentTick < nextTick
        });
    }

    return intervals;
}
