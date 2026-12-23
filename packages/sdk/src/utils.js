import * as StellarSdk from '@stellar/stellar-sdk';

const RFC1035_LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

const textEncoder = new TextEncoder();

function concatBytes(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
}

/**
 * Computes the SHA-256 namehash node of a root `.xlm` domain or nested subdomain
 * (exact parity with Soroban Registry `set_subdomain`: root `SHA256("name.tld")`,
 * then recursive `SHA256(parent_node_32bytes || utf8(sub_label))`).
 * @param {string} domain - e.g. 'alice', 'alice.xlm', or 'scalp.alice.xlm'
 * @param {string} [tld='xlm']
 * @returns {Uint8Array} The 32-byte node hash bytes.
 */
export function computeNode(domain, tld = 'xlm') {
    const cleanTld = String(tld || 'xlm').trim().toLowerCase();
    if (!RFC1035_LABEL_RE.test(cleanTld)) {
        throw new Error(`Invalid TLD: '${tld}'`);
    }
    let clean = String(domain || '').trim().toLowerCase().replace(/\.+$/, '');
    const tldSuffix = `.${cleanTld}`;
    if (clean.endsWith(tldSuffix)) {
        clean = clean.slice(0, -tldSuffix.length);
    }
    const labels = clean.split('.').filter(Boolean);
    if (labels.length === 0) {
        throw new Error(`Invalid domain: '${domain}'`);
    }
    for (const label of labels) {
        if (!RFC1035_LABEL_RE.test(label)) {
            throw new Error(`Invalid RFC-1035 domain label '${label}' in '${domain}'`);
        }
    }
    let node = StellarSdk.hash(textEncoder.encode(`${labels[labels.length - 1]}.${cleanTld}`));
    for (let i = labels.length - 2; i >= 0; i--) {
        node = StellarSdk.hash(concatBytes(node, textEncoder.encode(labels[i])));
    }
    return node;
}

const LIVE_BASE_PRICES_USD = Object.freeze({
    1: 10,
    2: 16,
    3: 20,
    4: 25,
    5: 28,
});

const LIVE_OPERATOR_SPLIT_BPS = Object.freeze({
    1: 5000,
    2: 3500,
    3: 3000,
    4: 2600,
    5: 2500,
});

const LIVE_LENGTH_MULTIPLIER_BPS = Object.freeze({
    1: 150000,
    2: 75000,
    3: 50000,
    4: 25000,
});

/**
 * Calculates the exact live Soroban Registry pricing (1-5 years) for a domain registration or renewal.
 * @param {number} domainLength - Number of characters in the domain label (excluding .xlm).
 * @param {number} durationYears - Number of years to register/renew (1-5).
 * @returns {Object} { total: number, operator: number, vault: number, annualPriceUsd: number, baseOneYearUsd: number } The prices in USDC.
 */
export function getPrice(domainLength, durationYears = 1) {
    const len = Number(domainLength);
    const years = Number(durationYears);
    if (!Number.isInteger(len) || len < 1) {
        throw new Error(`Invalid domainLength: expected positive integer >= 1, got ${domainLength}`);
    }
    if (!Number.isInteger(years) || years < 1 || years > 5) {
        throw new Error(`Invalid durationYears: expected integer in [1, 5], got ${durationYears}`);
    }

    const multBps = len <= 4
        ? LIVE_LENGTH_MULTIPLIER_BPS[len]
        : (len >= 16 ? 5000 : 10000);

    const baseOneYearUsd = Number(((LIVE_BASE_PRICES_USD[1] * multBps) / 10000).toFixed(2));
    const totalUsd = Number(((LIVE_BASE_PRICES_USD[years] * multBps) / 10000).toFixed(2));
    const operatorUsd = Number(((totalUsd * LIVE_OPERATOR_SPLIT_BPS[years]) / 10000).toFixed(2));
    const vaultUsd = Number((totalUsd - operatorUsd).toFixed(2));
    const annualPriceUsd = Number((totalUsd / years).toFixed(2));

    return {
        total: totalUsd,
        operator: operatorUsd,
        vault: vaultUsd,
        annualPriceUsd,
        baseOneYearUsd,
    };
}
