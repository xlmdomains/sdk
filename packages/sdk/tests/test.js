import * as StellarSdk from '@stellar/stellar-sdk';
import { 
    XLMDomainsClient,
    MAINNET_CONTRACTS,
    getTokenDecimals,
    buildSwapIntent,
    resolveFederation,
    formatFederationMemo,
    tickToPrice, 
    priceToTick, 
    alignTick, 
    computeTokenRatio, 
    calculateCapitalEfficiency, 
    getRangePresets 
} from '../src/index.js';
import { runSodaxUnitTests } from './sodax.test.js';

const usdcSac = 'CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75';
const ustrySac = 'CBLV4ATSIWU67CFSQU2NVRKINQIKUZ2ODSZBUJTJ43VJVRSBTZYOPNUR';
const xldSac = 'CDNDPEI4X6NYKEVAIOH2T3AIVYOWY6LDT7RITBTT3XXTIETTUSATZQ7A';
const registryContract = 'CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U';
const vaultContract = 'CBMUXOGMG724UVTP54JGR447IDGA47NSRASBXQIWSEFEYB45YC4BIRIT';
const depositRouterContract = 'CB4KWCP7NTJ67PDRYHCYVUWWEF4TW5GZVTX4W52YANZLLJSJUZQX3ANT';

async function run() {
    console.log("Initializing XLMDomainsClient...");
    const client = new XLMDomainsClient({
        networkPassphrase: StellarSdk.Networks.PUBLIC,
        depositRouterId: depositRouterContract,
        registryId: registryContract,
        vaultId: vaultContract,
        usdcId: usdcSac,
        ustryId: ustrySac
    });

    const keypair = StellarSdk.Keypair.random();
    const account = new StellarSdk.Account(keypair.publicKey(), '1');

    console.log(`\nTesting buildRegisterTx with XLD payment...`);
    try {
        const tx = await client.buildRegisterTx({
            account,
            domain: 'testsdk',
            tld: 'xlm',
            durationYears: 1,
            paymentAssetId: xldSac,
            maxAmountInFloat: 100 // up to 100 XLD
        });
        console.log("Successfully built register tx!");
        console.log("Operations count:", tx.operations.length);
    } catch (e) {
        console.error("Failed buildRegisterTx:", e);
    }

    console.log(`\nTesting buildDepositTx with USDC payment...`);
    try {
        const tx = await client.buildDepositTx({
            account,
            paymentAssetId: usdcSac,
            amountInFloat: 10,
            slippageBps: 100
        });
        console.log("Successfully built deposit tx!");
        console.log("Operations count:", tx.operations.length);
    } catch (e) {
        console.error("Failed buildDepositTx:", e);
    }
    console.log(`\nTesting buildRenewTx with USDC payment...`);
    try {
        const tx = await client.buildRenewTx({
            account,
            domain: 'testsdk',
            tld: 'xlm',
            durationYears: 1,
            paymentAssetId: usdcSac,
            maxAmountInFloat: 15 // up to 15 USDC
        });
        console.log("Successfully built renew tx!");
        console.log("Operations count:", tx.operations.length);
    } catch (e) {
        console.error("Failed buildRenewTx:", e);
    }

    console.log(`\nTesting buildSetPrimaryDomainTx...`);
    try {
        const tx = await client.buildSetPrimaryDomainTx({
            account,
            domain: 'testsdk',
            tld: 'xlm'
        });
        console.log("Successfully built set_primary_domain tx!");
        console.log("Operations count:", tx.operations.length);
        if (tx.operations.length !== 1) throw new Error("Expected 1 operation");
    } catch (e) {
        console.error("Failed buildSetPrimaryDomainTx:", e);
        throw e;
    }

    console.log(`\nTesting live forward and reverse resolution on mainnet...`);
    try {
        const testDomain = (process.env.XLM_TEST_DOMAIN || 'scopuly').replace(/\.xlm$/i, '').toLowerCase();
        const resolved = await client.resolveDomain(testDomain, 'xlm');
        console.log(`- Forward resolved '${testDomain}.xlm' owner:`, resolved?.owner);
        if (!resolved?.owner) throw new Error(`Failed to forward resolve ${testDomain}.xlm`);

        const rev = await client.reverseResolve(resolved.owner);
        console.log("- Reverse resolved domain:", rev?.domain);
        console.log("- Reverse resolved owner match:", rev?.owner === resolved.owner);
        if (!rev || rev.domain !== `${testDomain}.xlm`) {
            throw new Error(`Reverse resolution failed or did not match ${testDomain}.xlm (got: ${rev?.domain})`);
        }
        console.log("Successfully verified bidirectional reverse resolution!");
    } catch (e) {
        console.error("Failed resolution test:", e);
        throw e;
    }

    console.log(`\nTesting Concentrated Liquidity (CLMM) Math Engine...`);
    const testPrice = 0.01165;
    const alignedTick = priceToTick(testPrice, 60);
    const convertedPrice = tickToPrice(alignedTick);
    const ratio = computeTokenRatio(-44520, -44580, -44460);
    const eff = calculateCapitalEfficiency(-44580, -44460);
    const presets = getRangePresets(-44520, 60);

    console.log(`- Aligned Tick for ${testPrice}: ${alignedTick} (multiple of 60: ${alignedTick % 60 === 0})`);
    console.log(`- Converted Back Price: ${convertedPrice.toFixed(6)}`);
    console.log(`- Curve Token Ratio: ${ratio.ratio.toFixed(4)} (mode: ${ratio.mode})`);
    console.log(`- Capital Efficiency: ${eff.toFixed(2)}x`);
    console.log(`- Presets generated: ${presets.length}`);
    if (alignedTick % 60 !== 0 || presets.length !== 6) {
        throw new Error("CLMM Math test assertions failed!");
    }
    console.log("Successfully verified Concentrated Liquidity (CLMM) Engine!");

    console.log(`\nTesting resolveFederation (Lightweight SEP-0002 resolver)...`);
    const scopulyRes = await resolveFederation('scopuly.xlm');
    console.log("- Forward resolved 'scopuly.xlm':", scopulyRes);
    if (!scopulyRes.ok || scopulyRes.address !== 'GAMEVCFWHK5GKXLFIZ5D7CY46ILZQJM4LUU6YDXNSUDJYOUVRSFGTQZQ' || scopulyRes.isContract !== false) {
        throw new Error(`resolveFederation failed for scopuly.xlm: ${JSON.stringify(scopulyRes)}`);
    }

    const scopulyRev = await resolveFederation('GAMEVCFWHK5GKXLFIZ5D7CY46ILZQJM4LUU6YDXNSUDJYOUVRSFGTQZQ');
    console.log("- Reverse resolved Scopuly account:", scopulyRev);
    if (!scopulyRev.ok || scopulyRev.stellarAddress !== 'scopuly*xlm.domains') {
        throw new Error(`resolveFederation reverse failed: ${JSON.stringify(scopulyRev)}`);
    }

    const notFoundRes = await resolveFederation('nonexistent123456.xlm');
    console.log("- 404 lookup for 'nonexistent123456.xlm':", notFoundRes);
    if (notFoundRes.ok || notFoundRes.status !== 'not_found') {
        throw new Error(`resolveFederation expected not_found: ${JSON.stringify(notFoundRes)}`);
    }

    const clientRes = await client.resolveFederation('scopuly.xlm');
    console.log("- Client method resolved 'scopuly.xlm':", clientRes.address);
    if (!clientRes.ok || clientRes.address !== 'GAMEVCFWHK5GKXLFIZ5D7CY46ILZQJM4LUU6YDXNSUDJYOUVRSFGTQZQ') {
        throw new Error(`client.resolveFederation failed for scopuly.xlm: ${JSON.stringify(clientRes)}`);
    }
    console.log("Successfully verified resolveFederation lightweight SEP-0002 resolver!");

    console.log(`\nTesting formatFederationMemo helper...`);
    const emptyMemo = formatFederationMemo(undefined, undefined);
    if (emptyMemo.type !== StellarSdk.MemoNone) {
        throw new Error("Expected MemoNone for undefined input");
    }

    const idMemo = formatFederationMemo('id', '9876543210123');
    if (idMemo.type !== StellarSdk.MemoID || idMemo.value !== '9876543210123') {
        throw new Error(`Failed to format id memo: ${JSON.stringify(idMemo)}`);
    }

    const textMemo = formatFederationMemo('text', 'invoice-9482');
    if (textMemo.type !== StellarSdk.MemoText || textMemo.value !== 'invoice-9482') {
        throw new Error(`Failed to format text memo: ${JSON.stringify(textMemo)}`);
    }

    // Base64 hash memo (SEP-0002 wire format)
    const base64Hash = '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=';
    const hashMemo = formatFederationMemo('hash', base64Hash);
    if (hashMemo.type !== StellarSdk.MemoHash || !(hashMemo.value instanceof Uint8Array) || hashMemo.value.length !== 32) {
        throw new Error(`Failed to format Base64 hash memo: ${JSON.stringify(hashMemo)}`);
    }

    // Hex fallback test
    const hexHash = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
    const hexMemo = formatFederationMemo('hash', hexHash);
    if (hexMemo.type !== StellarSdk.MemoHash || Buffer.from(hexMemo.value).toString('hex') !== hexHash) {
        throw new Error(`Failed to format Hex hash memo fallback: ${JSON.stringify(hexMemo)}`);
    }

    // Client method delegation test
    const clientMemo = client.formatFederationMemo('id', '12345');
    if (clientMemo.type !== StellarSdk.MemoID || clientMemo.value !== '12345') {
        throw new Error("Client method formatFederationMemo failed");
    }

    console.log("Successfully verified formatFederationMemo helper (ID, Text, Base64 Hash, Hex fallback)!");

    console.log(`\nTesting GlobalSwapRouter V2 SDK helpers (PYUSD/USDE/XAUM decimals, swap_routes, quarantine guards)...`);
    if (
        MAINNET_CONTRACTS.pyusd !== 'CCCRWH6Q3FNP3I2I57BDLM5AFAT7O6OF6GKQOC6SSJNDAVRZ57SPHGU2' ||
        MAINNET_CONTRACTS.usde !== 'CCNOV6XVI2O5BSTA3232GIRUQULDEBV7IWGKM6QKI6II5OIIQTU24JJN' ||
        MAINNET_CONTRACTS.xaum !== 'CC2RBGYNCFBCVENIDL5BFBWPH4OUZM2UA3OD2K2N54GLMWCC4KWPVAGO'
    ) {
        throw new Error('MAINNET_CONTRACTS missing pyusd/usde/xaum SAC addresses');
    }
    if (getTokenDecimals('XAUM') !== 9 || getTokenDecimals('USDC') !== 7 || getTokenDecimals(MAINNET_CONTRACTS.xaum) !== 9) {
        throw new Error('getTokenDecimals returned unexpected decimals');
    }
    const partnerG = StellarSdk.Keypair.random().publicKey();
    const mvTx = await client.buildMultiVenueSwapTx({
        account,
        tokenIn: 'USDC',
        tokenOut: 'XAUM',
        amountInRaw: 100_0000000n,
        minOutRaw: 1n,
        legs: [{
            weightBps: 10000,
            hops: [{
                venueKey: 'sushi_v3',
                poolId: 'CBFY4Q26RW5TYMWFFIVBP3CRMWHWNUD2GUFRQWNKRG4U53VELSSZ2OFQ',
                zeroForOne: true,
                hopOutContract: MAINNET_CONTRACTS.xaum,
            }],
        }],
        referrer: partnerG,
        partnerFeeBps: 25,
    });
    if (mvTx.operations.length !== 1) throw new Error('Expected 1 swap_routes operation');

    let badFeeCaught = false;
    try {
        await client.buildMultiVenueSwapTx({
            account,
            tokenIn: 'USDC',
            tokenOut: 'XLM',
            amountInRaw: 100_0000000n,
            minOutRaw: 1n,
            legs: [{ weightBps: 10000, hops: [{ venueKey: 'curve', poolId: MAINNET_CONTRACTS.usdc, i: 0, j: 1, hopOutContract: MAINNET_CONTRACTS.xlm }] }],
            referrer: partnerG,
            partnerFeeBps: 101,
        });
    } catch { badFeeCaught = true; }
    if (!badFeeCaught) throw new Error('Expected partnerFeeBps > 100 to throw');

    let quarantineCaught = false;
    try {
        await client.buildMultiVenueSwapTx({
            account,
            tokenIn: 'USDC',
            tokenOut: 'XLM',
            amountInRaw: 100_0000000n,
            minOutRaw: 1n,
            legs: [{ weightBps: 10000, hops: [{ venue: 'Phoenix DEX', venueKey: 'curve', poolId: MAINNET_CONTRACTS.usdc, i: 0, j: 1, hopOutContract: MAINNET_CONTRACTS.xlm }] }],
        });
    } catch { quarantineCaught = true; }
    if (!quarantineCaught) throw new Error('Expected quarantined venue to throw');

    const swapIntent = buildSwapIntent({ swapsChain: [], tokenOut: MAINNET_CONTRACTS.xaum, minOut: 10n, referrer: 'alice.xlm', partnerFeeBps: 20 });
    if (swapIntent[1].partner_fee_bps !== 20 || swapIntent[1].referrer !== 'alice.xlm') {
        throw new Error('buildSwapIntent did not preserve referrer/partnerFeeBps');
    }
    console.log('Successfully verified GlobalSwapRouter V2 SDK helpers and security invariants!');

    await runSodaxUnitTests();
}

run().catch((err) => {
    console.error("SDK Test Suite Failed:", err);
    process.exit(1);
});
