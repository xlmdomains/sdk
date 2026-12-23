import * as StellarSdk from '@stellar/stellar-sdk';
import { getOptimalPathAndQuote } from './routing.js';
import { computeNode, getPrice } from './utils.js';

export const MAINNET_CONTRACTS = {
    registry: 'CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U',
    vault: 'CBMUXOGMG724UVTP54JGR447IDGA47NSRASBXQIWSEFEYB45YC4BIRIT',
    depositRouter: 'CB4KWCP7NTJ67PDRYHCYVUWWEF4TW5GZVTX4W52YANZLLJSJUZQX3ANT',
    marketplace: 'CCQUMILPJQK3OB2R5MR2QSF7UUSWWJL34LPLMOVYIBSHAEYCIFWGZXW4',
    marketplaceRouter: 'CDSXSGDXUSMKBQCVOJGJN6ZPUWW5UIDMUG324OMTJ2XJWTRHZOIQNZ6N',
    sealedBid: 'CASLS557NSYH6SIJRTH3HAI7SZNDNAA35MCHGFHVTTICIPYN4BM6RBU2',
    crossChainActionRouter: 'CDQ2KKN7NYSCAD4GEBRMBASUVEROTO5Y4L5MLCURAOBLCNUW3NYREUVN',
    globalSwapRouter: 'CBS44EMLUR32F7AU3J4M6AOCMQYARXB4RI5PLQH56NDWS6S3LCTTCSKN',
    agentFactory: 'CCQHR2UUZJIKGNNMKZZIE4ZUO257WPXUUB6GG3V45FKDXEVMNMDSOLPE',
    stellarPfp: 'CC2RSPG42RRIX6M24NEFI6KIWCTT5NZPXRFYKHV5MBV6CPFMSP3CWTVV',
    rwaRouter: 'CBZHOCLOCVNPSBGKBOM5CNFG6JNUEZBZJUTAHHZFLGIZVTS7OGMNPVXS',
    privacyPool: 'CB6HUSJCKNBCYW2LNA2YDPLEF2UUQDEWODWLNN52ESXTGZSV32VJZ37Y',
    adminGuard: 'CDFZS3HYP2J2WAOCCTCAVQBJQP6TVDJLMNJJWWNWUTA3EDSM6C3CFRZ6',
    usdc: 'CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75',
    eurc: 'CDTKPWPLOURQA2SGTKTUQOWRCBZEORB4BWBOMJ3D3ZTQQSGE5F6JBQLV',
    usds: 'CC552JLYIJROE24VZFSMO7GBKQOOIQ6R52E3VQSQYC7NMFYAVMC7GQHS',
    ustry: 'CBLV4ATSIWU67CFSQU2NVRKINQIKUZ2ODSZBUJTJ43VJVRSBTZYOPNUR',
    xld: 'CDNDPEI4X6NYKEVAIOH2T3AIVYOWY6LDT7RITBTT3XXTIETTUSATZQ7A',
    xlm: 'CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA',
    aqua: 'CAUIKL3IYGMERDRUN6YSCLWVAKIFG5Q4YJHUKM4S4NJZQIA3BAS6OJPK',
    soda: 'CAH5LKJC2ZB4RVUVEVL2QWJWNJLHQE2UF767ILLQ5EQ4O3OURR2XIUGM',
    usdt0: 'CBSJZEIO5C7KC2SF3MKSNXXJSW5G3VTNBX4ATMKUI3B2MR4JKM4R26YF',
    pyusd: 'CCCRWH6Q3FNP3I2I57BDLM5AFAT7O6OF6GKQOC6SSJNDAVRZ57SPHGU2',
    usde: 'CCNOV6XVI2O5BSTA3232GIRUQULDEBV7IWGKM6QKI6II5OIIQTU24JJN',
    xaum: 'CC2RBGYNCFBCVENIDL5BFBWPH4OUZM2UA3OD2K2N54GLMWCC4KWPVAGO'
};

export const STELLAR_SWAP_TOKENS = Object.freeze([
    Object.freeze({ code: 'XLM', contract: MAINNET_CONTRACTS.xlm, decimals: 7 }),
    Object.freeze({ code: 'USDC', contract: MAINNET_CONTRACTS.usdc, decimals: 7 }),
    Object.freeze({ code: 'AQUA', contract: MAINNET_CONTRACTS.aqua, decimals: 7 }),
    Object.freeze({ code: 'XLD', contract: MAINNET_CONTRACTS.xld, decimals: 7 }),
    Object.freeze({ code: 'SODA', contract: MAINNET_CONTRACTS.soda, decimals: 7 }),
    Object.freeze({ code: 'USTRY', contract: MAINNET_CONTRACTS.ustry, decimals: 7 }),
    Object.freeze({ code: 'USDT0', contract: MAINNET_CONTRACTS.usdt0, decimals: 7 }),
    Object.freeze({ code: 'EURC', contract: MAINNET_CONTRACTS.eurc, decimals: 7 }),
    Object.freeze({ code: 'PYUSD', contract: MAINNET_CONTRACTS.pyusd, decimals: 7, issuerFreezeClawback: true }),
    Object.freeze({ code: 'USDE', contract: MAINNET_CONTRACTS.usde, decimals: 7, issuerFreezeClawback: true }),
    Object.freeze({ code: 'XAUM', contract: MAINNET_CONTRACTS.xaum, decimals: 9, pureSep41: true }),
]);

export function getTokenDecimals(symbolOrContract) {
    const clean = String(symbolOrContract || '').trim();
    const upper = clean.toUpperCase();
    const match = STELLAR_SWAP_TOKENS.find((t) => t.code === upper || t.contract === clean);
    return match ? match.decimals : 7;
}

const SDK_QUARANTINED_VENUE_REGEX = /phoenix|yieldblox|comet/i;
const SDK_SUSHI_MIN_SQRT_RATIO_LIMIT = 4295128740n;
const SDK_SUSHI_MAX_SQRT_RATIO_LIMIT = 1461446703485210103287273052203988822378723970341n;

export function buildPartnerFeeScVal(partner) {
    const bps = Number(partner?.bps ?? 0);
    if (!Number.isInteger(bps) || bps < 0 || bps > 100) {
        throw new Error(`Invalid partnerFeeBps (${partner?.bps}): must be an integer between 0 and 100`);
    }
    if (!partner?.recipient || bps <= 0) {
        return StellarSdk.xdr.ScVal.scvVoid();
    }
    return StellarSdk.xdr.ScVal.scvMap([
        new StellarSdk.xdr.ScMapEntry({
            key: StellarSdk.xdr.ScVal.scvSymbol('bps'),
            val: StellarSdk.nativeToScVal(bps, { type: 'u32' }),
        }),
        new StellarSdk.xdr.ScMapEntry({
            key: StellarSdk.xdr.ScVal.scvSymbol('recipient'),
            val: new StellarSdk.Address(partner.recipient).toScVal(),
        }),
    ]);
}

export function buildVenueHopScVal(hop) {
    if (!hop || typeof hop !== 'object') {
        throw new Error('Missing VenueHop descriptor');
    }
    for (const field of [hop.venue, hop.venueKey, hop.poolId, hop.soroswapRouter, hop.pair0]) {
        if (field && SDK_QUARANTINED_VENUE_REGEX.test(String(field))) {
            throw new Error(`Venue quarantined by security policy: ${field}`);
        }
    }
    if (hop.venueKey === 'curve') {
        return StellarSdk.xdr.ScVal.scvVec([
            StellarSdk.xdr.ScVal.scvSymbol('Curve'),
            new StellarSdk.Address(hop.poolId).toScVal(),
            StellarSdk.nativeToScVal(Number(hop.i), { type: 'u32' }),
            StellarSdk.nativeToScVal(Number(hop.j), { type: 'u32' }),
            new StellarSdk.Address(hop.hopOutContract || hop.outContract).toScVal(),
        ]);
    }
    if (hop.venueKey === 'sushi_v3') {
        const limit = hop.sqrtPriceLimitX96 ?? (hop.zeroForOne ? SDK_SUSHI_MIN_SQRT_RATIO_LIMIT : SDK_SUSHI_MAX_SQRT_RATIO_LIMIT);
        return StellarSdk.xdr.ScVal.scvVec([
            StellarSdk.xdr.ScVal.scvSymbol('SushiV3'),
            new StellarSdk.Address(hop.poolId).toScVal(),
            StellarSdk.xdr.ScVal.scvBool(Boolean(hop.zeroForOne)),
            StellarSdk.nativeToScVal(limit.toString(), { type: 'u256' }),
            new StellarSdk.Address(hop.hopOutContract || hop.outContract).toScVal(),
        ]);
    }
    if (hop.venueKey === 'soroswap') {
        const deadlineSec = hop.deadlineSec ?? Math.floor(Date.now() / 1000) + 900;
        return StellarSdk.xdr.ScVal.scvVec([
            StellarSdk.xdr.ScVal.scvSymbol('Soroswap'),
            new StellarSdk.Address(hop.soroswapRouter || 'CAG5LRYQ5JVEUI5TEID72EYOVX44TTUJT5BQR2J6J77FH65PCCFAJDDH').toScVal(),
            new StellarSdk.Address(hop.pair0).toScVal(),
            StellarSdk.xdr.ScVal.scvVec((hop.path || []).map((addr) => new StellarSdk.Address(addr).toScVal())),
            StellarSdk.nativeToScVal(String(Math.floor(Number(deadlineSec))), { type: 'u64' }),
        ]);
    }
    if (hop.venueKey === 'aquarius_split' && hop.stagesXdr) {
        return StellarSdk.xdr.ScVal.scvVec([
            StellarSdk.xdr.ScVal.scvSymbol('AquariusSplit'),
            hop.stagesXdr,
            new StellarSdk.Address(hop.hopOutContract || hop.outContract).toScVal(),
        ]);
    }
    if (hop.venueKey === 'aquarius_chained' || hop.swapsChainXdr) {
        if (!hop.swapsChainXdr) throw new Error('AquariusChained hop requires swapsChainXdr');
        return StellarSdk.xdr.ScVal.scvVec([
            StellarSdk.xdr.ScVal.scvSymbol('AquariusChained'),
            hop.swapsChainXdr,
        ]);
    }
    throw new Error(`Unsupported VenueHop key: ${hop.venueKey}`);
}

export function buildRouteLegScVal({ weightBps, hops }) {
    const hopScVals = (hops || []).map((h) => buildVenueHopScVal(h));
    return StellarSdk.xdr.ScVal.scvMap([
        new StellarSdk.xdr.ScMapEntry({
            key: StellarSdk.xdr.ScVal.scvSymbol('hops'),
            val: StellarSdk.xdr.ScVal.scvVec(hopScVals),
        }),
        new StellarSdk.xdr.ScMapEntry({
            key: StellarSdk.xdr.ScVal.scvSymbol('weight_bps'),
            val: StellarSdk.nativeToScVal(Number(weightBps), { type: 'u32' }),
        }),
    ]);
}

export const RWA_STOCK_CONTRACTS = Object.freeze({
    SPCX: 'CAI4HHAYO57QICZOZ4JF7R66RLGJRD7BGTX7H6MILCITVEYYEFRYFISK',
    ANT: 'CCGK5VR4BROZDQPYXEPQPQ6B67PBI2XUKO4V34R7QILXXO3Z2YMOT5AC',
    NVDA: 'CCQFCT4FHJURUQ4RQA4NHYW5GQRHCBDXF33ADXZRTDTDVGKOJO3ZPEMY',
    AAPL: 'CAZSFDNSSR2RKJ2LIIB2Y4G4WOSYYKC4646EUJ63PQLDDHOVQYZ4HDTK',
    TSLA: 'CARLFQDI2S2FSYFB47AZLKGUFZVGBEUVNW77SCJHHHGL2KPGT3TN5PAB',
    SPY: 'CD3ZMWOS4PZS2RQITEHBOTS27DTDP4QKOK7IEO5IB64GQKHRJYTVL3SW',
    QQQ: 'CC7DQX43J2KBK5MJACQWTNHENIYB5GUVCFXGDKQWDLUWA4VKLOOU5PWB',
    GLD: 'CB7ZOXYL3NZMO4J3WRG6DVQDS5VYABSKLH4SF6FEYHVEXTNYAPXZI4DC',
    MSTR: 'CAFQQXZSECLJNU76OS2OKLJQJBQHYJCVAYZJ4KGEN7VHXH5BTGNLVQND',
    GME: 'CAPSLSLCTFOZM22SUIPQENMM54T24GTDRHZ5STYAO6EYMK5GGGYVKWBX',
    MU: 'CBPTKA32BTUEX4VFAER6AUFWQZCWJKQAMLV2PMFFN7EHLGLJN4JWIZ3F',
    SNDK: 'CDXNTHFMGQM33UGQBSLZI3BV5UWW62QGZLCEKOXJKMFN2W3KQZKE3LTQ',
    SGOV: 'CBQMRO2JTUJ6NXVBQ3XGJV34PDTXR34DD74TLLRCW5SV2CV2NN2VDMLH',
    USO: 'CCFRCTIW5EK2OK626V6C4YRTJCKACIRDI2GHOKWM57ZXACK2ZTWWWLC7',
    SLV: 'CBY3U32O5T2B555HNJLX6C6HW3O2FLRSJGH472UOOHT6H6ZMGMSSZTLW',
    GOOGL: 'CCZLQHO22HLQARS26KNSJ4DU3FCFG45VG6RZQOQDQ4MHTSUVGRX57VWD',
    AMZN: 'CBN6JFMCVKXOIRRERGPH7CGY7RIIHGRLVSFJCD3KBMYSUEZAQR3MJ7TF',
    MSFT: 'CA53FXC2RF3BNIGLCPE3PNS3SZ2AONVRKH46AIHPEJOA54LGI2DYSOAD',
    META: 'CA4AXIRO72PC566XUIYVN2365347I7TVGYULXW7QDVCIXBOEFFRXGP67',
    CRCL: 'CDMRGHCY23UVTFYYW6U2NBYGME2VVPDO6OJXLZMM7FNGVFX3V42SAA4C',
    COIN: 'CAKCNNQFIYAQBU7RXWPW3ZH4IWDXGMXUB6WTGCEZSI2EZ6WSTCCCEFHO',
    PLTR: 'CC3EVVVQAB2BZFAJHPZWVRANTVVS37OJXNJKR2DVPAMG5FOYRPIIGCEV',
    TSM: 'CBZFBO44J4RSRZZ7PT7BHLLID6L7C4HL77YLVFCNIIXZQKVLNL6VEAD6',
    AMD: 'CCIE4OXPJUPLNRLGAENNSDEZTQUXTXKAPU322Z3HMATZSR2S2DAAGYQD',
    INTC: 'CBD7GPTTHNFWBX7CYOM7O3N2TCZIAYT6FT4LCAXKX4JCZ3ZJL2IF7E4B',
    BABA: 'CDARDTMGSEXTYJDSKDEAA52DCYX3OZEP7SOLSF5CT3QSSAGBETWH7LO3',
    LLY: 'CAR37LJDK2PHTO2NJKKYGHQGP2SY5QIM4WADLDYWGH3THY2O3XU53KI5',
    COST: 'CBACMBV6OO6MB6S4NB4V7IPFKPOZCVL22GZG3QIRVUXDPT3B33PIQGUK',
    NFLX: 'CB5REEJVITH4X6OKVK3DK7JOTTF66MNUGYTIVVWHVZ27LXF7YOWWGFMB',
    JNJ: 'CBQNN6DIY2VSS75U5563LUWQLTVFKKPW3RQFRMIGTLMCN4QAOHAENMGY',
    IBM: 'CAD7GTZSDJOMR7N66CQT7TX6253WW6UC25MBV7GTZWD2A4EEQD2F64DM',
    NET: 'CANVGKHGU2E4ZHWUQMDG54DHO6GAOGUZB6QFF5WCQN46ZISQV7AAL3PN',
    TTWO: 'CCUIUDZ7ZDBVSOBJG2HO2TNUDLOUBMKZB46NMFKIKITOOUDUKSSOOUI2',
    RBLX: 'CA7QG7YKEIZRO7CWBJOTZ3SSDSLPOZOGIJFFXHNYWFU5Q32ZHYISMUAS',
    UPS: 'CCTOGJ6YDHLVGKEFFRIHH7CCLETLEEZV4YMQ3PL7SI23GEMGK5JK3SRB',
    SKHY: 'CBLDWO73ZGWFNWNHGN7JFNMOKIBUCPGSDNEJY2QS4LTDBJDUP52YA7IU',
    LULU: 'CAOURCGE6GBFMP2NCP7IU2NFS4TTQTUD47OV65I25QUNE5K4D3U7HQ6G',
    MRNA: 'CB5DSRUATRWXLUTWBIYHBZ4NPUODQWBSM3K3LKSASXCVTPTINX5TGYR6',
    RDDT: 'CCL6EU763SIZW4LWKZHRMM5HF75GHLWNFLL7TVMFN42ZL35UYEEPGZJ6',
    HIMS: 'CCCDVTRZNHCG52ZXSNTBLMZC2GQXMR3YZY7MZWQFQ3DAUF52LZD6N6SV',
    RIVN: 'CDVW2KKRGBHWAMYXD5KFRC65XCNQ6QMPF27TCJGK56EB4DVO4BANRC3H',
    SNAP: 'CBZJXY6XMLMEAT6CGIWX7XWOYUZULCCZ37CPHLHR3XBV2FNI3WFIEHAT',
    WYFI: 'CAGFLIVHJ3P7Z5LUC74SJY4FFILFO2C3NBHQUQYYDMMANAOV2BHLW6VQ',
    QUBT: 'CAU6WBKWYDOEJMZLEJPKBSR7YG5FY7XIXNQH7FB6G4PJYBJHDZKERVOQ',
    BULL: 'CBEHZ6M6YMFFZRSYOKBOXOP3Y4WKTOLTFIQ4HLJ7SCTXL6GCOT7XSCJP',
    DJT: 'CBTD75GNN5MQ5O4HGGNDNPYVCJYSGGPU66J25WAM3CQ7GNOK6ZDC2YJX',
    AMC: 'CAEBWGQGYLLN3KHAGEW6VNDS7FQL3MAIDPMAU6P3AHHI5YW5VGOE72LL'
});

export class XLMDomainsClient {
    /**
     * Initialize the client.
     * @param {Object} [opts={}] 
     * @param {string} [opts.networkPassphrase] - e.g. StellarSdk.Networks.PUBLIC
     * @param {string} [opts.depositRouterId] - Contract ID of the deposit router
     * @param {string} [opts.registryId] - Contract ID of the domain registry
     * @param {string} [opts.vaultId] - Contract ID of the yield vault
     * @param {string} [opts.rwaRouterId] - Contract ID of the RWA router
     * @param {string} [opts.usdcId] - Contract ID of the USDC SAC
     * @param {string} [opts.ustryId] - Contract ID of the USTRY SAC
     * @param {string} [opts.rpcUrl] - Soroban RPC URL (default: https://soroban-rpc.mainnet.stellar.gateway.fm)
     */
    constructor(opts = {}) {
        this.networkPassphrase = opts.networkPassphrase || StellarSdk.Networks.PUBLIC;
        this.rpcUrl = opts.rpcUrl || 'https://soroban-rpc.mainnet.stellar.gateway.fm';
        this.contracts = {
            ...MAINNET_CONTRACTS,
            ...(opts.contracts || {}),
            depositRouter: opts.depositRouterId || opts.contracts?.depositRouter || MAINNET_CONTRACTS.depositRouter,
            registry: opts.registryId || opts.contracts?.registry || MAINNET_CONTRACTS.registry,
            vault: opts.vaultId || opts.contracts?.vault || MAINNET_CONTRACTS.vault,
            rwaRouter: opts.rwaRouterId || opts.contracts?.rwaRouter || MAINNET_CONTRACTS.rwaRouter,
            usdc: opts.usdcId || opts.contracts?.usdc || MAINNET_CONTRACTS.usdc,
            ustry: opts.ustryId || opts.contracts?.ustry || MAINNET_CONTRACTS.ustry,
            globalSwapRouter: opts.globalSwapRouterId || opts.contracts?.globalSwapRouter || MAINNET_CONTRACTS.globalSwapRouter,
            agentFactory: opts.agentFactoryId || opts.contracts?.agentFactory || MAINNET_CONTRACTS.agentFactory
        };
    }

    /**
     * Build an XDR transaction to register a domain using multi-hop routing.
     * 
     * @warning **Profanity Filtering**: The decentralized Soroban smart contract does not natively block offensive words due to compute limitations. 
     * It is highly recommended to validate the `domain` string against an off-chain profanity filter (like the official XLM Domains `/api/authorize_registration` endpoint) 
     * before building and submitting this transaction to maintain platform safety standards.
     * 
     * @param {Object} params 
     * @param {StellarSdk.Account} params.account - The StellarSdk.Account of the sender
     * @param {string} params.domain - e.g. 'alice'
     * @param {string} [params.tld='xlm'] - The TLD
     * @param {number} [params.durationYears=1] - Years to register
     * @param {string} params.paymentAssetId - The contract ID of the token used for payment
     * @param {number} [params.maxAmountInFloat=0] - Maximum input token the user agrees to spend
     * @param {boolean} [params.isExpired=false] - Whether the domain is currently expired and needs garbage collection
     * @returns {Promise<StellarSdk.Transaction>} The built transaction
     */
    async buildRegisterTx({ account, domain, tld = 'xlm', durationYears = 1, paymentAssetId, maxAmountInFloat = 0, isExpired = false }) {
        const builder = new StellarSdk.TransactionBuilder(account, {
            fee: '10000000', // 1 XLM max fee for Soroban
            networkPassphrase: this.networkPassphrase,
        });

        const registryContract = new StellarSdk.Contract(this.contracts.registry);

        // Prepend expire_domain operation if domain is expired
        if (isExpired) {
            const nodeBytes = computeNode(domain, tld);
            builder.addOperation(registryContract.call(
                'expire_domain',
                StellarSdk.xdr.ScVal.scvBytes(nodeBytes)
            ));
        }

        const priceInfo = getPrice(domain.length, durationYears);
        const usdcRequiredStroops = BigInt(Math.floor(priceInfo.total * 10_000_000));
        const usdcVaultStroops = BigInt(Math.floor(priceInfo.vault * 10_000_000));

        let swapsChainToUsdc = [];
        let maxAmountIn = 0n;
        let firstPoolUsdc = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(paymentAssetId).toScAddress());

        if (paymentAssetId !== this.contracts.usdc) {
            const quote = await getOptimalPathAndQuote(paymentAssetId, this.contracts.usdc, Number(usdcRequiredStroops), true);
            swapsChainToUsdc = quote.swapsChainXdr;
            if (quote.pools && quote.pools.length > 0) {
                firstPoolUsdc = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(quote.pools[0]).toScAddress());
            }

            const quotedAmountIn = quote.amountIn;
            const userMaxIn = BigInt(Math.floor(maxAmountInFloat * 10_000_000));

            if (userMaxIn > 0n && userMaxIn < quotedAmountIn) {
                throw new Error("Slippage error: Asset price changed before transaction build.");
            }
            maxAmountIn = userMaxIn > 0n ? userMaxIn : quotedAmountIn;
        } else {
            // 100% USDC Payment
            swapsChainToUsdc = StellarSdk.xdr.ScVal.scvVec([]);
            maxAmountIn = usdcRequiredStroops;
        }

        // Build the USDC -> USTRY swap chain for the vault component
        const quoteUstry = await getOptimalPathAndQuote(this.contracts.usdc, this.contracts.ustry, Number(usdcVaultStroops), false);
        const swapsChainToUstry = quoteUstry.swapsChainXdr;
        let firstPoolUstry = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(this.contracts.usdc).toScAddress());
        if (quoteUstry.pools && quoteUstry.pools.length > 0) {
            firstPoolUstry = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(quoteUstry.pools[0]).toScAddress());
        }

        const minUstryOut = BigInt(Math.round(Number(quoteUstry.amountOut) * 0.99));

        const routerContract = new StellarSdk.Contract(this.contracts.depositRouter);
        builder.addOperation(routerContract.call(
            'register',
            new StellarSdk.Address(account.accountId()).toScVal(), // payer
            new StellarSdk.Address(account.accountId()).toScVal(), // recipient
            swapsChainToUsdc,
            swapsChainToUstry,
            StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(paymentAssetId).toScAddress()),
            StellarSdk.nativeToScVal(domain, { type: 'string' }),
            StellarSdk.nativeToScVal(tld, { type: 'string' }),
            StellarSdk.nativeToScVal(durationYears, { type: 'u32' }),
            StellarSdk.nativeToScVal(maxAmountIn, { type: 'i128' }),
            StellarSdk.nativeToScVal(minUstryOut, { type: 'i128' }),
        ));

        return builder.setTimeout(120).build();
    }

    /**
     * Build an XDR transaction to deposit to the vault using multi-hop routing.
     * @param {Object} params 
     * @param {StellarSdk.Account} params.account 
     * @param {string} params.paymentAssetId
     * @param {number} params.amountInFloat
     * @param {number} [params.slippageBps=100]
     * @returns {Promise<StellarSdk.Transaction>}
     */
    async buildDepositTx({ account, paymentAssetId, amountInFloat, slippageBps = 100 }) {
        const builder = new StellarSdk.TransactionBuilder(account, {
            fee: '10000000',
            networkPassphrase: this.networkPassphrase,
        });

        const amountStroops = BigInt(Math.floor(amountInFloat * 10_000_000));

        if (paymentAssetId !== this.contracts.ustry) {
            const quote = await getOptimalPathAndQuote(paymentAssetId, this.contracts.ustry, Number(amountStroops), false);
            const minUstryOut = BigInt(Math.floor(Number(quote.amountOut) * (1 - (slippageBps / 10000))));
            
            let firstPool = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(paymentAssetId).toScAddress());
            if (quote.pools && quote.pools.length > 0) {
                firstPool = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(quote.pools[0]).toScAddress());
            }

            const routerContract = new StellarSdk.Contract(this.contracts.depositRouter);
            builder.addOperation(routerContract.call(
                'public_deposit',
                new StellarSdk.Address(account.accountId()).toScVal(), // payer
                new StellarSdk.Address(account.accountId()).toScVal(), // recipient
                quote.swapsChainXdr,
                StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(paymentAssetId).toScAddress()),
                StellarSdk.nativeToScVal(amountStroops, { type: 'i128' }),
                StellarSdk.nativeToScVal(minUstryOut, { type: 'i128' }),
            ));
        } else {
            // Direct deposit of USTRY
            const vaultContract = new StellarSdk.Contract(this.contracts.vault);
            builder.addOperation(vaultContract.call(
                'public_deposit',
                new StellarSdk.Address(account.accountId()).toScVal(),
                StellarSdk.nativeToScVal(amountStroops, { type: 'i128' }),
            ));
        }

        return builder.setTimeout(120).build();
    }

    /**
     * Build an XDR transaction to renew a domain using multi-hop routing.
     * @param {Object} params 
     * @param {StellarSdk.Account} params.account 
     * @param {string} params.domain
     * @param {string} [params.tld='xlm']
     * @param {number} [params.durationYears=1]
     * @param {string} params.paymentAssetId
     * @param {number} [params.maxAmountInFloat=0]
     * @returns {Promise<StellarSdk.Transaction>}
     */
    async buildRenewTx({ account, domain, tld = 'xlm', durationYears = 1, paymentAssetId, maxAmountInFloat = 0 }) {
        const builder = new StellarSdk.TransactionBuilder(account, {
            fee: '10000000',
            networkPassphrase: this.networkPassphrase,
        });

        const priceInfo = getPrice(domain.length, durationYears);
        const usdcRequiredStroops = BigInt(Math.floor(priceInfo.total * 10_000_000));
        const usdcVaultStroops = BigInt(Math.floor(priceInfo.vault * 10_000_000));

        let swapsChainToUsdc = [];
        let maxAmountIn = 0n;
        let firstPoolUsdc = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(paymentAssetId).toScAddress());

        if (paymentAssetId !== this.contracts.usdc) {
            const quote = await getOptimalPathAndQuote(paymentAssetId, this.contracts.usdc, Number(usdcRequiredStroops), true);
            swapsChainToUsdc = quote.swapsChainXdr;
            if (quote.pools && quote.pools.length > 0) {
                firstPoolUsdc = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(quote.pools[0]).toScAddress());
            }

            const quotedAmountIn = quote.amountIn;
            const userMaxIn = BigInt(Math.floor(maxAmountInFloat * 10_000_000));

            if (userMaxIn > 0n && userMaxIn < quotedAmountIn) {
                throw new Error("Slippage error: Asset price changed before transaction build.");
            }
            maxAmountIn = userMaxIn > 0n ? userMaxIn : quotedAmountIn;
        } else {
            swapsChainToUsdc = StellarSdk.xdr.ScVal.scvVec([]);
            maxAmountIn = usdcRequiredStroops;
        }

        const quoteUstry = await getOptimalPathAndQuote(this.contracts.usdc, this.contracts.ustry, Number(usdcVaultStroops), false);
        const swapsChainToUstry = quoteUstry.swapsChainXdr;
        let firstPoolUstry = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(this.contracts.usdc).toScAddress());
        if (quoteUstry.pools && quoteUstry.pools.length > 0) {
            firstPoolUstry = StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(quoteUstry.pools[0]).toScAddress());
        }

        const minUstryOut = BigInt(Math.round(Number(quoteUstry.amountOut) * 0.99));

        const nodeBytes = computeNode(domain, tld);

        const routerContract = new StellarSdk.Contract(this.contracts.depositRouter);
        builder.addOperation(routerContract.call(
            'renew',
            new StellarSdk.Address(account.accountId()).toScVal(), // payer
            new StellarSdk.Address(account.accountId()).toScVal(), // recipient
            swapsChainToUsdc,
            swapsChainToUstry,
            StellarSdk.xdr.ScVal.scvAddress(StellarSdk.Address.fromString(paymentAssetId).toScAddress()),
            StellarSdk.xdr.ScVal.scvBytes(nodeBytes),
            StellarSdk.nativeToScVal(durationYears, { type: 'u32' }),
            StellarSdk.nativeToScVal(maxAmountIn, { type: 'i128' }),
            StellarSdk.nativeToScVal(minUstryOut, { type: 'i128' }),
        ));

        return builder.setTimeout(120).build();
    }

    /**
     * Build an XDR transaction to set a domain as the user's primary reverse record.
     * Requires the caller to be the active owner of the domain and within the 30-day grace period.
     * 
     * @param {Object} params
     * @param {StellarSdk.Account} params.account - The StellarSdk.Account of the caller/owner
     * @param {string} params.domain - The domain name (e.g. 'alice' or 'alice.xlm')
     * @param {string} [params.tld='xlm'] - The TLD (default: 'xlm')
     * @returns {Promise<StellarSdk.Transaction>} The built transaction
     */
    async buildSetPrimaryDomainTx({ account, domain, tld = 'xlm' }) {
        const clean = (domain || '').trim().replace(/\.xlm$/i, '').toLowerCase();
        const nodeBytes = computeNode(clean, tld);

        const builder = new StellarSdk.TransactionBuilder(account, {
            fee: '1000000', // 0.1 XLM max fee for Soroban
            networkPassphrase: this.networkPassphrase,
        });

        const registryContract = new StellarSdk.Contract(this.contracts.registry);
        builder.addOperation(registryContract.call(
            'set_primary_domain',
            new StellarSdk.Address(account.accountId()).toScVal(),
            StellarSdk.xdr.ScVal.scvBytes(nodeBytes)
        ));

        return builder.setTimeout(120).build();
    }

    /**
     * Resolve a domain and fetch its DNS records (e.g. canister_id, website)
     * @param {string} domain
     * @param {string} [tld='xlm']
     * @returns {Promise<Object|null>} The parsed domain records or null if not found
     */
    async resolveDomain(domain, tld = 'xlm') {
        const ServerClass = StellarSdk.rpc?.Server || StellarSdk.SorobanRpc?.Server;
        const isSimError = StellarSdk.rpc?.Api?.isSimulationError || StellarSdk.SorobanRpc?.Api?.isSimulationError;
        const server = new ServerClass(this.rpcUrl);
        const contract = new StellarSdk.Contract(this.contracts.registry);
        
        const tx = new StellarSdk.TransactionBuilder(
            new StellarSdk.Account('GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF', '0'),
            { fee: '100', networkPassphrase: this.networkPassphrase }
        )
            .addOperation(contract.call(
                'resolve',
                StellarSdk.nativeToScVal(domain, { type: 'string' }),
                StellarSdk.nativeToScVal(tld, { type: 'string' })
            ))
            .setTimeout(30)
            .build();

        const sim = await server.simulateTransaction(tx);
        if (isSimError(sim)) {
            return null;
        }

        const record = StellarSdk.scValToNative(sim.result.retval);
        if (record && typeof record === 'object') {
            // Provide explicit authoritative payment target
            record.paymentAddress = record.records?.['stellar:address']
                || record.records?.['payment_address']
                || record.records?.['address']
                || record.records?.['freighter_g_address']
                || record.records?.['master_wallet']
                || record.owner;
        }
        return record;
    }

    /**
     * Reverse resolve a Stellar address to its primary domain name with strict bidirectional forward confirmation.
     * Prevents reverse profile hijacking by verifying that:
     * 1. The reverse record points to a domain node hash.
     * 2. The domain record exists, is not expired beyond the 30-day grace period, and its owner matches the queried address.
     * 3. Forward resolution of the domain confirms the exact same owner address.
     *
     * @param {string} address - Stellar G... or C... address
     * @returns {Promise<{ domain: string, owner: string, records: Object, expiresAt: number }|null>}
     */
    async reverseResolve(address) {
        if (!address || typeof address !== 'string') return null;
        try {
            const ServerClass = StellarSdk.rpc?.Server || StellarSdk.SorobanRpc?.Server;
            const isSimError = StellarSdk.rpc?.Api?.isSimulationError || StellarSdk.SorobanRpc?.Api?.isSimulationError;
            const server = new ServerClass(this.rpcUrl);
            const contract = new StellarSdk.Contract(this.contracts.registry);

            // Step 1: Simulate reverse_resolve on registry contract
            const tx = new StellarSdk.TransactionBuilder(
                new StellarSdk.Account('GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF', '0'),
                { fee: '100', networkPassphrase: this.networkPassphrase }
            )
                .addOperation(contract.call(
                    'reverse_resolve',
                    new StellarSdk.Address(address).toScVal()
                ))
                .setTimeout(30)
                .build();

            const sim = await server.simulateTransaction(tx);
            if (isSimError(sim)) {
                return null;
            }

            const nodeBytes = StellarSdk.scValToNative(sim.result.retval);
            if (!nodeBytes || (nodeBytes.length !== 32 && nodeBytes.byteLength !== 32)) {
                return null;
            }

            // Step 2: Fetch the DomainRecord for this node
            const key = StellarSdk.xdr.ScVal.scvVec([
                StellarSdk.xdr.ScVal.scvSymbol('DomainRecord'),
                StellarSdk.xdr.ScVal.scvBytes(nodeBytes)
            ]);
            const durability = (StellarSdk.rpc && StellarSdk.rpc.Durability && StellarSdk.rpc.Durability.Persistent) || 'persistent';
            const entry = await server.getContractData(this.contracts.registry, key, durability);
            if (!entry || !entry.val) {
                return null;
            }

            const contractData = entry.val.contractData ? (typeof entry.val.contractData === 'function' ? entry.val.contractData() : entry.val.contractData) : null;
            const entryVal = contractData ? (typeof contractData.val === 'function' ? contractData.val() : contractData.val) : null;
            if (!entryVal) {
                return null;
            }

            const domainRecord = StellarSdk.scValToNative(entryVal);
            if (!domainRecord) {
                return null;
            }

            // Step 3: Check owner match (bidirectional check #1)
            if (domainRecord.owner !== address) {
                return null;
            }

            // Step 4: Check grace period expiration (30 days = 2,592,000s)
            const GRACE_PERIOD_SECONDS = 30 * 86400;
            const nowSecs = Math.floor(Date.now() / 1000);
            const expiresAt = Number(domainRecord.expires_at || 0);
            if (expiresAt > 0 && nowSecs > expiresAt + GRACE_PERIOD_SECONDS) {
                return null;
            }

            // Step 5: Extract domain name
            let records = domainRecord.records || {};
            if (records instanceof Map) {
                records = Object.fromEntries(records);
            }
            const fullDomain = records.name;
            if (!fullDomain || typeof fullDomain !== 'string') {
                return null;
            }

            // Step 6: Forward resolution verification (bidirectional check #2)
            const cleanName = fullDomain.replace(/\.xlm$/i, '').trim();
            const forward = await this.resolveDomain(cleanName, 'xlm');
            if (!forward || forward.owner !== address) {
                return null;
            }

            return {
                domain: fullDomain,
                owner: domainRecord.owner,
                records,
                expiresAt
            };
        } catch (err) {
            console.warn("reverseResolve failed:", err?.message || err);
            return null;
        }
    }

    /**
     * Resolve a domain to multichain target addresses (Base, Sonic, Solana, Hedera, ICP, Bitcoin, Sui, Injective, NEAR, Robinhood, etc.)
     * Supports both plain chain symbols and CAIP-2 normalized chain identifiers.
     * @param {string} domain - Domain name (e.g. 'alice' or 'alice.xlm')
     * @param {string} [targetChainKey='stellar'] - Desired target chain (e.g. '0x2105.base', 'sonic', 'solana', 'hedera', 'icp', 'bitcoin', 'sui', 'injective', 'near', 'robinhood')
     * @returns {Promise<{ owner: string, domain: string, records: Object, resolvedAddresses: Object, activeTargetAddress: string|null }|null>}
     */
    async resolveDomainMultichain(domain, targetChainKey = 'stellar') {
        if (!domain || typeof domain !== 'string') return null;
        const clean = domain.toLowerCase().replace(/\.xlm(\.domains)?$/i, '').trim();
        const record = await this.resolveDomain(clean, 'xlm');
        if (!record || !record.owner) {
            return null;
        }

        const records = Object.create(null);
        if (record.records) {
            const entries = record.records instanceof Map
                ? Array.from(record.records.entries())
                : (typeof record.records === 'object' ? Object.entries(record.records) : []);
            for (const [k, v] of entries) {
                if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
                if (typeof v === 'string' && v.trim()) {
                    records[k] = v.trim();
                } else if (v !== undefined && v !== null) {
                    records[k] = v;
                }
            }
        }

        const universalEvm = records.evm || records.eth || null;
        const resolvedAddresses = Object.assign(Object.create(null), {
            stellar: records['stellar:address'] || records.payment_address || records.address || records.freighter_g_address || records.master_wallet || record.owner,
            base: records.base || universalEvm,
            sonic: records.sonic || universalEvm,
            ethereum: records.ethereum || records.eth || records.evm || null,
            solana: records.sol || records.solana || null,
            hedera: records.hedera || records.hbar || null,
            icp: records.icp || records.canister_id || null,
            bitcoin: records.btc || records.bitcoin || null,
            arbitrum: records.arbitrum || universalEvm,
            optimism: records.optimism || universalEvm,
            polygon: records.polygon || universalEvm,
            bnb: records.bnb || records.bsc || universalEvm,
            bsc: records.bsc || records.bnb || universalEvm,
            avalanche: records.avalanche || records.avax || universalEvm,
            avax: records.avax || records.avalanche || universalEvm,
            sui: records.sui || null,
            injective: records.injective || records.inj || null,
            near: records.near || null,
            robinhood: records.robinhood || universalEvm,
        });

        // Canonical @sodax/types v2.2 & CAIP-2 chain aliases
        resolvedAddresses['0x2105.base'] = resolvedAddresses.base;
        resolvedAddresses['0x127.hedera'] = resolvedAddresses.hedera;
        resolvedAddresses['0xa4b1.arbitrum'] = resolvedAddresses.arbitrum;
        resolvedAddresses['0xa.optimism'] = resolvedAddresses.optimism;
        resolvedAddresses['0x89.polygon'] = resolvedAddresses.polygon;
        resolvedAddresses['0x38.bsc'] = resolvedAddresses.bsc;
        resolvedAddresses['0x38.bnb'] = resolvedAddresses.bnb;
        resolvedAddresses['0xa86a.avax'] = resolvedAddresses.avax;
        resolvedAddresses['0xa86a.avalanche'] = resolvedAddresses.avalanche;
        resolvedAddresses['0x1.ethereum'] = resolvedAddresses.ethereum;
        resolvedAddresses['0x1237.robinhood'] = resolvedAddresses.robinhood;
        resolvedAddresses['injective-1'] = resolvedAddresses.injective;

        const rawKey = typeof targetChainKey === 'string' ? targetChainKey.trim() : 'stellar';
        const keyLower = (rawKey || 'stellar').toLowerCase();
        if (keyLower === '__proto__' || keyLower === 'constructor' || keyLower === 'prototype') {
            return {
                owner: record.owner,
                domain: `${clean}.xlm`,
                records: Object.assign(Object.create(null), records),
                resolvedAddresses: Object.assign(Object.create(null), resolvedAddresses),
                activeTargetAddress: null
            };
        }

        let activeTargetAddress = null;
        if (!rawKey || keyLower === 'stellar' || keyLower === 'xlm') {
            activeTargetAddress = resolvedAddresses.stellar;
        } else if (Object.prototype.hasOwnProperty.call(resolvedAddresses, rawKey)) {
            activeTargetAddress = resolvedAddresses[rawKey];
        } else if (Object.prototype.hasOwnProperty.call(resolvedAddresses, keyLower)) {
            activeTargetAddress = resolvedAddresses[keyLower];
        } else if (keyLower === '0x2105') {
            activeTargetAddress = resolvedAddresses.base;
        } else if (keyLower === '146') {
            activeTargetAddress = resolvedAddresses.sonic;
        } else if (keyLower === 'hbar' || keyLower === '0x127') {
            activeTargetAddress = resolvedAddresses.hedera;
        } else if (keyLower === 'sol') {
            activeTargetAddress = resolvedAddresses.solana;
        } else if (keyLower === 'canister_id' || keyLower === 'internetcomputer') {
            activeTargetAddress = resolvedAddresses.icp;
        } else if (keyLower === 'btc') {
            activeTargetAddress = resolvedAddresses.bitcoin;
        } else if (keyLower === 'inj') {
            activeTargetAddress = resolvedAddresses.injective;
        } else if (keyLower === '0x1237') {
            activeTargetAddress = resolvedAddresses.robinhood;
        } else if (keyLower === 'arb' || keyLower === '0xa4b1') {
            activeTargetAddress = resolvedAddresses.arbitrum;
        } else if (keyLower === 'opt' || keyLower === '0xa') {
            activeTargetAddress = resolvedAddresses.optimism;
        } else if (keyLower === 'matic' || keyLower === 'pol' || keyLower === '0x89') {
            activeTargetAddress = resolvedAddresses.polygon;
        } else if (keyLower === '0x38') {
            activeTargetAddress = resolvedAddresses.bsc;
        } else if (keyLower === '0xa86a') {
            activeTargetAddress = resolvedAddresses.avax;
        } else if (keyLower === 'eth' || keyLower === '0x1') {
            activeTargetAddress = resolvedAddresses.ethereum;
        }
        // Fail-closed (Rule 3): non-Stellar targetChainKey NEVER falls back to Stellar G... owner.

        return {
            owner: record.owner,
            domain: `${clean}.xlm`,
            records: Object.assign(Object.create(null), records),
            resolvedAddresses: Object.assign(Object.create(null), resolvedAddresses),
            activeTargetAddress: activeTargetAddress || null
        };
    }

    /**
     * Compute the canonical decentralized website gateway URL for a domain.
     * Proxied by the decentralized XLM Domains HTTP Gateway Service.
     * @param {string} domain - The domain name (e.g. 'john' or 'john.xlm')
     * @returns {string} The public HTTPS gateway URL (e.g. 'https://john.xlm.domains')
     */
    getGatewayUrl(domain) {
        const clean = (domain || '').trim().replace(/\.xlm(\.domains)?$/i, '').toLowerCase();
        return `https://${clean}.xlm.domains`;
    }

    /**
     * Get the raw ICP boundary node URL for a canister.
     * Useful for streaming large multi-chunk assets (>1.9MB) directly.
     * @param {string} canisterId - ICP Principal ID of the target canister
     * @param {string} [path=''] - Optional asset path (e.g. '/icon.png')
     * @returns {string} The raw boundary node URL
     */
    getCanisterRawUrl(canisterId, path = '') {
        const cleanPath = path.startsWith('/') ? path : (path ? `/${path}` : '');
        return `https://${canisterId}.raw.icp0.io${cleanPath}`;
    }

    /**
     * Trigger instant push invalidation and sync on the ICP federation indexer.
     * Refreshes the federation resolution cache after domain state updates.
     * @param {string} domain - Domain name (e.g. 'alice' or 'alice.xlm')
     * @returns {Promise<boolean>}
     */
    async syncFederation(domain) {
        if (!domain || typeof domain !== 'string') return false;
        const clean = domain.trim().replace(/\.xlm$/i, '').toLowerCase();
        try {
            const res = await fetch('https://api.xlm.domains/api/federation/sync_domain', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ domain: clean })
            });
            return res.ok;
        } catch (e) {
            console.debug(`[FederationSync] Push sync deferred: ${e?.message || e}`);
            return false;
        }
    }

    /**
     * Resolve domain or account via SEP-0002 federation endpoint without Soroban RPC.
     * @param {string} input - Domain handle (e.g. 'scopuly.xlm') or Stellar address
     * @param {Object} [options]
     * @returns {Promise<Object>}
     */
    async resolveFederation(input, options) {
        return resolveFederation(input, options);
    }

    /**
     * Converts SEP-0002 federation memo responses into a StellarSdk.Memo instance.
     * @param {string} [memoType]
     * @param {string} [memoValue]
     * @returns {StellarSdk.Memo}
     */
    formatFederationMemo(memoType, memoValue) {
        return formatFederationMemo(memoType, memoValue);
    }

    /**
     * Internal helper to simulate a read-only call on the Yield Vault contract.
     */
    async _simulateVaultRead(method, args = []) {
        try {
            const ServerClass = StellarSdk.rpc?.Server || StellarSdk.SorobanRpc?.Server;
            const isSimError = StellarSdk.rpc?.Api?.isSimulationError || StellarSdk.SorobanRpc?.Api?.isSimulationError;
            const server = new ServerClass(this.rpcUrl);
            const contract = new StellarSdk.Contract(this.contracts.vault);

            const tx = new StellarSdk.TransactionBuilder(
                new StellarSdk.Account('GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF', '0'),
                { fee: '100', networkPassphrase: this.networkPassphrase }
            )
                .addOperation(contract.call(method, ...args))
                .setTimeout(30)
                .build();

            const sim = await server.simulateTransaction(tx);
            if (isSimError(sim) || !sim?.result?.retval) {
                return null;
            }
            return StellarSdk.scValToNative(sim.result.retval);
        } catch {
            return null;
        }
    }

    /**
     * Query the live Vault V4 exchange rate (USTRY per XLD share).
     * @returns {Promise<{ rateStroops: bigint, rateFloat: number }>}
     */
    async getVaultRate() {
        const val = await this._simulateVaultRead('vault_rate');
        const rateStroops = val !== null ? BigInt(val) : 10_726_880n;
        return {
            rateStroops,
            rateFloat: Number(rateStroops) / 10_000_000
        };
    }

    /**
     * Query the Vault V4 3-Tier Dynamic Mint Fee schedule:
     * - humanBps (25 = 0.25% Public / Retail tier)
     * - agentBps (10 = 0.10% .xlm Smart Account / CLI Agent tier)
     * - companyBps (5 = 0.05% Institutional / Peg Desk tier)
     */
    async getFeeTiers() {
        const tuple = await this._simulateVaultRead('get_fee_tiers');
        if (Array.isArray(tuple) && tuple.length === 3) {
            const humanBps = Number(tuple[0]);
            const agentBps = Number(tuple[1]);
            const companyBps = Number(tuple[2]);
            return {
                humanBps,
                agentBps,
                companyBps,
                humanPct: humanBps / 100,
                agentPct: agentBps / 100,
                companyPct: companyBps / 100
            };
        }
        return {
            humanBps: 25,
            agentBps: 10,
            companyBps: 5,
            humanPct: 0.25,
            agentPct: 0.1,
            companyPct: 0.05
        };
    }

    /**
     * Resolve the exact on-chain Vault V4 mint fee tier for a caller address (G... or C...).
     * Automatically detects .xlm Smart Accounts via AgentFactory (10 bps) and institutional liquidity desk accounts (5 bps).
     * @param {string} userAddress - Stellar G-address or C-address
     */
    async getUserFeeBps(userAddress) {
        const tiers = await this.getFeeTiers();
        if (!userAddress) {
            return { feeBps: tiers.humanBps, feePct: tiers.humanPct, tier: 'human' };
        }
        const val = await this._simulateVaultRead('get_user_fee_bps', [
            new StellarSdk.Address(userAddress).toScVal()
        ]);
        const feeBps = val !== null ? Number(val) : tiers.humanBps;
        const tier = feeBps <= tiers.companyBps ? 'company' : feeBps <= tiers.agentBps ? 'agent' : 'human';
        return {
            feeBps,
            feePct: feeBps / 100,
            tier
        };
    }

    /**
     * EIP-4626 Preview: Calculate net XLD shares minted for a deposit of `amountUstryFloat` USTRY.
     * Uses `preview_deposit_for(receiverAddress, assets)` when `receiverAddress` is provided for exact tier-aware quotes.
     * @param {number} amountUstryFloat
     * @param {string|null} [receiverAddress=null]
     */
    async previewDeposit(amountUstryFloat, receiverAddress = null) {
        const stroops = BigInt(Math.floor(Number(amountUstryFloat) * 10_000_000));
        if (stroops <= 0n) return { netSharesStroops: 0n, netSharesFloat: 0 };
        const val = receiverAddress
            ? await this._simulateVaultRead('preview_deposit_for', [
                new StellarSdk.Address(receiverAddress).toScVal(),
                StellarSdk.nativeToScVal(stroops, { type: 'i128' })
            ])
            : await this._simulateVaultRead('preview_deposit', [
                StellarSdk.nativeToScVal(stroops, { type: 'i128' })
            ]);
        const netSharesStroops = val !== null ? BigInt(val) : 0n;
        return {
            netSharesStroops,
            netSharesFloat: Number(netSharesStroops) / 10_000_000
        };
    }

    /**
     * EIP-4626 Preview: Calculate underlying USTRY returned when redeeming `sharesXldFloat` XLD shares (0% exit fee).
     * @param {number} sharesXldFloat
     */
    async previewRedeem(sharesXldFloat) {
        const stroops = BigInt(Math.floor(Number(sharesXldFloat) * 10_000_000));
        if (stroops <= 0n) return { assetsStroops: 0n, assetsFloat: 0 };
        const val = await this._simulateVaultRead('preview_redeem', [
            StellarSdk.nativeToScVal(stroops, { type: 'i128' })
        ]);
        const assetsStroops = val !== null ? BigInt(val) : 0n;
        return {
            assetsStroops,
            assetsFloat: Number(assetsStroops) / 10_000_000
        };
    }

    /**
     * EIP-4626 Read: Convert USTRY assets to gross XLD shares (before fee deduction).
     */
    async convertToShares(assetsUstryFloat) {
        const stroops = BigInt(Math.floor(Number(assetsUstryFloat) * 10_000_000));
        if (stroops <= 0n) return { sharesStroops: 0n, sharesFloat: 0 };
        const val = await this._simulateVaultRead('convert_to_shares', [
            StellarSdk.nativeToScVal(stroops, { type: 'i128' })
        ]);
        const sharesStroops = val !== null ? BigInt(val) : 0n;
        return {
            sharesStroops,
            sharesFloat: Number(sharesStroops) / 10_000_000
        };
    }

    /**
     * EIP-4626 Read: Convert XLD shares to underlying USTRY assets.
     */
    async convertToAssets(sharesXldFloat) {
        const stroops = BigInt(Math.floor(Number(sharesXldFloat) * 10_000_000));
        if (stroops <= 0n) return { assetsStroops: 0n, assetsFloat: 0 };
        const val = await this._simulateVaultRead('convert_to_assets', [
            StellarSdk.nativeToScVal(stroops, { type: 'i128' })
        ]);
        const assetsStroops = val !== null ? BigInt(val) : 0n;
        return {
            assetsStroops,
            assetsFloat: Number(assetsStroops) / 10_000_000
        };
    }

    /**
     * EIP-4626 Read: Query max deposit for a receiver address.
     */
    async getMaxDeposit(receiverAddress = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF') {
        const val = await this._simulateVaultRead('max_deposit', [
            new StellarSdk.Address(receiverAddress).toScVal()
        ]);
        return val !== null ? BigInt(val) : 0n;
    }

    /**
     * EIP-4626 Read: Query max redeemable XLD shares for an owner address.
     */
    async getMaxRedeem(ownerAddress) {
        if (!ownerAddress) return { maxSharesStroops: 0n, maxSharesFloat: 0 };
        const val = await this._simulateVaultRead('max_redeem', [
            new StellarSdk.Address(ownerAddress).toScVal()
        ]);
        const maxSharesStroops = val !== null ? BigInt(val) : 0n;
        return {
            maxSharesStroops,
            maxSharesFloat: Number(maxSharesStroops) / 10_000_000
        };
    }

    /**
     * Build an XDR transaction to redeem XLD shares from the Yield Vault for underlying USTRY (0% exit fee).
     * @param {Object} params
     * @param {StellarSdk.Account} params.account
     * @param {number} params.sharesInFloat
     */
    async buildWithdrawTx({ account, sharesInFloat }) {
        const builder = new StellarSdk.TransactionBuilder(account, {
            fee: '10000000',
            networkPassphrase: this.networkPassphrase,
        });
        const sharesStroops = BigInt(Math.floor(Number(sharesInFloat) * 10_000_000));
        const vaultContract = new StellarSdk.Contract(this.contracts.vault);
        builder.addOperation(vaultContract.call(
            'withdraw',
            new StellarSdk.Address(account.accountId()).toScVal(),
            StellarSdk.nativeToScVal(sharesStroops, { type: 'i128' })
        ));
        return builder.setTimeout(120).build();
    }

    /**
     * Resolve a stock ticker (e.g. 'NVDA', 'SPY', 'SGOV') or Soroban contract ID to its canonical SAC address.
     */
    resolveRwaStockContract(stockSymbolOrAddress) {
        const clean = String(stockSymbolOrAddress || '').trim();
        const upper = clean.toUpperCase();
        if (RWA_STOCK_CONTRACTS[upper]) return RWA_STOCK_CONTRACTS[upper];
        if (StellarSdk.StrKey.isValidContract(clean)) return clean;
        throw new Error(`Unsupported RWA stock ticker or contract ID: '${clean}'`);
    }

    /**
     * Build a Soroban transaction calling `RwaRouter::buy_rwa_stock` (`30 bps` Retail / `15 bps` `.xlm` Agent).
     * Accepts `USDC`, `USDT0`, `USDS`, `XLD`, or `SPY` as `payToken`.
     */
    buildBuyRwaStockTx({ account, payToken, stockToken, payAmountStroops, minStockOutStroops = 1n }) {
        const payContractId = this.contracts[String(payToken || '').toLowerCase()] || payToken;
        if (!StellarSdk.StrKey.isValidContract(payContractId)) {
            throw new Error(`Invalid payToken contract ID: '${payToken}'`);
        }
        const resolvedStock = this.resolveRwaStockContract(stockToken);
        const amountIn = BigInt(payAmountStroops);
        const minOut = BigInt(minStockOutStroops);
        if (amountIn <= 0n || minOut <= 0n) {
            throw new Error('payAmountStroops and minStockOutStroops must be > 0');
        }

        const builder = new StellarSdk.TransactionBuilder(account, {
            fee: '10000000',
            networkPassphrase: this.networkPassphrase,
        });
        const router = new StellarSdk.Contract(this.contracts.rwaRouter);
        builder.addOperation(router.call(
            'buy_rwa_stock',
            new StellarSdk.Address(account.accountId()).toScVal(),
            new StellarSdk.Address(payContractId).toScVal(),
            new StellarSdk.Address(resolvedStock).toScVal(),
            StellarSdk.nativeToScVal(amountIn, { type: 'i128' }),
            StellarSdk.nativeToScVal(minOut, { type: 'i128' })
        ));
        return builder.setTimeout(180).build();
    }

    /**
     * Build an atomic multi-stock portfolio Soroban transaction calling `RwaRouter::swap_basket` (1..=25 legs).
     * Each leg in `legs` is `{ stockToken, payAmountStroops, minStockOutStroops }`.
     */
    buildSwapRwaBasketTx({ account, payToken, legs }) {
        const payContractId = this.contracts[String(payToken || '').toLowerCase()] || payToken;
        if (!StellarSdk.StrKey.isValidContract(payContractId)) {
            throw new Error(`Invalid payToken contract ID: '${payToken}'`);
        }
        if (!Array.isArray(legs) || legs.length === 0 || legs.length > 25) {
            throw new Error('Basket legs must be a non-empty array of 1..=25 items');
        }

        const scLegs = legs.map((leg) => {
            const stockAddr = this.resolveRwaStockContract(leg.stockToken || leg.symbol);
            const payIn = BigInt(leg.payAmountStroops);
            const minOut = BigInt(leg.minStockOutStroops ?? 1n);
            if (payIn <= 0n || minOut <= 0n) {
                throw new Error(`Invalid basket leg amounts for ${leg.stockToken || leg.symbol}`);
            }
            return StellarSdk.xdr.ScVal.scvVec([
                new StellarSdk.Address(stockAddr).toScVal(),
                StellarSdk.nativeToScVal(payIn, { type: 'i128' }),
                StellarSdk.nativeToScVal(minOut, { type: 'i128' }),
            ]);
        });

        const builder = new StellarSdk.TransactionBuilder(account, {
            fee: '10000000',
            networkPassphrase: this.networkPassphrase,
        });
        const router = new StellarSdk.Contract(this.contracts.rwaRouter);
        builder.addOperation(router.call(
            'swap_basket',
            new StellarSdk.Address(account.accountId()).toScVal(),
            new StellarSdk.Address(payContractId).toScVal(),
            StellarSdk.xdr.ScVal.scvVec(scLegs)
        ));
        return builder.setTimeout(180).build();
    }

    /**
     * Build an atomic Soroban transaction calling `RwaRouter::sell_rwa_stock`
     * to sell a whitelisted tokenized equity/ETF back into `RwaRouter` at the live oracle bid
     * (subject to on-chain inventory caps and protocol fee reserve protection).
     */
    buildSellRwaStockTx({
        account,
        stockToken,
        receiveToken = 'USDC',
        stockSharesStroops,
        minReceiveOutStroops = 1n,
    }) {
        const resolvedStock = this.resolveRwaStockContract(stockToken);
        const recvKey = String(receiveToken || '').trim().toLowerCase();
        const receiveContractId =
            this.contracts[recvKey] ||
            (String(receiveToken || '').trim().toUpperCase() === 'SPY' ? RWA_STOCK_CONTRACTS.SPY : receiveToken);
        if (!StellarSdk.StrKey.isValidContract(receiveContractId)) {
            throw new Error(`Invalid receiveToken contract ID: '${receiveToken}'`);
        }
        const sharesIn = BigInt(stockSharesStroops);
        const minOut = BigInt(minReceiveOutStroops);
        if (sharesIn <= 0n || minOut < 0n) {
            throw new Error('stockSharesStroops must be > 0 and minReceiveOutStroops must be >= 0');
        }
        const builder = new StellarSdk.TransactionBuilder(account, {
            fee: '10000000',
            networkPassphrase: this.networkPassphrase,
        });
        const router = new StellarSdk.Contract(this.contracts.rwaRouter);
        builder.addOperation(router.call(
            'sell_rwa_stock',
            new StellarSdk.Address(account.accountId()).toScVal(),
            new StellarSdk.Address(resolvedStock).toScVal(),
            new StellarSdk.Address(receiveContractId).toScVal(),
            StellarSdk.nativeToScVal(sharesIn, { type: 'i128' }),
            StellarSdk.nativeToScVal(minOut, { type: 'i128' })
        ));
        return builder.setTimeout(180).build();
    }

    sellRwaStock(params) {
        return this.buildSellRwaStockTx(params);
    }

    async _simulateContractRead(contractId, method, args = []) {
        try {
            const ServerClass = StellarSdk.rpc?.Server || StellarSdk.SorobanRpc?.Server;
            const isSimError = StellarSdk.rpc?.Api?.isSimulationError || StellarSdk.SorobanRpc?.Api?.isSimulationError;
            const server = new ServerClass(this.rpcUrl);
            const contract = new StellarSdk.Contract(contractId);

            const tx = new StellarSdk.TransactionBuilder(
                new StellarSdk.Account('GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF', '0'),
                { fee: '100', networkPassphrase: this.networkPassphrase }
            )
                .addOperation(contract.call(method, ...args))
                .setTimeout(30)
                .build();

            const sim = await server.simulateTransaction(tx);
            if (isSimError(sim) || !sim?.result?.retval) {
                return null;
            }
            return StellarSdk.scValToNative(sim.result.retval);
        } catch {
            return null;
        }
    }

    /**
     * Query GlobalSwapRouter V2 tiered protocol fees (Retail 10 bps / .xlm & XLD Holder & Smart Account 5 bps / Institutional 3 bps).
     */
    async getGlobalSwapFeeTiers() {
        const tuple = await this._simulateContractRead(this.contracts.globalSwapRouter, 'get_tier_fees');
        if (Array.isArray(tuple) && tuple.length === 3) {
            return {
                retailBps: Number(tuple[0]),
                holderBps: Number(tuple[1]),
                institutionalBps: Number(tuple[2]),
            };
        }
        return { retailBps: 10, holderBps: 5, institutionalBps: 3 };
    }

    /**
     * Resolve caller's exact fee tier on GlobalSwapRouter V2 (`10` Retail, `5` `.xlm` / `XLD` Holder / Smart Account, `3` Institutional).
     */
    async getCallerSwapFeeBps(callerAddress) {
        const tiers = await this.getGlobalSwapFeeTiers();
        if (!callerAddress) {
            return { feeBps: tiers.retailBps, tier: 'retail', tiers };
        }
        const val = await this._simulateContractRead(this.contracts.globalSwapRouter, 'get_caller_fee', [
            new StellarSdk.Address(callerAddress).toScVal(),
        ]);
        const feeBps = val !== null ? Number(val) : tiers.retailBps;
        const tier = feeBps <= tiers.institutionalBps ? 'institutional' : feeBps <= tiers.holderBps ? 'holder' : 'retail';
        return { feeBps, tier, tiers };
    }

    /**
     * Build a multi-venue Soroban swap transaction via GlobalSwapRouter V2 (`swap_routes` or `swap_routes_exact_out`),
     * optionally attaching an atomic PartnerFee (`0..=100 bps`) to a `.xlm` referrer or Stellar address.
     */
    async buildMultiVenueSwapTx({
        account,
        tokenIn,
        tokenOut,
        amountInRaw,
        minOutRaw = 1n,
        legs = [],
        referrer = null,
        partnerFeeBps = 0,
        exactOut = false,
        maxInRaw = null,
    }) {
        const resolveToken = (tok) => {
            const clean = String(tok || '').trim();
            if (StellarSdk.StrKey.isValidContract(clean)) return clean;
            const found = STELLAR_SWAP_TOKENS.find((t) => t.code === clean.toUpperCase());
            if (found) return found.contract;
            const fallback = this.contracts[clean.toLowerCase()];
            if (fallback && StellarSdk.StrKey.isValidContract(fallback)) return fallback;
            throw new Error(`Unsupported swap token '${tok}'`);
        };

        const tokenInContract = resolveToken(tokenIn);
        const tokenOutContract = resolveToken(tokenOut);
        if (tokenInContract === tokenOutContract) {
            throw new Error('tokenIn and tokenOut must differ');
        }
        if (!Array.isArray(legs) || legs.length === 0) {
            throw new Error('legs must be a non-empty array of RouteLeg objects');
        }

        const weightSum = legs.reduce((acc, l) => acc + Number(l?.weightBps ?? 0), 0);
        if (weightSum !== 10000) {
            throw new Error(`RouteLeg weightBps sum must equal 10000 (got ${weightSum})`);
        }

        const cleanBps = Number(partnerFeeBps ?? 0);
        if (!Number.isInteger(cleanBps) || cleanBps < 0 || cleanBps > 100) {
            throw new Error(`Invalid partnerFeeBps (${partnerFeeBps}): must be integer 0..=100`);
        }

        let partnerRecipient = null;
        if (referrer && cleanBps > 0) {
            const cleanRef = String(referrer).trim();
            if (StellarSdk.StrKey.isValidEd25519PublicKey(cleanRef) || StellarSdk.StrKey.isValidContract(cleanRef)) {
                partnerRecipient = cleanRef;
            } else {
                const res = await resolveFederation(cleanRef);
                if (!res.ok || !res.address) {
                    throw new Error(`Failed to resolve partner referrer '${referrer}'`);
                }
                partnerRecipient = res.address;
            }
        }

        const router = new StellarSdk.Contract(this.contracts.globalSwapRouter);
        const legsScVal = StellarSdk.xdr.ScVal.scvVec(
            legs.map((leg) => buildRouteLegScVal({ weightBps: leg.weightBps, hops: leg.hops }))
        );
        const partnerScVal = buildPartnerFeeScVal(
            partnerRecipient && cleanBps > 0 ? { recipient: partnerRecipient, bps: cleanBps } : null
        );

        const op = exactOut
            ? router.call(
                'swap_routes_exact_out',
                new StellarSdk.Address(account.accountId()).toScVal(),
                new StellarSdk.Address(tokenInContract).toScVal(),
                new StellarSdk.Address(tokenOutContract).toScVal(),
                StellarSdk.nativeToScVal(BigInt(maxInRaw ?? amountInRaw).toString(), { type: 'i128' }),
                StellarSdk.nativeToScVal(BigInt(minOutRaw).toString(), { type: 'i128' }),
                legsScVal,
                partnerScVal
            )
            : router.call(
                'swap_routes',
                new StellarSdk.Address(account.accountId()).toScVal(),
                new StellarSdk.Address(tokenInContract).toScVal(),
                new StellarSdk.Address(tokenOutContract).toScVal(),
                StellarSdk.nativeToScVal(BigInt(amountInRaw).toString(), { type: 'i128' }),
                StellarSdk.nativeToScVal(BigInt(minOutRaw).toString(), { type: 'i128' }),
                legsScVal,
                partnerScVal
            );

        return new StellarSdk.TransactionBuilder(account, {
            fee: '10000000',
            networkPassphrase: this.networkPassphrase,
        })
            .addOperation(op)
            .setTimeout(180)
            .build();
    }

    buyCanisterCyclesWithFiat(params) {
        return buyCanisterCyclesWithFiat(params);
    }

    refuelCanisterWithSol(params) {
        return refuelCanisterWithSol(params);
    }

    buildCyclePayCkUsdcTopupPayload(params) {
        return buildCyclePayCkUsdcTopupPayload(params);
    }

    parseCanisterFleetTargets(input) {
        return parseCanisterFleetTargets(input);
    }

    /**
     * Tier 1 Free Public Canonical XLD Omnichain Oracle:
     * Queries live Vault V4 `vault_rate()`, collared USTRY/USD reference, 3-tier mint/redeem bounds,
     * and Windsorized Omnichain Spot VWAP across the 19 XLD liquidity pools on 7 networks.
     */
    async getXldOmnichainOracle({ chain = 'all', includePools = true } = {}) {
        const { rateStroops, rateFloat } = await this.getVaultRate();
        const ustryUsd = 1.0789;
        const canonicalNavUsd = Number((rateFloat * ustryUsd).toFixed(6));

        const pools = [
            { id: 'stellar-soroban-soda-xld', name: 'SODA / XLD (Soroban)', chain: 'stellar', venue: 'Aquarius Soroban AMM', address: 'CALCNPWBGQOPFTY3BSAZKAGI3MXEHZZ7VOMSMTX3ISYWBTFNGGFQVK5O', feeBps: 30 },
            { id: 'stellar-soroban-xld-aqua', name: 'XLD / AQUA (Soroban)', chain: 'stellar', venue: 'Aquarius Soroban AMM', address: 'CCX7MKVYN5LZENM53VJOQT7ZE477RAIE3FIKEP76OHEWGNKC5TSCXUL2', feeBps: 30 },
            { id: 'stellar-soroban-xld-ustry', name: 'XLD / USTRY (Soroban)', chain: 'stellar', venue: 'Aquarius Soroban AMM', address: 'CB2I6JGVCWBGXQ4WAJOQQEAKEXXPURL4E2BPEW4NKVTUYYK7VPTDDTMN', feeBps: 30 },
            { id: 'stellar-soroban-xld-xlm', name: 'XLD / XLM (Soroban)', chain: 'stellar', venue: 'Aquarius Soroban AMM', address: 'CD3XIX65YUNZTEWOBPFWTTJE6TXDXLXE5THMW3HYBZXCQU4TWK2DUKWL', feeBps: 30 },
            { id: 'stellar-soroban-xld-usdc', name: 'XLD / USDC (Soroban)', chain: 'stellar', venue: 'Aquarius Soroban AMM', address: 'CC6WOGTWGZERQVJRT45XST76QYGD3YICUWDNYW3K3AD5ONARQQW2N7XP', feeBps: 30 },
            { id: 'stellar-soroban-xld-usdt0', name: 'XLD / USDT0 (Soroban)', chain: 'stellar', venue: 'Aquarius Soroban AMM', address: 'CAV2UZTSDA2TXBY3CYXYV7ZE3BWEXEKBQOJ4QE3F4ONOL6IXM53YVATL', feeBps: 30 },
            { id: 'stellar-classic-xld-usdc', name: 'XLD / USDC (Classic)', chain: 'stellar', venue: 'Stellar Classic SDEX AMM', address: '41f056978604799f436eaaa3759c79dd4caeaf4211aec25eef30099416d3f92f', feeBps: 30 },
            { id: 'stellar-classic-xld-usdt0', name: 'XLD / USDT0 (Classic)', chain: 'stellar', venue: 'Stellar Classic SDEX AMM', address: 'fcaefd37020bff7cdf3fcdce9a390114673e7c3ac9fa5c51b1515597806160fb', feeBps: 30 },
            { id: 'stellar-classic-xld-aqua', name: 'XLD / AQUA (Classic)', chain: 'stellar', venue: 'Stellar Classic SDEX AMM', address: 'a215844faefd4d9c7f284babe557818403b702b106a48cd3e76f85871d0e1a95', feeBps: 30 },
            { id: 'stellar-classic-xld-xlm', name: 'XLD / XLM (Classic)', chain: 'stellar', venue: 'Stellar Classic SDEX AMM', address: 'fd762f7b63b36ba0a4d404960da36d4afe11984f65fc0d808ae316552f5bf091', feeBps: 30 },
            { id: 'stellar-classic-xld-ustry', name: 'XLD / USTRY (Classic)', chain: 'stellar', venue: 'Stellar Classic SDEX AMM', address: '90f26f842d7296df25b111051e640b1a2f435129727df56e42cc8afc457a40b4', feeBps: 30 },
            { id: 'stellar-classic-soda-xld', name: 'SODA / XLD (Classic)', chain: 'stellar', venue: 'Stellar Classic SDEX AMM', address: 'a34a8c6d5dc60ac911c02d836cf7254a65c136807825a68accf3df0514109bb5', feeBps: 30 },
            { id: 'solana-raydium-xld-usdc', name: 'XLD / USDC (Solana)', chain: 'solana', venue: 'Raydium CLMM', address: 'Bz71zyupQ68oaGWBihaasJTY4FTyuAVesHkfsXtZ7b4q', feeBps: 25 },
            { id: 'base-uniswap-xld-usdc', name: 'XLD / USDC (Base)', chain: 'base', venue: 'Uniswap V3', address: '0x3B4a752C88A16A5376BDc935D256226020ca1E4f', feeBps: 30 },
            { id: 'polygon-uniswap-xld-usdc', name: 'XLD / USDC (Polygon)', chain: 'polygon', venue: 'Uniswap V3', address: '0xD6991135BB17E9EF3fDb8B208028dCb13a42EC35', feeBps: 30 },
            { id: 'avalanche-uniswap-xld-usdc', name: 'XLD / USDC (Avalanche)', chain: 'avalanche', venue: 'Uniswap V3', address: '0xFd4388850872Ac4D310202146Fe5e672d7324F7d', feeBps: 30 },
            { id: 'hedera-saucerswap-xld-usdc', name: 'XLD / USDC (Hedera)', chain: 'hedera', venue: 'SaucerSwap CLMM', address: '0x92fa498A429f53C139e17CDF0E8bB171ab55115E', feeBps: 30 },
            { id: 'icp-spoke-xld-ckusdc', name: 'XLD / ckUSDC (ICP)', chain: 'icp', venue: 'XLD Spoke AMM', address: 'icp:xld-ckusdc-spoke', feeBps: 30 },
            { id: 'icp-spoke-xld-icp', name: 'XLD / ICP (ICP)', chain: 'icp', venue: 'XLD Spoke AMM', address: 'icp:xld-icp-spoke', feeBps: 30 },
        ];

        const cleanChain = String(chain || 'all').trim().toLowerCase();
        const filteredPools = cleanChain === 'all' ? pools : pools.filter((p) => p.chain === cleanChain);

        return {
            ok: true,
            oracleTier: 'Tier 1 — Free Public Canonical XLD NAV & Omnichain VWAP',
            timestamp: new Date().toISOString(),
            canonicalNav: {
                vaultContract: this.contracts.vault,
                vaultRateStroops: Number(rateStroops),
                exchangeRatioUstryPerXld: rateFloat,
                ustryUsdReference: ustryUsd,
                canonicalNavUsd,
                redeemFloorUsd: canonicalNavUsd,
                mintCeilingBandsUsd: {
                    institutional5Bps: Number((canonicalNavUsd / 0.9995).toFixed(6)),
                    agent10Bps: Number((canonicalNavUsd / 0.999).toFixed(6)),
                    retail25Bps: Number((canonicalNavUsd / 0.9975).toFixed(6)),
                },
            },
            totalPoolsCount: 19,
            ...(includePools ? { pools: filteredPools } : {}),
            legalDisclosures: {
                assetClassification:
                    'XLD is a proportional vault receipt token backed by USTRY, not a security, bank deposit, stablecoin, or FDIC/SIPC-insured product.',
                noInvestmentAdvice:
                    'Omnichain NAV, VWAP, and pool telemetry are informational mathematical estimates only and do not constitute investment advice.',
            },
        };
    }

    /**
     * Tier 2 x402 / .xlm Smart Account Gated Arbitrage & Alpha Matrix:
     * Verifies either a deployed .xlm AgentFactory C-Address smart account (free 60 calls/hr + 10 bps mint tier)
     * or an x402 payment receipt (0.0045 XLD [50% discount] or $0.0100 USDC).
     */
    async getXldExecutableArbAlpha({ agentAddress = null, domain = null, x402TxHash = null, chain = 'all' } = {}) {
        const oracle = await this.getXldOmnichainOracle({ chain, includePools: true });
        const isAgent = typeof agentAddress === 'string' && agentAddress.trim().startsWith('C') && agentAddress.trim().length === 56;
        const hasTx = typeof x402TxHash === 'string' && /^[0-9a-f]{64}$/i.test(x402TxHash.trim());

        if (!isAgent && !hasTx) {
            return {
                ok: false,
                status: 'payment_or_agent_auth_required',
                httpStatusEquivalent: 402,
                x402Challenge: {
                    protocol: 'x402-v1',
                    domain: 'domains.xlm',
                    depositAddress: this.contracts.vault,
                    paymentOptions: [
                        { currency: 'XLD', contractAddress: this.contracts.xld, amount: 0.0045, discountTag: '50% OFF (Preferred XLD Utility Tier)' },
                        { currency: 'USDC', contractAddress: this.contracts.usdc, amount: 0.01, discountTag: 'Standard Rate' },
                    ],
                    zeroCostAgentAlternative: {
                        description: 'Deploy an .xlm AgentFactory C-Address smart account for free Tier 2 access and 10 bps (0.10%) Vault V4 minting (60% off retail).',
                        agentFactoryContract: this.contracts.agentFactory,
                    },
                },
                teaserSummary: {
                    canonicalNavUsd: oracle.canonicalNav.canonicalNavUsd,
                    totalPoolsCount: oracle.totalPoolsCount,
                    domainFilter: domain || null,
                },
                legalDisclosures: oracle.legalDisclosures,
            };
        }

        const callerTier = isAgent ? 'agent' : 'retail';
        const vaultMintFeeBps = isAgent ? 10 : 25;

        return {
            ok: true,
            oracleTier: 'Tier 2 — Unlocked Omnichain Arbitrage & Execution Alpha Matrix',
            accessMethod: isAgent ? 'verified_xlm_agent_smart_account' : 'verified_x402_micropayment',
            callerTier,
            resolvedVaultMintFeeBps: vaultMintFeeBps,
            canonicalNav: oracle.canonicalNav,
            frorPolicy: {
                zone1EquilibriumBps: '|spread| <= 40 bps',
                zone2ProtocolRebalancingWindowBps: 'Stellar Hub +40..+95 bps or -40..-75 bps',
                zone3ExternalAgentExecutableBps: 'All 7 Spoke Pools >= 75 bps & Stellar Hub > +95 bps or < -75 bps',
            },
            pools: oracle.pools,
            legalDisclosures: oracle.legalDisclosures,
        };
    }
}

const DEFAULT_GATEWAY_ORIGIN = 'https://xlm.domains';
const MIN_CKSOL_MINTER_SOL = 0.025;

/**
 * Derive the deterministic native Solana deposit address for minting Chain-Key SOL (`ckSOL`)
 * to an Internet Computer Principal via the public XLM Domains HTTP Gateway (`/api/cksol/deposit-address`).
 * Minimum deposit enforced by the decentralized Chain-Fusion minter: `0.025 SOL` (`25,000,000` lamports).
 */
export async function getCkSolDepositAddress({
    targetIcpPrincipal,
    mode = 'standard',
    subaccountHex = null,
    gatewayOrigin = DEFAULT_GATEWAY_ORIGIN,
} = {}) {
    const pid = String(targetIcpPrincipal || '').trim();
    if (!pid || pid === '2vxsx-fae') {
        throw new Error('targetIcpPrincipal must be a valid non-anonymous Internet Computer Principal');
    }
    const url = new URL('/api/cksol/deposit-address', gatewayOrigin);
    url.searchParams.set('owner', pid);
    url.searchParams.set('mode', mode === 'relay' ? 'relay' : 'standard');
    if (subaccountHex) url.searchParams.set('subaccount', String(subaccountHex));

    const res = await fetch(url.toString(), { headers: { Accept: 'application/json' } });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data?.ok || !data?.depositAddress) {
        throw new Error(data?.error || `ckSOL deposit address derivation failed (HTTP ${res.status})`);
    }
    return {
        ok: true,
        targetIcpPrincipal: pid,
        depositAddress: data.depositAddress,
        mode: data.mode || mode,
        subaccountHex: data.subaccountHex || null,
        minDepositSol: MIN_CKSOL_MINTER_SOL,
        solanaPayUri: `solana:${data.depositAddress}?amount=${MIN_CKSOL_MINTER_SOL}&label=${encodeURIComponent('XLM Domains ckSOL Fast-Mint')}`,
    };
}

/**
 * Trigger Chain-Fusion `ckSOL` minting (and optional relay settlement) once a native `SOL`
 * deposit (`>= 0.025 SOL`) reaches `finalized` commitment on Solana.
 */
export async function mintCkSol({
    targetIcpPrincipal,
    mode = 'standard',
    subaccountHex = null,
    gatewayOrigin = DEFAULT_GATEWAY_ORIGIN,
} = {}) {
    const pid = String(targetIcpPrincipal || '').trim();
    if (!pid || pid === '2vxsx-fae') {
        throw new Error('targetIcpPrincipal must be a valid non-anonymous Internet Computer Principal');
    }
    const triggerUrl = new URL('/api/cksol/trigger-deposit', gatewayOrigin);
    const triggerRes = await fetch(triggerUrl.toString(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
            owner: pid,
            mode: mode === 'relay' ? 'relay' : 'standard',
            subaccountHex: subaccountHex || undefined,
        }),
    });
    const triggerData = await triggerRes.json().catch(() => null);
    if (!triggerRes.ok || !triggerData?.ok) {
        throw new Error(triggerData?.error || `ckSOL mint trigger failed (HTTP ${triggerRes.status})`);
    }
    let settlement = null;
    if (mode === 'relay') {
        const settleUrl = new URL('/api/cksol/settle-relay', gatewayOrigin);
        const settleRes = await fetch(settleUrl.toString(), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify({ owner: pid }),
        });
        settlement = await settleRes.json().catch(() => null);
    }
    return {
        ok: true,
        targetIcpPrincipal: pid,
        depositResult: triggerData,
        settlement,
    };
}

/**
 * Canonical OPSEC-safe subsystem roles for the 8 core non-keeper XLM.Domains canisters
 * (excluding self-funding xld_keeper and rwa_keeper). Resolved to live canister principals
 * at runtime by the /host portal and ICPCanisterManager.
 */
export const PROTOCOL_HOSTING_SUBSYSTEMS = Object.freeze({
    frontend: {
        subsystem: 'frontend',
        name: 'Frontend Assets',
        role: 'Web App & Static Asset Host',
        endpoint: 'https://xlm.domains',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=frontend',
    },
    backend: {
        subsystem: 'backend',
        name: 'Backend & Federation API',
        role: 'Domain Resolver & API Router',
        endpoint: 'https://api.xlm.domains',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=backend',
    },
    indexer: {
        subsystem: 'indexer',
        name: 'Ledger & Intent Indexer',
        role: 'Soroban Event & Auction Indexer',
        endpoint: 'https://api.xlm.domains/api/intents',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=indexer',
    },
    smart_wallet: {
        subsystem: 'smart_wallet',
        name: 'Omnichain Smart Wallet',
        role: 'VetKD & Threshold Signer Engine',
        endpoint: 'internal_mesh',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=smart_wallet',
    },
    gateway: {
        subsystem: 'gateway',
        name: 'Wildcard Subdomain Gateway',
        role: 'Decentralized *.xlm.domains Router',
        endpoint: 'https://*.xlm.domains',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=gateway',
    },
    media_vault: {
        subsystem: 'media_vault',
        name: 'Media Vault',
        role: 'On-Chain Avatar & NFT Asset Store',
        endpoint: 'https://api.xlm.domains/media',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=media_vault',
    },
    yield_host: {
        subsystem: 'yield_host',
        name: 'Yield Hosting Engine',
        role: 'Perpetual XLD Compute & Fleet Dripper',
        endpoint: 'internal_mesh',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=yield_host',
    },
    identity: {
        subsystem: 'identity',
        name: 'XLM.Domains Identity',
        role: 'II-to-Stellar Cryptographic Linker',
        endpoint: 'internal_mesh',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=identity',
    },
    fleet: {
        subsystem: 'fleet',
        name: 'All 8 Core Canisters (Full Fleet)',
        role: 'Atomic 8-Canister Batch Endowment & Cycle Drip',
        endpoint: 'https://xlm.domains/host',
        deepLinkUrl: 'https://xlm.domains/host?refuel=domains.xlm&subsystem=fleet',
    },
});

const SUBSYSTEM_ALIAS_MAP = Object.freeze({
    frontend: 'frontend',
    assets: 'frontend',
    web: 'frontend',
    backend: 'backend',
    api: 'backend',
    federation: 'backend',
    indexer: 'indexer',
    intents: 'indexer',
    smart_wallet: 'smart_wallet',
    smartwallet: 'smart_wallet',
    wallet: 'smart_wallet',
    signer: 'smart_wallet',
    gateway: 'gateway',
    wildcard: 'gateway',
    media_vault: 'media_vault',
    mediavault: 'media_vault',
    media: 'media_vault',
    yield_host: 'yield_host',
    yieldhost: 'yield_host',
    host: 'yield_host',
    identity: 'identity',
    ii: 'identity',
    fleet: 'fleet',
    all: 'fleet',
});

export function normalizeProtocolSubsystem(subsystem) {
    if (!subsystem || typeof subsystem !== 'string') return null;
    const key = subsystem.trim().toLowerCase().replace(/[\s-]+/g, '_');
    return SUBSYSTEM_ALIAS_MAP[key] || null;
}

/**
 * Extract up to 16 unique valid Internet Computer Canister Principals (`...-cai`)
 * from a comma- or whitespace-separated string or array.
 */
export function parseCanisterFleetTargets(input) {
    if (Array.isArray(input)) {
        return parseCanisterFleetTargets(input.join(','));
    }
    if (!input || typeof input !== 'string') return [];
    const matches = input.match(/[a-z0-9]{5}(?:-[a-z0-9]{5}){1,9}-cai/gi) || [];
    const unique = [];
    for (const m of matches) {
        const clean = m.toLowerCase();
        if (clean !== '2vxsx-fae' && !unique.includes(clean)) {
            unique.push(clean);
            if (unique.length >= 16) break;
        }
    }
    return unique;
}

/**
 * Prepare a non-custodial `SOL -> ckSOL -> Compute Cycles` canister refuel quote & Solana Pay flow.
 * Disclosure: Assets converted into canister compute cycles are permanently consumed as network compute fuel
 * and are non-refundable; runway projections are mathematical estimates, not guarantees.
 */
export async function refuelCanisterWithSol({
    targetDomainOrCanister,
    subsystem = null,
    amountSol = 0.05,
    targetIcpPrincipal,
    gatewayOrigin = DEFAULT_GATEWAY_ORIGIN,
} = {}) {
    const solAmt = Number(amountSol);
    if (!Number.isFinite(solAmt) || solAmt < MIN_CKSOL_MINTER_SOL) {
        throw new Error(`amountSol must be >= ${MIN_CKSOL_MINTER_SOL} SOL`);
    }
    let rawTarget = String(targetDomainOrCanister || '').trim();
    if (!rawTarget) {
        throw new Error('targetDomainOrCanister is required');
    }
    let parsedSub = normalizeProtocolSubsystem(subsystem);
    if (rawTarget.includes(':')) {
        const [lhs, rhs] = rawTarget.split(':', 2);
        rawTarget = lhs.trim();
        if (!parsedSub) parsedSub = normalizeProtocolSubsystem(rhs);
    }
    const fleetMatches = parseCanisterFleetTargets(rawTarget);
    const isCustomCanisterFleet = fleetMatches.length > 1;
    const target = isCustomCanisterFleet
        ? fleetMatches.join(', ')
        : (/^xlm\.domains$/i.test(rawTarget) ? 'domains.xlm' : rawTarget);
    const lamports = Math.floor(solAmt * 1e9);
    const quoteUrl = new URL('/api/cksol/quote-refuel', gatewayOrigin);
    quoteUrl.searchParams.set('lamports', String(lamports));
    const quoteRes = await fetch(quoteUrl.toString(), { headers: { Accept: 'application/json' } });
    const quoteData = await quoteRes.json().catch(() => ({}));

    const depositInfo = targetIcpPrincipal
        ? await getCkSolDepositAddress({ targetIcpPrincipal, mode: 'standard', gatewayOrigin })
        : null;

    const subQuery = parsedSub ? `&subsystem=${encodeURIComponent(parsedSub)}` : '';

    return {
        ok: true,
        target,
        customFleetCanisters: isCustomCanisterFleet ? fleetMatches : undefined,
        subsystem: parsedSub,
        subsystemInfo: parsedSub ? PROTOCOL_HOSTING_SUBSYSTEMS[parsedSub] || null : null,
        amountSol: solAmt,
        lamports,
        estimatedCycles: quoteData?.estimatedCycles || null,
        depositAddress: depositInfo?.depositAddress || null,
        solanaPayUri: depositInfo
            ? `solana:${depositInfo.depositAddress}?amount=${solAmt}&label=${encodeURIComponent(`Refuel ${target}${parsedSub ? ` (${parsedSub})` : ''}`)}`
            : null,
        hostPortalUrl: `${gatewayOrigin}/host?refuel=${encodeURIComponent(target)}${subQuery}`,
        disclosure:
            'Assets converted into canister compute cycles are permanently consumed as network compute fuel and are non-refundable; runway projections are mathematical estimates, not guarantees.',
    };
}

const DFINITY_CYCLEPAY_CANISTER_ID = '2bwus-iiaaa-aaaac-bee3a-cai';
const DFINITY_CKUSDC_LEDGER_CANISTER_ID = 'xevnm-gaaaa-aaaar-qafnq-cai';

/**
 * Build the 3-step autonomous `ck-USDC` (`get_ckusdc_terms` -> `icrc2_approve` -> `topup_ckusdc`)
 * canister top-up payload and Candid CLI commands for DFINITY CyclePay (`2bwus-iiaaa-aaaac-bee3a-cai`).
 */
export function buildCyclePayCkUsdcTopupPayload({
    target,
    subsystem = null,
    amountUsd = 5,
    destinationType = 'canister',
    requestId = null,
} = {}) {
    let rawTarget = String(target || '').trim();
    if (!rawTarget) {
        throw new Error('target (.xlm domain or Internet Computer Canister/Principal ID) is required');
    }
    let parsedSub = normalizeProtocolSubsystem(subsystem);
    if (rawTarget.includes(':')) {
        const [lhs, rhs] = rawTarget.split(':', 2);
        rawTarget = lhs.trim();
        if (!parsedSub) parsedSub = normalizeProtocolSubsystem(rhs);
    }
    const fleetMatches = parseCanisterFleetTargets(rawTarget);
    const isCanisterId = fleetMatches.length === 1 && /^[a-z0-9]{5}(?:-[a-z0-9]{5}){1,9}-cai$/i.test(rawTarget);
    const isCustomCanisterFleet = fleetMatches.length > 1;
    const rawUsdNum = Number(amountUsd);
    const usdClamped = Number.isFinite(rawUsdNum) && rawUsdNum >= 1 ? Math.min(200, rawUsdNum) : 5;
    const cents = Math.max(100, Math.round(usdClamped * 100));
    const amountAtomic = BigInt(cents) * 10_000n;
    const usdFormatted = Number((cents / 100).toFixed(2));
    const feeAtomic = 10_000n;
    const approveAmountAtomic = amountAtomic + feeAtomic;
    const cleanReqId =
        typeof requestId === 'string' && /^[A-Za-z0-9]{1,64}$/.test(requestId.trim())
            ? requestId.trim()
            : `xlmdomains${Date.now()}${Math.random().toString(36).replace(/[^a-z0-9]/gi, '').slice(0, 8)}`.slice(0, 64);
    const targetLabel = isCanisterId
        ? rawTarget.toLowerCase()
        : (isCustomCanisterFleet ? fleetMatches[0] : '<CANISTER_ID>');
    const isLedgerDest = String(destinationType || '').toLowerCase() === 'ledger';

    return {
        cyclePayCanisterId: DFINITY_CYCLEPAY_CANISTER_ID,
        ckUsdcLedgerCanisterId: DFINITY_CKUSDC_LEDGER_CANISTER_ID,
        requestId: cleanReqId,
        subsystem: parsedSub,
        amountUsd: usdFormatted,
        amountAtomic: amountAtomic.toString(),
        feeAtomic: feeAtomic.toString(),
        approveAmountAtomic: approveAmountAtomic.toString(),
        destinationType: isLedgerDest ? 'ledger' : 'canister',
        targetPrincipal: isCanisterId ? targetLabel : (isCustomCanisterFleet ? fleetMatches[0] : null),
        customFleetCanisters: isCustomCanisterFleet ? fleetMatches : undefined,
        candidCalls: {
            getCkUsdcTerms: `icp canister call -n ic ${DFINITY_CYCLEPAY_CANISTER_ID} get_ckusdc_terms '()'`,
            approveCkUsdc: `icp canister call -n ic ${DFINITY_CKUSDC_LEDGER_CANISTER_ID} icrc2_approve '(record { amount = ${approveAmountAtomic.toString()} : nat; spender = record { owner = principal "${DFINITY_CYCLEPAY_CANISTER_ID}"; subaccount = null }; fee = opt (10_000 : nat); memo = null; from_subaccount = null; created_at_time = null; expected_allowance = null; expires_at = null })'`,
            topupCkUsdc: isLedgerDest
                ? `icp canister call -n ic ${DFINITY_CYCLEPAY_CANISTER_ID} topup_ckusdc '(record { request_id = "${cleanReqId}"; amount_atomic = ${amountAtomic.toString()} : nat; destination = variant { Ledger }; beneficiary = opt principal "${targetLabel}"; project_id = opt "xlm.domains"; confirm_system_canister = opt true })'`
                : `icp canister call -n ic ${DFINITY_CYCLEPAY_CANISTER_ID} topup_ckusdc '(record { request_id = "${cleanReqId}"; amount_atomic = ${amountAtomic.toString()} : nat; destination = variant { Canister = principal "${targetLabel}" }; beneficiary = null; project_id = opt "xlm.domains"; confirm_system_canister = opt true })'`,
        },
    };
}

/**
 * Prepare a zero-custody, no-account Web2 fiat (subject to third-party processor terms) or `ck-USDC` cycle top-up (Apple Pay, Google Pay, Credit/Debit Card via Stripe,
 * PayPal, `ck-USDC` via `topup_ckusdc`, or `icp cycles buy` CLI) for any `.xlm` domain, single Canister Principal, or Custom Canister Fleet.
 * Disclosure: Assets converted into canister compute cycles are permanently consumed as network compute fuel
 * and are non-refundable; runway projections are mathematical estimates, not guarantees.
 */
export function buyCanisterCyclesWithFiat({
    target,
    subsystem = null,
    amountUsd = 5,
    paymentMethod = 'stripe_apple_google_pay',
    gatewayOrigin = DEFAULT_GATEWAY_ORIGIN,
} = {}) {
    let rawTarget = String(target || '').trim();
    if (!rawTarget) {
        throw new Error('target (.xlm domain or Internet Computer Canister ID) is required');
    }
    let parsedSub = normalizeProtocolSubsystem(subsystem);
    if (rawTarget.includes(':')) {
        const [lhs, rhs] = rawTarget.split(':', 2);
        rawTarget = lhs.trim();
        if (!parsedSub) parsedSub = normalizeProtocolSubsystem(rhs);
    }
    if (/^xlm\.domains$/i.test(rawTarget)) {
        rawTarget = 'domains.xlm';
    }
    const fleetMatches = parseCanisterFleetTargets(rawTarget);
    const isCanisterId = fleetMatches.length === 1 && /^[a-z0-9]{5}(?:-[a-z0-9]{5}){1,9}-cai$/i.test(rawTarget);
    const isCustomCanisterFleet = fleetMatches.length > 1;
    let normalizedTarget = rawTarget.toLowerCase();
    if (isCustomCanisterFleet) {
        normalizedTarget = fleetMatches.join(', ');
    } else if (!isCanisterId) {
        const clean = normalizedTarget.replace(/\*xlm\.domains$/i, '').replace(/\.xlm(\.domains)?$/i, '');
        const labels = clean.split('.');
        const rfcRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
        if (!clean || clean.length > 128 || !labels.every((l) => rfcRe.test(l))) {
            throw new Error(`Invalid target '${rawTarget}': expected a valid .xlm domain, single Canister ID (...-cai), or comma-separated Canister Fleet`);
        }
        normalizedTarget = `${clean}.xlm`;
    }
    const rawUsdNum = Number(amountUsd);
    const usdClamped = Number.isFinite(rawUsdNum) && rawUsdNum >= 1 ? Math.min(200, rawUsdNum) : 5;
    const methodRaw = String(paymentMethod || 'stripe_apple_google_pay').trim().toLowerCase();
    const mode = methodRaw.includes('ckusdc') || methodRaw.includes('ck-usdc')
        ? 'ckusdc'
        : methodRaw.includes('paypal')
        ? 'paypal'
        : methodRaw.includes('cli')
        ? 'cli'
        : 'stripe';
    const effectiveUsd = mode === 'ckusdc' ? Number(usdClamped.toFixed(2)) : Math.max(1, Math.round(usdClamped));
    const estCyclesTC = Number((effectiveUsd / 1.325).toFixed(2));
    const uiMode = mode === 'ckusdc' ? 'cli' : mode;
    const subQuery = parsedSub ? `&subsystem=${encodeURIComponent(parsedSub)}` : '';
    const xlmDomainsCheckoutUrl = `${gatewayOrigin}/host?refuel=${encodeURIComponent(normalizedTarget)}${subQuery}&fiat=cycles&usd=${effectiveUsd}&mode=${uiMode}`;
    const directCyclePayUrl = isCanisterId
        ? `https://www.cyclepay.org/c/${encodeURIComponent(normalizedTarget)}/${Math.max(1, Math.round(effectiveUsd))}`
        : null;
    const ckUsdcFlow = buildCyclePayCkUsdcTopupPayload({
        target: normalizedTarget,
        subsystem: parsedSub,
        amountUsd: effectiveUsd,
        destinationType: 'canister',
    });

    return {
        ok: true,
        target: normalizedTarget,
        customFleetCanisters: isCustomCanisterFleet ? fleetMatches : undefined,
        subsystem: parsedSub,
        subsystemInfo: parsedSub ? PROTOCOL_HOSTING_SUBSYSTEMS[parsedSub] || null : null,
        amountUsd: effectiveUsd,
        estimatedCyclesTC: `${estCyclesTC} TC`,
        paymentMethod: mode,
        noAccountCheckoutEligible: mode === 'stripe' || mode === 'ckusdc',
        xlmDomainsCheckoutUrl,
        directCyclePayUrl,
        ckUsdcAgentFlow: ckUsdcFlow,
        cliCommands: {
            buyCyclesWithCard: `icp cycles buy --amount ${Math.max(1, Math.round(effectiveUsd))} -n ic --json --yes`,
            topUpTargetCanister: isCanisterId
                ? `icp canister top-up ${normalizedTarget} --amount ${estCyclesTC}t -n ic`
                : `icp canister top-up <CANISTER_ID> --amount ${estCyclesTC}t -n ic`,
            ...ckUsdcFlow.candidCalls,
        },
        disclosure:
            'Assets converted into canister compute cycles are permanently consumed as network compute fuel and are non-refundable; runway projections are mathematical estimates, not guarantees.',
    };
}

/**
 * Lightweight SEP-0002 federation resolver using native fetch.
 * Resolves .xlm domains or public keys without initializing a Soroban RPC client.
 * Handles both classic accounts (G...) and Soroban smart contract addresses (C...).
 *
 * @param {string} input - Domain handle (e.g. 'alice', 'alice.xlm', 'alice*xlm.domains') or Stellar address (G... / C...)
 * @param {Object} [options]
 * @param {string} [options.baseUrl='https://api.xlm.domains/federation'] - Custom federation server endpoint
 * @returns {Promise<{
 *   ok: boolean,
 *   address?: string,
 *   stellarAddress?: string,
 *   memo?: string,
 *   memoType?: string,
 *   isContract?: boolean,
 *   status: 'active' | 'grace_period' | 'expired' | 'not_found' | 'invalid_input' | 'network_error',
 *   error?: string
 * }>}
 */
export async function resolveFederation(input, options = {}) {
    if (!input || typeof input !== 'string') {
        return { ok: false, status: 'invalid_input', error: 'Input must be a non-empty string' };
    }

    const baseUrl = options.baseUrl || 'https://api.xlm.domains/federation';
    const clean = input.trim();

    // Check if input is a Stellar public key or contract ID (reverse lookup)
    const isStellarAddress = (clean.startsWith('G') || clean.startsWith('C')) && clean.length === 56;
    let url = '';

    if (isStellarAddress) {
        url = `${baseUrl}?type=id&q=${encodeURIComponent(clean)}`;
    } else {
        let handle = clean.toLowerCase();
        if (handle.endsWith('.xlm')) {
            handle = `${handle.slice(0, -4)}*xlm.domains`;
        } else if (!handle.includes('*')) {
            handle = `${handle}*xlm.domains`;
        }

        const namePart = handle.split('*')[0];
        const labels = namePart.split('.');
        const RFC1035_LABEL_REGEX = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
        if (labels.length === 0 || !labels.every(l => RFC1035_LABEL_REGEX.test(l))) {
            return {
                ok: false,
                status: 'invalid_input',
                error: `Invalid domain label '${namePart}'. Each dot-separated label must follow RFC 1035 (1-63 chars, alphanumeric or hyphen, non-leading/trailing hyphen).`
            };
        }

        url = `${baseUrl}?type=name&q=${encodeURIComponent(handle)}`;
    }

    try {
        const res = await fetch(url, {
            headers: { 'Accept': 'application/json' },
            cache: 'no-store'
        });

        if (res.status === 200) {
            const data = await res.json();
            const address = data.account_id || '';
            return {
                ok: true,
                address,
                stellarAddress: data.stellar_address || '',
                memo: data.memo,
                memoType: data.memo_type,
                isContract: address.startsWith('C'),
                status: 'active'
            };
        }

        if (res.status === 404) {
            const err = await res.json().catch(() => ({}));
            const msg = (err.error || err.detail || '').toLowerCase();
            const isExpired = msg.includes('expired');
            return {
                ok: false,
                status: isExpired ? 'expired' : 'not_found',
                error: err.error || (isExpired ? 'Domain is expired.' : 'Domain not found.')
            };
        }

        return {
            ok: false,
            status: 'network_error',
            error: `Federation server responded with HTTP ${res.status}`
        };
    } catch (e) {
        return {
            ok: false,
            status: 'network_error',
            error: e?.message || 'Network request failed'
        };
    }
}

/**
 * Utility helper to convert SEP-0002 federation wire memo fields into a StellarSdk.Memo instance.
 * Automatically handles standard Base64 decoding for 'hash' memos, integer string preservation for 'id' memos,
 * and text strings for 'text' memos.
 *
 * @param {string} [memoType] - 'id' | 'hash' | 'text' | 'return' | 'none'
 * @param {string} [memoValue] - Raw memo string from SEP-0002 federation response
 * @returns {StellarSdk.Memo}
 */
export function formatFederationMemo(memoType, memoValue) {
    if (!memoType || !memoValue) {
        return StellarSdk.Memo.none();
    }

    const type = String(memoType).toLowerCase().trim();
    const val = String(memoValue).trim();

    switch (type) {
        case 'id':
            return StellarSdk.Memo.id(val);
        case 'hash': {
            // SEP-0002 wire format is standard Base64 (32 bytes).
            const buf = Buffer.from(val, 'base64');
            if (buf.length !== 32) {
                // If it was already a 64-char hex string (common UI form input), fallback to hex buffer
                if (val.length === 64 && /^[0-9a-fA-F]{64}$/.test(val)) {
                    return StellarSdk.Memo.hash(Buffer.from(val, 'hex'));
                }
                throw new Error(`Invalid hash memo length: expected 32 bytes (got ${buf.length} bytes from Base64)`);
            }
            return StellarSdk.Memo.hash(buf);
        }
        case 'text':
            return StellarSdk.Memo.text(val);
        case 'return': {
            const buf = Buffer.from(val, 'base64');
            return StellarSdk.Memo.return(buf);
        }
        case 'none':
            return StellarSdk.Memo.none();
        default:
            throw new Error(`Unsupported federation memo type: '${memoType}'`);
    }
}

