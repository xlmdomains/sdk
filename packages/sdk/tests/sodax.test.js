import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import * as StellarSdk from '@stellar/stellar-sdk';
import {
    XLMDomainsClient,
    MAINNET_CONTRACTS,
    RWA_STOCK_CONTRACTS,
    getPrice,
    computeNode,
    buildBuyNftIntent,
    buildMintPfpIntent,
} from '../src/index.js';
import {
    HEDERA_INT64_MAX,
    SODAX_PARTNER_FEE_CONFIG,
    normalizeSodaxChainId,
    getCliAgentSodaxConfig,
    executeCrossChainAction,
    executeCrossChainRegistration,
    executeCrossChainX402Payment,
    getIntentReceipts,
    checkHederaTokenAssociation,
} from '../src/adapters/sodaxAdapter.js';

function createMockSodaxClient(overrides = {}) {
    const calls = {
        getQuote: [],
        isAllowanceValid: [],
        approve: [],
        swap: [],
    };

    const client = {
        calls,
        swaps: {
            getQuote: overrides.getQuote || (async (req) => {
                calls.getQuote.push(req);
                return { ok: true, value: { quoted_amount: 10000000n } };
            }),
            isAllowanceValid: overrides.isAllowanceValid || (async (arg) => {
                calls.isAllowanceValid.push(arg);
                return { ok: true, value: false };
            }),
            approve: overrides.approve || (async (arg) => {
                calls.approve.push(arg);
                return { ok: true, value: `0x${'a'.repeat(64)}` };
            }),
            swap: overrides.swap || (async (arg) => {
                calls.swap.push(arg);
                return {
                    ok: true,
                    value: {
                        solverExecutionResponse: { intent_hash: `0x${'b'.repeat(64)}` },
                        intentDeliveryInfo: { srcTxHash: `0x${'c'.repeat(64)}` },
                    },
                };
            }),
        },
    };

    return client;
}

export async function runSodaxUnitTests() {
    console.log('\nRunning SODAX v2.2.0 & SDK Security Hardening Unit Tests...');

    // 1. Canonical MAINNET_CONTRACTS Parity
    const requiredContracts = [
        'registry',
        'vault',
        'depositRouter',
        'globalSwapRouter',
        'crossChainActionRouter',
        'rwaRouter',
        'marketplace',
        'marketplaceRouter',
        'sealedBid',
        'agentFactory',
        'stellarPfp',
        'adminGuard',
        'xlm',
        'xld',
        'usdc',
        'ustry',
        'soda',
        'usdt0',
        'aqua',
        'eurc',
        'usds',
    ];
    for (const key of requiredContracts) {
        assert.equal(
            typeof MAINNET_CONTRACTS[key],
            'string',
            `Expected MAINNET_CONTRACTS.${key} to be defined`
        );
        assert.equal(
            StellarSdk.StrKey.isValidContract(MAINNET_CONTRACTS[key]),
            true,
            `Expected MAINNET_CONTRACTS.${key} (${MAINNET_CONTRACTS[key]}) to be a valid Soroban C-address`
        );
    }

    // 2. Live Soroban Registry Domain Pricing (1-5 yr) & Hook Exports
    assert.equal(getPrice(1, 1).total, 150);
    assert.equal(getPrice(2, 1).total, 75);
    assert.equal(getPrice(3, 1).total, 50);
    assert.equal(getPrice(4, 1).total, 25);
    assert.equal(getPrice(5, 1).total, 10);
    assert.equal(getPrice(5, 1).vault, 5);
    assert.equal(getPrice(8, 3).total, 20);
    assert.equal(getPrice(5, 5).total, 28);
    assert.equal(getPrice(5, 5).vault, 21);
    assert.equal(getPrice(16, 1).total, 5);
    assert.equal(getPrice(16, 5).total, 14);
    assert.throws(() => getPrice(0, 1), /Invalid domainLength/);
    assert.throws(() => getPrice(5, 0), /Invalid durationYears/);
    assert.throws(() => getPrice(5, 6), /Invalid durationYears/);

    const buyNftIntent = buildBuyNftIntent({
        nftContract: MAINNET_CONTRACTS.stellarPfp,
        tokenId: 42n,
        swapsChain: [],
        minUstryOut: 10000000n,
        maxXldAmount: 20000000n,
    });
    assert.equal(buyNftIntent[0], 'BuyNft');
    assert.equal(buyNftIntent[1].token_id, 42n);

    const mintPfpIntent = buildMintPfpIntent({
        uri: 'ipfs://QmAvatarMetadataCid',
        swapsChainToXld: [],
        minXldOut: 50000000n,
    });
    assert.equal(mintPfpIntent[0], 'MintPfp');
    assert.equal(mintPfpIntent[1].min_xld_out, 50000000n);

    // 3. CLI Agent Config Hardening (HTTPS enforcement & partnerFee bounds)
    const defaultCfg = getCliAgentSodaxConfig();
    assert.equal(defaultCfg.api.baseURL, 'https://api.xlm.domains/api/sodax-cli');
    assert.equal(defaultCfg.api.sponsoringApiConfig.headers['X-Sodax-Client'], 'cli');
    assert.equal(defaultCfg.fee, undefined);
    assert.deepEqual(defaultCfg.swaps.partnerFee, SODAX_PARTNER_FEE_CONFIG);
    assert.deepEqual(defaultCfg.bridge.partnerFee, SODAX_PARTNER_FEE_CONFIG);
    assert.deepEqual(defaultCfg.leverageYield.partnerFee, SODAX_PARTNER_FEE_CONFIG);
    assert.equal(defaultCfg.moneyMarket.partnerFee.percentage, 0);
    assert.equal(
        getCliAgentSodaxConfig({ proxyOrigin: 'http://127.0.0.1:8787' }).api.baseURL,
        'http://127.0.0.1:8787/api/sodax-cli'
    );
    assert.throws(
        () => getCliAgentSodaxConfig({ proxyOrigin: 'http://insecure.example.com' }),
        /Insecure proxyOrigin/
    );
    assert.throws(
        () => getCliAgentSodaxConfig({
            partnerFee: { address: '0x8d88e77ee39d7D2cac04D9DF70023d33Ec2141A8', percentage: 250 },
        }),
        /Invalid partnerFee override/
    );

    // 4. Canonical @sodax/types v2.2 Chain Normalization
    assert.equal(normalizeSodaxChainId('base'), '0x2105.base');
    assert.equal(normalizeSodaxChainId('bnb'), '0x38.bsc');
    assert.equal(normalizeSodaxChainId('avalanche'), '0xa86a.avax');
    assert.equal(normalizeSodaxChainId('robinhood'), 'robinhood');
    assert.equal(normalizeSodaxChainId('0x1.ethereum'), 'ethereum');
    assert.equal(normalizeSodaxChainId('0x127.hedera'), 'hedera');
    assert.equal(normalizeSodaxChainId('injective'), 'injective-1');
    assert.equal(normalizeSodaxChainId('xrp'), 'xrp');
    assert.equal(normalizeSodaxChainId('xrpl'), 'xrp');
    assert.equal(normalizeSodaxChainId('zcash'), 'zcash');
    assert.equal(normalizeSodaxChainId('zec'), 'zcash');
    assert.throws(() => normalizeSodaxChainId('unknown-chain'), /Unsupported SODAX chain key/);

    // 5. @sodax/sdk v2.2.0 Happy Path: SolverIntentQuoteRequest, Slippage, & { params, walletProvider }
    const mockWalletProvider = {
        waitForTransactionReceipt: async () => ({ status: 'success' }),
    };
    const mockClient = createMockSodaxClient();
    const regResult = await executeCrossChainRegistration(
        mockClient,
        {
            sourceChain: 'base',
            sourceToken: 'USDC',
            amount: '1000000',
            destToken: 'USDC',
            userAddress: '0x1111111111111111111111111111111111111111',
            walletProvider: mockWalletProvider,
            slippageBps: 50,
        },
        {
            domain: 'hello',
            tld: 'xlm',
            durationYears: 2,
            swapsChainToUsdc: [],
            swapsChainToUstry: [],
            minUstryOut: 100n,
        }
    );

    assert.equal(mockClient.calls.getQuote.length, 1);
    assert.deepEqual(mockClient.calls.getQuote[0], {
        token_src: '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
        token_src_blockchain_id: '0x2105.base',
        token_dst: MAINNET_CONTRACTS.usdc,
        token_dst_blockchain_id: 'stellar',
        amount: 1000000n,
        quote_type: 'exact_input',
        partnerFee: SODAX_PARTNER_FEE_CONFIG,
    });

    assert.equal(mockClient.calls.isAllowanceValid.length, 1);
    assert.equal(mockClient.calls.approve.length, 1);
    assert.equal(mockClient.calls.swap.length, 1);

    const swapCallArg = mockClient.calls.swap[0];
    assert.equal(swapCallArg.walletProvider, mockWalletProvider);
    assert.deepEqual(swapCallArg.extras, { partnerFee: SODAX_PARTNER_FEE_CONFIG });
    assert.ok(swapCallArg.params, 'Expected SwapService.swap to receive { params, walletProvider }');
    assert.equal(swapCallArg.params.minOutputAmount, 9950000n); // 10,000,000 * (1 - 0.005)
    assert.equal(swapCallArg.params.dstAddress, MAINNET_CONTRACTS.crossChainActionRouter);
    assert.ok(swapCallArg.params.data.startsWith('0x') && swapCallArg.params.data.length > 2);

    const receipts = getIntentReceipts(regResult, '0x2105.base');
    assert.equal(receipts.sodaxExplorerUrl, `https://sodaxscan.com/intent/0x${'b'.repeat(64)}`);
    assert.equal(receipts.srcExplorerUrl, `https://basescan.org/tx/0x${'c'.repeat(64)}`);
    assert.equal(getIntentReceipts({ txHash: 'ABCDEF1234' }, 'xrp').srcExplorerUrl, 'https://livenet.xrpl.org/transactions/ABCDEF1234');
    assert.equal(getIntentReceipts({ txHash: 'deadbeef01' }, 'zcash').srcExplorerUrl, 'https://mainnet.zcashexplorer.app/transactions/deadbeef01');

    // 6. Result Unwrapping ({ ok: false }) & Reverted Approval Guard
    const failingQuoteClient = createMockSodaxClient({
        getQuote: async () => ({ ok: false, error: { message: 'No solver liquidity' } }),
    });
    await assert.rejects(
        () => executeCrossChainAction(failingQuoteClient, {
            sourceChain: 'base',
            sourceToken: 'USDC',
            destToken: 'USDC',
            amount: '1000000',
            userAddress: '0x1111111111111111111111111111111111111111',
            walletProvider: mockWalletProvider,
        }),
        /SODAX Quote Failed: No solver liquidity/
    );

    const failingSwapClient = createMockSodaxClient({
        swap: async () => ({ ok: false, error: 'Solver timeout' }),
    });
    await assert.rejects(
        () => executeCrossChainAction(failingSwapClient, {
            sourceChain: 'base',
            sourceToken: 'USDC',
            destToken: 'USDC',
            amount: '1000000',
            userAddress: '0x1111111111111111111111111111111111111111',
            walletProvider: mockWalletProvider,
        }),
        /SODAX Swap Failed: Solver timeout/
    );

    const revertedReceiptProvider = {
        waitForTransactionReceipt: async () => ({ status: 'reverted' }),
    };
    await assert.rejects(
        () => executeCrossChainAction(createMockSodaxClient(), {
            sourceChain: 'base',
            sourceToken: 'USDC',
            destToken: 'USDC',
            amount: '1000000',
            userAddress: '0x1111111111111111111111111111111111111111',
            walletProvider: revertedReceiptProvider,
        }),
        /SODAX Approve Transaction Reverted/
    );

    // 7. Hedera HTS int64 Ceiling Enforcement
    await assert.rejects(
        () => executeCrossChainAction(createMockSodaxClient(), {
            sourceChain: 'hedera',
            sourceToken: 'USDC',
            destToken: 'USDC',
            amount: HEDERA_INT64_MAX + 1n,
            userAddress: '0x1111111111111111111111111111111111111111',
            walletProvider: mockWalletProvider,
        }),
        /Hedera HTS int64 cap exceeded/
    );

    const hederaClient = createMockSodaxClient();
    await executeCrossChainAction(hederaClient, {
        sourceChain: 'hedera',
        sourceToken: 'USDC',
        destToken: 'USDC',
        amount: 5000000n,
        approveAmount: 1n << 128n,
        userAddress: '0x1111111111111111111111111111111111111111',
        walletProvider: mockWalletProvider,
    });
    assert.equal(hederaClient.calls.approve[0].params.inputAmount, HEDERA_INT64_MAX);

    // 8. Sonic Hub bnUSD Confinement Rule
    await assert.rejects(
        () => executeCrossChainAction(createMockSodaxClient(), {
            sourceChain: 'sonic',
            destChain: 'stellar',
            sourceToken: 'USDC',
            destToken: 'bnUSD',
            amount: 1000000n,
            userAddress: '0x1111111111111111111111111111111111111111',
            walletProvider: mockWalletProvider,
        }),
        /bnUSD is confined to the Sonic Hub/
    );

    // 9. Cross-Chain x402 Payment Recipient Forwarding & Spend Validation
    const x402DepositAddr = StellarSdk.Keypair.random().publicKey();
    const x402Client = createMockSodaxClient();
    await executeCrossChainX402Payment(
        x402Client,
        {
            sourceChain: 'base',
            sourceToken: 'USDC',
            destToken: 'USDC',
            amount: '500000',
            userAddress: '0x1111111111111111111111111111111111111111',
            walletProvider: mockWalletProvider,
        },
        {
            depositAddress: x402DepositAddr,
            paymentToken: MAINNET_CONTRACTS.usdc,
            targetToken: MAINNET_CONTRACTS.ustry,
            swapsChain: [],
            minOut: 490000n,
            metadata: {
                domain: 'oracle.xlm',
                endpoint: '/v1/feed',
                currency: 'USDC',
                amount: 0.5,
            },
        }
    );
    assert.equal(
        x402Client.calls.swap[0].params.dstAddress,
        x402DepositAddr,
        'Expected executeCrossChainX402Payment to forward payloadInfo.recipient as dstAddress'
    );

    await assert.rejects(
        () => executeCrossChainX402Payment(
            createMockSodaxClient(),
            {
                sourceChain: 'base',
                sourceToken: 'USDC',
                destToken: 'USDC',
                amount: '0',
                userAddress: '0x1111111111111111111111111111111111111111',
                walletProvider: mockWalletProvider,
            },
            {
                depositAddress: x402DepositAddr,
                swapsChain: [],
                minOut: 100n,
                metadata: { amount: 0.5 },
            }
        ),
        /Invalid amount/
    );

    // 10. Fail-Closed Multichain Resolution & Prototype Pollution Protection (SDK-02)
    const mockDomainClient = new XLMDomainsClient();
    const mockOwnerG = StellarSdk.Keypair.random().publicKey();
    mockDomainClient.resolveDomain = async () => ({
        owner: mockOwnerG,
        records: {
            base: '0x2222222222222222222222222222222222222222',
        },
    });

    const baseRes = await mockDomainClient.resolveDomainMultichain('alice.xlm', '0x2105.base');
    assert.equal(baseRes.activeTargetAddress, '0x2222222222222222222222222222222222222222');
    assert.equal(Object.getPrototypeOf(baseRes.resolvedAddresses), null);

    // Non-Stellar unconfigured chains MUST fail closed (null), NEVER fall back to Stellar G-address or Base smart wallet
    for (const missingChain of ['solana', 'icp', 'bitcoin', '0x1.ethereum', 'sonic', '__proto__', 'constructor', 'toString']) {
        const res = await mockDomainClient.resolveDomainMultichain('alice.xlm', missingChain);
        assert.equal(
            res.activeTargetAddress,
            null,
            `Expected fail-closed null for unconfigured chain '${missingChain}', got ${res.activeTargetAddress}`
        );
    }

    // 11. Hedera Mirror Node Path-Traversal & Receipt Injection Guards
    const badHedera = await checkHederaTokenAssociation('0.0.1234/../../etc/passwd', '0.0.456858');
    assert.equal(badHedera.isAssociated, false);
    assert.match(badHedera.error, /Invalid Hedera account identifier/);

    const sanitizedReceipts = getIntentReceipts(
        { intentHash: '0xabc?evil=1&redirect=true', txHash: '../../evil' },
        'base'
    );
    assert.equal(sanitizedReceipts.intentHash, null);
    assert.equal(sanitizedReceipts.srcTxHash, null);
    assert.equal(sanitizedReceipts.sodaxExplorerUrl, null);
    assert.equal(sanitizedReceipts.srcExplorerUrl, null);

    // 12. RwaRouter v2.0.0 Single-Stock & Multi-Leg Basket Transaction Builders (47 Equities)
    assert.equal(Object.keys(RWA_STOCK_CONTRACTS).length, 47);
    const rwaTestKp = StellarSdk.Keypair.random();
    const rwaAcc = new StellarSdk.Account(rwaTestKp.publicKey(), '100');
    const rwaSdkClient = new XLMDomainsClient();
    const singleStockTx = rwaSdkClient.buildBuyRwaStockTx({
        account: rwaAcc,
        payToken: 'USDC',
        stockToken: 'NVDA',
        payAmountStroops: 100_000_000n,
        minStockOutStroops: 450_000n,
    });
    assert.equal(singleStockTx.operations.length, 1);

    const basketTx = rwaSdkClient.buildSwapRwaBasketTx({
        account: rwaAcc,
        payToken: 'XLD',
        legs: [
            { stockToken: 'SGOV', payAmountStroops: 80_000_000n, minStockOutStroops: 700_000n },
            { stockToken: 'QQQ', payAmountStroops: 20_000_000n, minStockOutStroops: 30_000n },
        ],
    });
    assert.equal(basketTx.operations.length, 1);

    console.log('All SODAX v2.2.0 & SDK Security Hardening Unit Tests Passed!');
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
    runSodaxUnitTests().catch((err) => {
        console.error('SODAX Unit Tests Failed:', err);
        process.exit(1);
    });
}
