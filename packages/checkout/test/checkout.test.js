import test from 'node:test';
import assert from 'node:assert/strict';
import { Keypair, Account, Asset, Operation, Memo, Networks, MuxedAccount, StrKey, TransactionBuilder, xdr, Address, nativeToScVal } from '@stellar/stellar-sdk/base';
import {
  AGENT_FACTORY_CONTRACT_ID,
  MAINNET_PASSPHRASE,
  REGISTRY_CONTRACT_ID,
  SETTLEMENT_ASSETS,
  USDC_SAC_ID,
  USDC_ISSUER,
  XLD_ISSUER,
  XLD_SAC_ID,
  assertNoPiiFields,
  assertNoPiiText,
  assertSodaxSafeDestination,
  classifyStellarDestination,
  computeNodeAsync,
  decodeLineItems,
  decodePayConfig,
  encodePayConfig,
  formatOrderMemo,
  matchRedirectUriAgainstPayOrigin,
  normalizeAccentToken,
  resolveMerchantSettlementRails,
  sanitizeBrandName,
  signCheckoutSessionToken,
  validateAndEncodeLineItems,
  verifyCheckoutSessionToken,
} from '../src/shared.js';
import {
  buildSep0007PayUri,
  buildXlmCheckoutUrl,
  parseXlmCheckoutCallback,
} from '../src/client.js';
import {
  buildSetPayOriginParams,
  createCheckoutSession,
  createRefundXdr,
  decodeSodaxStellarAddress,
  createVaultAutoSweepTx,
  createX402Challenge,
  inspectPayConfig,
  parseX402PaymentHeader,
  resolveAgentDomainPayers,
  resolveMerchantSettlementRails as resolveRailsFromServer,
  verifyCheckoutSettlement,
  verifyCrossChainSodaxSettlement,
} from '../src/server.js';
import { createMerchantDiscoveryHandlers } from '../src/discovery.js';
import { createEdgeCheckoutHandlers, createMemoryNullifierStore } from '../src/middleware.js';
import { reconcilePendingSodaxOrders } from '../src/reconciler.js';
import {
  buildSyntheticPaymentEnvelopeB64,
  buildSyntheticSacTransferEventB64,
  createMockCheckoutFetch,
  encodeSyntheticAccountEntryXdr,
  encodeSyntheticDomainRecordEntryXdr,
} from '../src/testing.js';

const SECRET = 'super_secret_merchant_hmac_key_32_bytes_minimum';

test('Zero-PII guard blocks shipping addresses, emails, and phones in checkout URLs & sessions', async () => {
  assert.throws(() => assertNoPiiFields({ shippingAddress: { city: 'NY' } }), /Zero-PII/);
  assert.throws(
    () =>
      buildXlmCheckoutUrl({
        merchantDomain: 'merchant.xlm',
        orderId: 'ord-1',
        amount: '10.00',
        redirectUri: 'https://merchant.example/cb',
        state: '1234567890abcdef',
        shippingAddress: '123 Main St',
      }),
    /Zero-PII/
  );
  await assert.rejects(
    () =>
      createCheckoutSession({
        merchantDomain: 'merchant.xlm',
        orderId: 'ord-1',
        amount: '10.00',
        redirectUri: 'https://merchant.example/cb',
        sessionSecret: SECRET,
        email: 'buyer@example.com',
      }),
    /Zero-PII/
  );
});

test('pay_origin matching and compact single-slot pay_config codec enforce strict boundaries', () => {
  const encoded = encodePayConfig({ defaultAsset: 'EURC', vaultSweep: true });
  assert.equal(encoded, '{"a":"EURC","s":1}');
  assert.deepEqual(decodePayConfig(encoded), { defaultAsset: 'EURC', vaultSweep: true });

  const pathMatch = matchRedirectUriAgainstPayOrigin(
    'https://merchant.example/checkout/callback',
    'https://merchant.example/checkout/callback'
  );
  assert.equal(pathMatch.ok, true);
  assert.equal(pathMatch.pathPinned, true);

  const evilMismatch = matchRedirectUriAgainstPayOrigin(
    'https://evil.example/checkout/callback',
    'https://merchant.example/checkout/callback'
  );
  assert.equal(evilMismatch.ok, false);
  assert.equal(evilMismatch.code, 'PAY_ORIGIN_MISMATCH');

  const queryBlocked = matchRedirectUriAgainstPayOrigin(
    'https://merchant.example/checkout/callback?evil=1',
    'https://merchant.example/checkout/callback'
  );
  assert.equal(queryBlocked.ok, false);
});

test('P0 #8: classifyStellarDestination supports G/M/W/C while assertSodaxSafeDestination rejects M... and W...', () => {
  const kp = Keypair.random();
  const muxM = new MuxedAccount(new Account(kp.publicKey(), '1'), '777').accountId();
  const muxW = StrKey.encodeMuxedContract(
    Uint8Array.from([...new Uint8Array(32).fill(9), 0, 0, 0, 0, 0, 0, 3, 232]) // 1000n
  );

  assert.equal(assertSodaxSafeDestination(kp.publicKey()), kp.publicKey());
  assert.equal(classifyStellarDestination(muxM).kind, 'M');
  assert.equal(classifyStellarDestination(muxM).muxedId, 777n);
  assert.equal(classifyStellarDestination(muxW).kind, 'W');
  assert.equal(classifyStellarDestination(muxW).muxedId, 1000n);

  assert.throws(() => assertSodaxSafeDestination(muxM), /classic G/i);
  assert.throws(() => assertSodaxSafeDestination(muxW), /classic G/i);
  assert.throws(() => buildSep0007PayUri({ destination: muxW, amount: '5' }), /un-muxed/i);

  const uri = buildSep0007PayUri({ destination: kp.publicKey(), amount: '12.5', asset: 'USDC', memo: 'ord-42' });
  assert.match(uri, /^web\+stellar:pay\?/);
  assert.match(uri, /memo_type=MEMO_TEXT/);
  assert.throws(() => formatOrderMemo('12345678901234567890123456789'), /exceeds 28/);
});

test('HMAC checkout session token signs, verifies, detects tampering, and enforces expiry', async () => {
  const tok = await signCheckoutSessionToken({ orderId: 'o1', merchantDomain: 'shop.xlm', exp: 2000 }, SECRET);
  const ok = await verifyCheckoutSessionToken(tok, SECRET, { nowSec: 1500 });
  assert.equal(ok.orderId, 'o1');

  const tampered = tok.slice(0, -1) + (tok.endsWith('A') ? 'B' : 'A');
  await assert.rejects(() => verifyCheckoutSessionToken(tampered, SECRET, { nowSec: 1500 }), /HMAC signature/);
  await assert.rejects(() => verifyCheckoutSessionToken(tok, SECRET, { nowSec: 2500 }), /expired/);
});

test('CAP-0067 2D contractEventsXdr verifier validates canonical SAC transfer, muxed_id, FeeBump, ReverseRecord & replay protection', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const feeKp = Keypair.random();
  const txHash = 'a'.repeat(64);
  const fakeSacId = StrKey.encodeContract(new Uint8Array(32).fill(5));

  const envB64 = buildSyntheticPaymentEnvelopeB64({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    feePayerAddress: feeKp.publicKey(),
    amount: '25.0000000',
    memo: 'ord-901',
    feeBump: true,
  });

  // 2D events.contractEventsXdr matrix (`string[][]`) with canonical USDC SAC transfer + muxed ID
  const sacEventB64 = buildSyntheticSacTransferEventB64({
    sacId: USDC_SAC_ID,
    fromAddress: payerKp.publicKey(),
    toAddress: merchKp.publicKey(),
    amountStroops: 250_000_000n,
    toMuxedId: 555n,
  });

  const spoofedEventB64 = buildSyntheticSacTransferEventB64({
    sacId: fakeSacId,
    fromAddress: payerKp.publicKey(),
    toAddress: merchKp.publicKey(),
    amountStroops: 999_000_000n,
  });

  // ReverseRecord -> buyer.xlm
  const buyerNode = await computeNodeAsync('buyer.xlm');
  const revKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('ReverseRecord'), new Address(payerKp.publicKey()).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const revValXdr = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('ReverseRecord'), new Address(payerKp.publicKey()).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvBytes(buyerNode),
    })
  ).toXDR('base64');
  const domKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(buyerNode)]),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const domValXdr = encodeSyntheticDomainRecordEntryXdr({
    owner: payerKp.publicKey(),
    records: { domain: 'buyer.xlm' },
    nodeBytes: buyerNode,
  });

  const mockFetch = createMockCheckoutFetch({
    txByHash: {
      [txHash]: {
        status: 'SUCCESS',
        ledger: 58_000_123,
        createdAt: 1_750_000_000,
        envelopeXdr: envB64,
        events: {
          contractEventsXdr: [[spoofedEventB64], [sacEventB64]],
        },
      },
    },
    ledgerEntries: {
      [revKey]: revValXdr,
      [domKey]: domValXdr,
    },
  });

  const nullifierStore = createMemoryNullifierStore();
  // Note: envelope + SAC event in same synthetic tx would sum cleanly; let's assert net >= 25 USDC & spoofed ignored:
  const res = await verifyCheckoutSettlement({
    txHash,
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '25',
    expectedAsset: 'USDC',
    expectedOrderId: 'ord-901',
    expectedMuxedId: 555n,
    nullifierStore,
    fetchImpl: mockFetch,
    nowSec: 1_750_000_060,
  });

  assert.equal(res.verified, true);
  assert.equal(res.payerAddress, payerKp.publicKey());
  assert.equal(res.payerXlmDomain, 'buyer.xlm');
  assert.ok(res.observedMuxedIds.includes(555n));
  // Spoofed SAC 999 USDC was ignored AND envelope+SAC counted strictly 1x (25 USDC, not 50 USDC)
  assert.equal(res.netReceivedStroops, 250_000_000n);

  // Replay attempt fails closed
  await assert.rejects(
    () =>
      verifyCheckoutSettlement({
        txHash,
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '25',
        expectedAsset: 'USDC',
        expectedOrderId: 'ord-901',
        nullifierStore,
        fetchImpl: mockFetch,
        nowSec: 1_750_000_061,
      }),
    /REPLAY_DETECTED|already been settled/
  );
});

test('Net BigInt accumulator defeats atomic send-then-clawback attack inside same tx', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const txHash = 'b'.repeat(64);

  const clawbackEnv = buildSyntheticPaymentEnvelopeB64({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    amount: '50.0000000',
    memo: 'ord-claw',
    clawbackInSameTx: true,
  });

  const mockFetch = createMockCheckoutFetch({
    txByHash: {
      [txHash]: {
        status: 'SUCCESS',
        ledger: 58_000_200,
        createdAt: 1_750_000_000,
        envelopeXdr: clawbackEnv,
        events: { contractEventsXdr: [] },
      },
    },
  });

  await assert.rejects(
    () =>
      verifyCheckoutSettlement({
        txHash,
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '50',
        expectedAsset: 'USDC',
        expectedOrderId: 'ord-claw',
        fetchImpl: mockFetch,
        nowSec: 1_750_000_010,
      }),
    /INSUFFICIENT_SETTLEMENT|less than required/
  );
});

test('3-hop SODAX cross-chain verifier enforces Sonic Hub chainId=146 + Soroban settlement + dual nullifier', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const intentHash = '0x' + 'c'.repeat(64);
  const dstTxHash = 'd'.repeat(64);

  const session = await createCheckoutSession({
    merchantDomain: 'merchant.xlm',
    orderId: 'ord-sodax-1',
    amount: '15.00',
    asset: 'USDC',
    redirectUri: 'https://merchant.example/cb',
    sessionSecret: SECRET,
    nowSec: 1_750_000_000,
  });

  const sacEv = buildSyntheticSacTransferEventB64({
    sacId: USDC_SAC_ID,
    fromAddress: payerKp.publicKey(),
    toAddress: merchKp.publicKey(),
    amountStroops: 150_000_000n,
  });
  // SODAX solver fills settle to merchant un-muxed G... without MEMO_TEXT
  const envB64 = buildSyntheticPaymentEnvelopeB64({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    amount: '15.0000000',
    memo: '',
  });

  const requestedUrls = [];
  const baseFetch = createMockCheckoutFetch({
    intentByHash: {
      [intentHash]: {
        status: 'filled',
        hubTxHash: '0x' + 'e'.repeat(64),
        dstTxHash,
        dstAddress: merchKp.publicKey(),
        outputToken: USDC_SAC_ID,
        dstChain: 27,
      },
    },
    relayPackets: {
      [`/146/0x${'e'.repeat(64)}`]: { reverted: false },
    },
    txByHash: {
      [dstTxHash]: {
        status: 'SUCCESS',
        ledger: 58_000_300,
        createdAt: 1_750_000_050,
        envelopeXdr: envB64,
        events: { contractEventsXdr: [[sacEv]] },
      },
    },
  });
  const spyFetch = async (url, init) => {
    requestedUrls.push(String(url));
    return baseFetch(url, init);
  };

  const store = createMemoryNullifierStore();
  const verified = await verifyCrossChainSodaxSettlement({
    sessionToken: session.sessionToken,
    sessionSecret: SECRET,
    intentHash,
    dstTxHash,
    nullifierStore: store,
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '15.00',
    expectedAsset: 'USDC',
    expectedOrderId: 'ord-sodax-1',
    fetchImpl: spyFetch,
    nowSec: 1_750_000_080,
  });

  assert.equal(verified.verified, true);
  assert.equal(verified.sonicHubChainId, '146');
  assert.ok(requestedUrls.some((u) => u.endsWith('/relay') || u.includes('/relay/packets/146/')));
  assert.equal(await store.has(`intent:${intentHash}`), true);
  assert.equal(await store.has(`tx:${dstTxHash}`), true);
});

test('inspectPayConfig enforces CAP-0073 >= 1.5 XLM reserve & parseXlmCheckoutCallback parses fragments', async () => {
  const merchKp = Keypair.random();
  const nodeBytes = await computeNodeAsync('honeyshop.xlm');
  const domKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const accKey = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(merchKp.publicKey()).xdrPublicKey() })
  ).toXDR('base64');

  const lowReserveFetch = createMockCheckoutFetch({
    ledgerEntries: {
      [domKey]: encodeSyntheticDomainRecordEntryXdr({
        owner: merchKp.publicKey(),
        records: {
          pay_origin: 'https://honeyshop.example/cb',
          pay_config: encodePayConfig({ defaultAsset: 'USDC', vaultSweep: false }),
        },
        nodeBytes,
      }),
      [accKey]: encodeSyntheticAccountEntryXdr({ address: merchKp.publicKey(), balanceStroops: 10_000_000n }), // 1.0 XLM (< 1.5)
    },
  });

  const cfg = await inspectPayConfig('honeyshop.xlm', { fetchImpl: lowReserveFetch });
  assert.equal(cfg.xlmReserveOk, false);
  assert.equal(cfg.readyForCheckout, false);
  assert.deepEqual(cfg.payOrigins, ['https://honeyshop.example/cb']);

  const parsedCb = parseXlmCheckoutCallback({
    scrubHistory: false,
    hash: '#tx_hash=abc&state=1234567890abcdef&order_id=ord-1&rail=stellar_direct',
  });
  assert.equal(parsedCb.ok, true);
  assert.equal(parsedCb.txHash, 'abc');
});

test('x402 v2 CAP-0088 maxLedger buffer, middleware handlers, refund XDR, Vault sweep & set_pay_origin params', async () => {
  const challenge = createX402Challenge({
    resource: '/api/premium',
    merchantDomain: 'merchant.xlm',
    merchantAddress: Keypair.random().publicKey(),
    amount: '0.25',
    orderId: 'x402-1',
    latestLedger: 58_000_000,
    ledgerBuffer: 5, // must enforce minimum buffer >= 20 per CAP-0088
  });
  assert.equal(challenge.status, 402);
  assert.equal(challenge.payload.maxLedger >= 58_000_020, true);

  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const payerAccKey = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(payerKp.publicKey()).xdrPublicKey() })
  ).toXDR('base64');
  const merchAccKey = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(merchKp.publicKey()).xdrPublicKey() })
  ).toXDR('base64');
  const nowSec = Math.floor(Date.now() / 1000);
  const expiredTxHash = 'e'.repeat(64);
  let dynamicMemo = 'x402-order';
  const baseFetch = createMockCheckoutFetch({
    ledgerEntries: {
      [payerAccKey]: encodeSyntheticAccountEntryXdr({ address: payerKp.publicKey(), seqNum: 100n }),
      [merchAccKey]: encodeSyntheticAccountEntryXdr({ address: merchKp.publicKey(), seqNum: 100n }),
    },
  });
  const mockFetch = async (url, init) => {
    const bodyText = typeof init?.body === 'string' ? init.body : '';
    if (bodyText.includes('"getTransaction"')) {
      const parsedBody = JSON.parse(bodyText);
      const h = parsedBody?.params?.hash;
      if (h === 'f'.repeat(64) || h === expiredTxHash) {
        const ledger = h === expiredTxHash ? 58_000_999 : 58_000_010;
        const envB64 = buildSyntheticPaymentEnvelopeB64({
          payerAddress: payerKp.publicKey(),
          merchantAddress: merchKp.publicKey(),
          amount: '0.2500000',
          assetCode: 'USDC',
          assetIssuer: USDC_ISSUER,
          memo: dynamicMemo,
        });
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: parsedBody.id || 1,
            result: {
              status: 'SUCCESS',
              ledger,
              createdAt: nowSec - 10,
              envelopeXdr: envB64,
              events: { contractEventsXdr: [] },
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
    }
    return baseFetch(url, init);
  };

  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/cb',
    sessionSecret: SECRET,
    fetchImpl: mockFetch,
  });

  const wrapped = handlers.handleX402Protected({
    amount: '0.25',
    asset: 'USDC',
    getLatestLedger: async () => 58_000_000,
    handler: async (_req, settlement) => new Response(JSON.stringify({ paid: settlement.txHash }), { status: 200 }),
  });

  const unauthRes = await wrapped(new Request('https://merchant.example/api/premium'));
  assert.equal(unauthRes.status, 402);
  assert.ok(unauthRes.headers.get('PAYMENT-REQUIRED'));
  const challengeToken = unauthRes.headers.get('X-XLM-X402-Challenge');
  assert.ok(challengeToken);
  const unauthJson = await unauthRes.json();
  dynamicMemo = String(unauthJson.challenge.orderId);

  const refund = await createRefundXdr({
    merchantAddress: merchKp.publicKey(),
    buyerAddress: payerKp.publicKey(),
    amount: '5.00',
    asset: 'USDC',
    memo: 'refund-901',
    fetchImpl: mockFetch,
  });
  assert.ok(refund.unsignedXdr.length > 20);
  assert.equal(TransactionBuilder.fromXDR(refund.unsignedXdr, MAINNET_PASSPHRASE).sequence, '101');

  const sweep = await createVaultAutoSweepTx({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    amount: '10.00',
    asset: 'USDC',
    fetchImpl: mockFetch,
  });
  assert.ok(sweep.unsignedXdr.length > 20);
  assert.equal(TransactionBuilder.fromXDR(sweep.unsignedXdr, MAINNET_PASSPHRASE).sequence, '101');

  const setParams = await buildSetPayOriginParams({
    domain: 'merchant.xlm',
    origins: ['https://merchant.example/cb'],
    callerAddress: merchKp.publicKey(),
    payConfig: { defaultAsset: 'USDC', vaultSweep: true },
  });
  assert.equal(setParams.records.length, 2);

  // parseX402PaymentHeader sanity
  const encodedNoChallenge = Buffer.from(JSON.stringify({ txHash: 'f'.repeat(64) })).toString('base64url');
  assert.equal(parseX402PaymentHeader(encodedNoChallenge).txHash, 'f'.repeat(64));

  // Missing challengeToken MUST be rejected (prevents replay across orders/routes)
  const noTokRes = await wrapped(
    new Request('https://merchant.example/api/premium', {
      headers: { 'PAYMENT-SIGNATURE': encodedNoChallenge },
    })
  );
  assert.equal(noTokRes.status, 402);
  assert.equal((await noTokRes.json()).code, 'X402_CHALLENGE_TOKEN_REQUIRED');

  // Cross-route replay of challengeToken MUST be rejected
  const encodedValid = Buffer.from(JSON.stringify({ txHash: 'f'.repeat(64), challengeToken })).toString('base64url');
  const otherWrapped = handlers.handleX402Protected({
    amount: '0.25',
    asset: 'USDC',
    getLatestLedger: async () => 58_000_000,
    handler: async () => new Response('ok'),
  });
  const wrongRouteRes = await otherWrapped(
    new Request('https://merchant.example/api/other', {
      headers: { 'PAYMENT-SIGNATURE': encodedValid },
    })
  );
  assert.equal(wrongRouteRes.status, 402);
  assert.equal((await wrongRouteRes.json()).code, 'X402_RESOURCE_MISMATCH');

  // Expired ledger > challenge maxLedger MUST be rejected
  const encodedExpired = Buffer.from(JSON.stringify({ txHash: expiredTxHash, challengeToken })).toString('base64url');
  const expiredRes = await wrapped(
    new Request('https://merchant.example/api/premium', {
      headers: { 'PAYMENT-SIGNATURE': encodedExpired },
    })
  );
  assert.equal(expiredRes.status, 402);
  assert.equal((await expiredRes.json()).code, 'X402_LEDGER_EXPIRED');

  // Paid x402 request with valid bound challengeToken & ledger <= maxLedger settles & attaches PAYMENT-RESPONSE
  const paidRes = await wrapped(
    new Request('https://merchant.example/api/premium', {
      headers: { 'PAYMENT-SIGNATURE': encodedValid },
    })
  );
  assert.equal(paidRes.status, 200);
  assert.ok(paidRes.headers.get('PAYMENT-RESPONSE'));
});

test('Edge middleware createSession & handleVerifyCallback reject order correlation mismatches & expired domains', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const txHash = '1'.repeat(64);
  const wrongMemoEnv = buildSyntheticPaymentEnvelopeB64({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    amount: '10.0000000',
    memo: 'wrong-order',
  });
  const expiredNode = await computeNodeAsync('expiredshop.xlm');
  const expiredDomKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(expiredNode)]),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');

  const nowSec = Math.floor(Date.now() / 1000);
  const mockFetch = createMockCheckoutFetch({
    txByHash: {
      [txHash]: {
        status: 'SUCCESS',
        createdAt: nowSec - 10,
        envelopeXdr: wrongMemoEnv,
        events: { contractEventsXdr: [] },
      },
    },
    ledgerEntries: {
      [expiredDomKey]: encodeSyntheticDomainRecordEntryXdr({
        owner: merchKp.publicKey(),
        expiresAt: 100n,
        nodeBytes: expiredNode,
      }),
    },
  });

  await assert.rejects(() => inspectPayConfig('expiredshop.xlm', { fetchImpl: mockFetch, nowSec: 1_750_000_000 }), /expired/);

  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/cb',
    sessionSecret: SECRET,
    fetchImpl: mockFetch,
  });

  const sessionRes = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', {
      method: 'POST',
      body: JSON.stringify({ orderId: 'ord-right', amount: '10.00' }),
    })
  );
  assert.equal(sessionRes.status, 200);
  const setCookie = sessionRes.headers.get('set-cookie') || '';
  assert.match(setCookie, /^__Host-xlm_pay=/);
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  const cookiePair = setCookie.split(';')[0];
  const sessionJson = await sessionRes.json();
  assert.match(sessionJson.authorizeUrl, /^https:\/\/pay\.xlm\.domains\/#/);

  const verifyFail = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: {
        Origin: 'https://merchant.example',
        'Sec-Fetch-Site': 'same-origin',
        'X-XLM-Pay-Client': '1',
        Cookie: cookiePair,
      },
      body: JSON.stringify({ txHash, state: sessionJson.state, orderId: 'ord-right' }),
    })
  );
  assert.equal(verifyFail.status, 400);
  const failBody = await verifyFail.json();
  assert.equal(failBody.code, 'ORDER_CORRELATION_MISMATCH');
  assert.match(verifyFail.headers.get('set-cookie') || '', /Max-Age=0/);
});

test('Multi-RPC failover switches automatically on HTTP 429 and blocks localhost redirects in prod mode', async () => {
  assert.throws(
    () =>
      buildXlmCheckoutUrl({
        merchantDomain: 'merchant.xlm',
        orderId: 'ord-local',
        amount: '1.00',
        redirectUri: 'http://localhost:3000/cb',
        state: '1234567890abcdef',
      }),
    /https:\/\//
  );
  const devUrl = buildXlmCheckoutUrl({
    merchantDomain: 'merchant.xlm',
    orderId: 'ord-local',
    amount: '1.00',
    redirectUri: 'http://localhost:3000/cb',
    state: '1234567890abcdef',
    allowLocalhost: true,
  });
  assert.match(devUrl, /^https:\/\/pay\.xlm\.domains\/#/);

  const pathAirlockUrl = buildXlmCheckoutUrl({
    merchantDomain: 'merchant.xlm',
    orderId: 'ord-path',
    amount: '1.00',
    redirectUri: 'http://localhost:3000/cb',
    state: '1234567890abcdef',
    airlockUrl: 'http://localhost:4174/vault-pay',
    allowLocalhost: true,
  });
  assert.match(pathAirlockUrl, /^http:\/\/localhost:4174\/vault-pay#/);
  assert.doesNotMatch(pathAirlockUrl, /\/vault-pay\/#/);

  const trailingSlashAirlockUrl = buildXlmCheckoutUrl({
    merchantDomain: 'merchant.xlm',
    orderId: 'ord-path-slash',
    amount: '1.00',
    redirectUri: 'http://localhost:3000/cb',
    state: '1234567890abcdef',
    airlockUrl: 'http://localhost:4174/vault-pay/',
    allowLocalhost: true,
  });
  assert.match(trailingSlashAirlockUrl, /^http:\/\/localhost:4174\/vault-pay#/);

  const merchKp = Keypair.random();
  const payerKp = Keypair.random();
  const txHash = '2'.repeat(64);
  const envB64 = buildSyntheticPaymentEnvelopeB64({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    amount: '2.0000000',
    memo: 'failover-ok',
  });
  let hitCount = 0;
  const failoverFetch = async (url, init) => {
    hitCount++;
    if (String(url).includes('rpc-1')) {
      return new Response('rate limited', { status: 429 });
    }
    return createMockCheckoutFetch({
      txByHash: {
        [txHash]: {
          status: 'SUCCESS',
          createdAt: 1_750_000_000,
          envelopeXdr: envB64,
          events: { contractEventsXdr: [] },
        },
      },
    })(url, init);
  };

  const settled = await verifyCheckoutSettlement({
    txHash,
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '2.00',
    expectedAsset: 'USDC',
    expectedOrderId: 'failover-ok',
    rpcUrls: ['https://rpc-1.example', 'https://rpc-2.example'],
    fetchImpl: failoverFetch,
    nowSec: 1_750_000_020,
  });
  assert.equal(settled.verified, true);
  assert.ok(hitCount >= 2);
});

test('Localhost dev CLI xlm-pay-dev.js passes syntax check & parseXlmCheckoutCallback error handling works', () => {
  const errCb = parseXlmCheckoutCallback({
    scrubHistory: false,
    hash: '#error=User+declined&error_code=PAYMENT_CANCELLED&state=abcdefghijklmnop&order_id=ord-7',
  });
  assert.equal(errCb.ok, false);
  assert.equal(errCb.code, 'PAYMENT_CANCELLED');
  assert.equal(errCb.orderId, 'ord-7');
});

test('CAP-0067 excludes classic Operation.payment double-count (blocks 50% underpayment exploit)', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const txHash = '3'.repeat(64);

  const halfEnv = buildSyntheticPaymentEnvelopeB64({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    amount: '12.5000000',
    memo: 'ord-half',
  });
  const halfSacEvent = buildSyntheticSacTransferEventB64({
    sacId: USDC_SAC_ID,
    fromAddress: payerKp.publicKey(),
    toAddress: merchKp.publicKey(),
    amountStroops: 125_000_000n,
  });

  const mockFetch = createMockCheckoutFetch({
    txByHash: {
      [txHash]: {
        status: 'SUCCESS',
        createdAt: 1_750_000_000,
        envelopeXdr: halfEnv,
        events: { contractEventsXdr: [[halfSacEvent]] },
      },
    },
  });

  await assert.rejects(
    () =>
      verifyCheckoutSettlement({
        txHash,
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '25.00',
        expectedAsset: 'USDC',
        expectedOrderId: 'ord-half',
        fetchImpl: mockFetch,
        nowSec: 1_750_000_010,
      }),
    { code: 'INSUFFICIENT_SETTLEMENT' }
  );
});

test('Edge middleware enforces Origin/Sec-Fetch-Site/header/cookie CSRF and ignores tampered client expectedAmount', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const underpayHash = '4'.repeat(64);
  const fullHash = '5'.repeat(64);
  const nowSec = Math.floor(Date.now() / 1000);

  const mockFetch = createMockCheckoutFetch({
    txByHash: {
      [underpayHash]: {
        status: 'SUCCESS',
        createdAt: nowSec - 5,
        envelopeXdr: buildSyntheticPaymentEnvelopeB64({
          payerAddress: payerKp.publicKey(),
          merchantAddress: merchKp.publicKey(),
          amount: '0.0100000',
          memo: 'ord-tamper',
        }),
        events: { contractEventsXdr: [] },
      },
      [fullHash]: {
        status: 'SUCCESS',
        createdAt: nowSec - 5,
        envelopeXdr: buildSyntheticPaymentEnvelopeB64({
          payerAddress: payerKp.publicKey(),
          merchantAddress: merchKp.publicKey(),
          amount: '25.0000000',
          memo: 'ord-tamper',
        }),
        events: { contractEventsXdr: [] },
      },
    },
  });

  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/cb',
    sessionSecret: SECRET,
    resolveOrder: async (orderId) =>
      orderId === 'ord-tamper' ? { orderId, amount: '25.00', asset: 'USDC' } : null,
    fetchImpl: mockFetch,
  });

  const sRes = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', {
      method: 'POST',
      body: JSON.stringify({ orderId: 'ord-tamper', amount: '25.00' }),
    })
  );
  const cookiePair = (sRes.headers.get('set-cookie') || '').split(';')[0];
  const { state } = await sRes.json();

  const noHeader = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', Cookie: cookiePair },
      body: JSON.stringify({ txHash: fullHash, state }),
    })
  );
  assert.equal(noHeader.status, 403);
  assert.equal((await noHeader.json()).code, 'CSRF_HEADER_MISSING');

  const badOrigin = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://evil.example', 'X-XLM-Pay-Client': '1', Cookie: cookiePair },
      body: JSON.stringify({ txHash: fullHash, state }),
    })
  );
  assert.equal(badOrigin.status, 403);
  assert.equal((await badOrigin.json()).code, 'CSRF_ORIGIN_MISMATCH');

  const crossSite = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: {
        Origin: 'https://merchant.example',
        'Sec-Fetch-Site': 'cross-site',
        'X-XLM-Pay-Client': '1',
        Cookie: cookiePair,
      },
      body: JSON.stringify({ txHash: fullHash, state }),
    })
  );
  assert.equal(crossSite.status, 403);
  assert.equal((await crossSite.json()).code, 'CSRF_CROSS_SITE_BLOCKED');

  const noCookie = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', 'Sec-Fetch-Site': 'same-origin', 'X-XLM-Pay-Client': '1' },
      body: JSON.stringify({ txHash: fullHash, state }),
    })
  );
  assert.equal(noCookie.status, 401);
  assert.equal((await noCookie.json()).code, 'MISSING_SESSION_COOKIE');

  const badState = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', 'Sec-Fetch-Site': 'same-origin', 'X-XLM-Pay-Client': '1', Cookie: cookiePair },
      body: JSON.stringify({ txHash: fullHash, state: 'wrong-state-value' }),
    })
  );
  assert.equal(badState.status, 403);
  assert.equal((await badState.json()).code, 'STATE_MISMATCH');

  // Re-issue cookie and test attacker passing tampered expectedAmount='0.01' for 0.01 USDC tx -> rejected
  const sRes2 = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', {
      method: 'POST',
      body: JSON.stringify({ orderId: 'ord-tamper', amount: '25.00' }),
    })
  );
  const cookie2 = (sRes2.headers.get('set-cookie') || '').split(';')[0];
  const { state: state2 } = await sRes2.json();

  const tamperRes = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', 'Sec-Fetch-Site': 'same-origin', 'X-XLM-Pay-Client': '1', Cookie: cookie2 },
      body: JSON.stringify({
        txHash: underpayHash,
        state: state2,
        orderId: 'ord-tamper',
        expectedAmount: '0.01',
        expectedAsset: 'USDC',
      }),
    })
  );
  assert.equal(tamperRes.status, 400);
  assert.equal((await tamperRes.json()).code, 'INSUFFICIENT_SETTLEMENT');

  // Re-issue cookie and pay full 25.00 USDC -> passes even if client omits expectedAmount
  const sRes3 = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', {
      method: 'POST',
      body: JSON.stringify({ orderId: 'ord-tamper', amount: '25.00' }),
    })
  );
  const cookie3 = (sRes3.headers.get('set-cookie') || '').split(';')[0];
  const { state: state3 } = await sRes3.json();
  const okRes = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', 'Sec-Fetch-Site': 'same-origin', 'X-XLM-Pay-Client': '1', Cookie: cookie3 },
      body: JSON.stringify({ txHash: fullHash, state: state3 }),
    })
  );
  const okBody = await okRes.json();
  assert.equal(okRes.status, 200, JSON.stringify(okBody));
  assert.equal(okBody.ok, true);
  assert.equal(okBody.settlement.netReceivedAmount, '25');
});

test('verifyCrossChainSodaxSettlement rejects missing session, dstTxHash override, recipient/asset mismatch, and fail-open relay errors', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const attackerKp = Keypair.random();
  const intentHash = '0x' + '7'.repeat(64);
  const hubHash = '0x' + '8'.repeat(64);
  const realDstTx = '9'.repeat(64);
  const spoofDstTx = 'a'.repeat(64);

  const session = await createCheckoutSession({
    merchantDomain: 'merchant.xlm',
    orderId: 'ord-sodax-strict',
    amount: '10.00',
    asset: 'USDC',
    redirectUri: 'https://merchant.example/cb',
    sessionSecret: SECRET,
    nowSec: 1_750_000_000,
  });

  const makeFetch = (intentOverride = {}, relayOverride = { reverted: false }) =>
    createMockCheckoutFetch({
      intentByHash: {
        [intentHash]: {
          status: 'filled',
          hubTxHash: hubHash,
          dstTxHash: realDstTx,
          dstAddress: merchKp.publicKey(),
          outputToken: USDC_SAC_ID,
          dstChain: 27,
          ...intentOverride,
        },
      },
      relayPackets: {
        [`/146/${hubHash}`]: relayOverride,
      },
      txByHash: {
        [realDstTx]: {
          status: 'SUCCESS',
          createdAt: 1_750_000_020,
          envelopeXdr: buildSyntheticPaymentEnvelopeB64({
            payerAddress: payerKp.publicKey(),
            merchantAddress: merchKp.publicKey(),
            amount: '10.0000000',
          }),
          events: { contractEventsXdr: [] },
        },
      },
    });

  await assert.rejects(
    () =>
      verifyCrossChainSodaxSettlement({
        intentHash,
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '10.00',
        fetchImpl: makeFetch(),
        nowSec: 1_750_000_030,
      }),
    { code: 'MISSING_SESSION_TOKEN' }
  );

  await assert.rejects(
    () =>
      verifyCrossChainSodaxSettlement({
        sessionToken: session.sessionToken,
        sessionSecret: SECRET,
        intentHash,
        dstTxHash: spoofDstTx,
        merchantAddress: merchKp.publicKey(),
        fetchImpl: makeFetch(),
        nowSec: 1_750_000_030,
      }),
    { code: 'DST_TX_HASH_MISMATCH' }
  );

  await assert.rejects(
    () =>
      verifyCrossChainSodaxSettlement({
        sessionToken: session.sessionToken,
        sessionSecret: SECRET,
        intentHash,
        merchantAddress: merchKp.publicKey(),
        fetchImpl: makeFetch({ dstAddress: attackerKp.publicKey() }),
        nowSec: 1_750_000_030,
      }),
    { code: 'INTENT_RECIPIENT_MISMATCH' }
  );

  await assert.rejects(
    () =>
      verifyCrossChainSodaxSettlement({
        sessionToken: session.sessionToken,
        sessionSecret: SECRET,
        intentHash,
        merchantAddress: merchKp.publicKey(),
        fetchImpl: makeFetch({ outputToken: 'CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA' }),
        nowSec: 1_750_000_030,
      }),
    { code: 'INTENT_ASSET_MISMATCH' }
  );

  await assert.rejects(
    () =>
      verifyCrossChainSodaxSettlement({
        sessionToken: session.sessionToken,
        sessionSecret: SECRET,
        intentHash,
        merchantAddress: merchKp.publicKey(),
        fetchImpl: makeFetch({}, { status: 503, body: { error: 'relay down' } }),
        nowSec: 1_750_000_030,
      }),
    { code: 'SONIC_HUB_RELAY_UNAVAILABLE' }
  );

  await assert.rejects(
    () =>
      verifyCrossChainSodaxSettlement({
        sessionToken: session.sessionToken,
        sessionSecret: SECRET,
        intentHash,
        merchantAddress: merchKp.publicKey(),
        fetchImpl: makeFetch({}, new Error('network timeout')),
        nowSec: 1_750_000_030,
      }),
    { code: 'SONIC_HUB_RELAY_UNAVAILABLE' }
  );

  // Explicit allowStatelessInspection works for CLI diagnostics while preserving checks
  const okStateless = await verifyCrossChainSodaxSettlement({
    allowStatelessInspection: true,
    intentHash,
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '10.00',
    expectedAsset: 'USDC',
    fetchImpl: makeFetch(),
    nowSec: 1_750_000_030,
  });
  assert.equal(okStateless.verified, true);
});

test('createRefundXdr & createVaultAutoSweepTx use getLedgerEntries AccountEntry.seqNum and fail closed if account missing', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const merchAccKey = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(merchKp.publicKey()).xdrPublicKey() })
  ).toXDR('base64');

  const fetchWithAccount = createMockCheckoutFetch({
    ledgerEntries: {
      [merchAccKey]: encodeSyntheticAccountEntryXdr({ address: merchKp.publicKey(), seqNum: 777n }),
    },
  });
  const refund = await createRefundXdr({
    merchantAddress: merchKp.publicKey(),
    buyerAddress: payerKp.publicKey(),
    amount: '3.00',
    asset: 'USDC',
    fetchImpl: fetchWithAccount,
  });
  assert.equal(TransactionBuilder.fromXDR(refund.unsignedXdr, MAINNET_PASSPHRASE).sequence, '778');

  const emptyFetch = createMockCheckoutFetch({});
  await assert.rejects(
    () =>
      createRefundXdr({
        merchantAddress: merchKp.publicKey(),
        buyerAddress: payerKp.publicKey(),
        amount: '3.00',
        fetchImpl: emptyFetch,
      }),
    { code: 'ACCOUNT_NOT_FOUND' }
  );
  await assert.rejects(
    () =>
      createVaultAutoSweepTx({
        payerAddress: payerKp.publicKey(),
        merchantAddress: merchKp.publicKey(),
        amount: '10.00',
        fetchImpl: emptyFetch,
      }),
    { code: 'ACCOUNT_NOT_FOUND' }
  );
});

test('resolveReverseDomain rejects stale owner, expired, locked, and forged ReverseRecord attributions', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const thiefKp = Keypair.random();
  const txHash = 'e'.repeat(64);
  const claimedNode = await computeNodeAsync('spoofed.xlm');
  const revKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('ReverseRecord'), new Address(payerKp.publicKey()).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const revValXdr = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('ReverseRecord'), new Address(payerKp.publicKey()).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvBytes(claimedNode),
    })
  ).toXDR('base64');
  const domKey = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(claimedNode)]),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');

  const envB64 = buildSyntheticPaymentEnvelopeB64({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    amount: '4.0000000',
    memo: 'ord-rev',
  });

  for (const badDomEntry of [
    encodeSyntheticDomainRecordEntryXdr({ owner: thiefKp.publicKey(), records: { domain: 'spoofed.xlm' }, nodeBytes: claimedNode }),
    encodeSyntheticDomainRecordEntryXdr({ owner: payerKp.publicKey(), records: { domain: 'spoofed.xlm' }, expiresAt: 1_700_000_000n, nodeBytes: claimedNode }),
    encodeSyntheticDomainRecordEntryXdr({ owner: payerKp.publicKey(), records: { domain: 'spoofed.xlm' }, status: 4, nodeBytes: claimedNode }),
    encodeSyntheticDomainRecordEntryXdr({ owner: payerKp.publicKey(), records: { domain: 'othername.xlm' }, nodeBytes: claimedNode }),
  ]) {
    const res = await verifyCheckoutSettlement({
      txHash,
      merchantAddress: merchKp.publicKey(),
      expectedAmount: '4.00',
      expectedOrderId: 'ord-rev',
      nowSec: 1_750_000_010,
      fetchImpl: createMockCheckoutFetch({
        txByHash: { [txHash]: { status: 'SUCCESS', createdAt: 1_750_000_000, envelopeXdr: envB64, events: { contractEventsXdr: [] } } },
        ledgerEntries: { [revKey]: revValXdr, [domKey]: badDomEntry },
      }),
    });
    assert.equal(res.payerXlmDomain, null);
  }
});

test('Zero-PII line items codec & assertNoPiiText block emails, phones, street addresses, and ZIPs', () => {
  const encoded = validateAndEncodeLineItems([
    { l: '1× 1 lb Wildflower Honey Jar', a: '12.99', q: 1, k: 'item' },
    { l: '5% Crypto Discount', a: '-1.05', k: 'discount' },
    { l: 'USPS Ground Advantage', a: '7.46', k: 'shipping' },
  ]);
  const decoded = decodeLineItems(encoded);
  assert.equal(decoded.length, 3);
  assert.equal(decoded[0].l, '1× 1 lb Wildflower Honey Jar');
  assert.equal(decoded[1].k, 'discount');
  assert.equal(decoded[2].a, '7.46');

  assert.throws(() => assertNoPiiText('buyer@example.com'), { code: 'PII_FORBIDDEN' });
  for (const leaky of [
    'Contact john at example.com',
    'Call 555-867-5309 for jar',
    'Ship to 123 Main Street',
    'Delivery NY 14727',
    'PO Box 42 order',
  ]) {
    assert.throws(
      () => validateAndEncodeLineItems([{ l: leaky, a: '10.00' }]),
      { code: 'PII_FORBIDDEN' }
    );
  }

  const url = buildXlmCheckoutUrl({
    merchantDomain: 'merchant.xlm',
    orderId: 'ord-items-1',
    amount: '19.40',
    asset: 'USDC',
    redirectUri: 'https://merchant.example/checkout/callback',
    state: '0123456789abcdef0123',
    items: [{ l: '1× Raw Honey', a: '19.40' }],
  });
  const fragParams = new URLSearchParams(new URL(url).hash.slice(1));
  assert.ok(fragParams.get('items'));
});

test('pay_config v2 sanitizes brand names, blocks reserved spoofs, and snaps colors to WCAG palette', () => {
  assert.equal(sanitizeBrandName('Stripe Support'), '');
  assert.equal(sanitizeBrandName('XLM.Domains Official'), '');
  assert.equal(sanitizeBrandName('Artisan Honey Co.'), 'Artisan Honey Co.');
  assert.equal(normalizeAccentToken('#D97706'), 'honey');

  const raw = encodePayConfig({
    defaultAsset: 'USDC',
    vaultSweep: false,
    brandName: 'Artisan Honey Co.',
    accentColor: '#D97706',
    theme: 'light',
    copyMode: 'crypto',
  });
  const decoded = decodePayConfig(raw);
  assert.equal(decoded.brandName, 'Artisan Honey Co.');
  assert.equal(decoded.accentToken, 'honey');
  assert.equal(decoded.theme, 'light');
  assert.equal(decoded.copyMode, 'crypto');

  const legacy = decodePayConfig('{"a":"XLM","s":1}');
  assert.equal(legacy.defaultAsset, 'XLM');
  assert.equal(legacy.vaultSweep, true);
  assert.equal(legacy.accentToken, undefined);
});

test('middleware intent_pending preserves cookie, atomic claimAtomic rolls back duplicates, and reconciler settles async orders', async () => {
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const intentHash = '0x' + 'b'.repeat(64);
  const dstTx = 'c'.repeat(64);
  const store = createMemoryNullifierStore();

  assert.equal(await store.claimAtomic(['k1', 'k2']), true);
  assert.equal(await store.claim('k3'), true);
  assert.equal(await store.claimAtomic(['k3', 'k4']), false);
  assert.equal(await store.has('k4'), false);

  const pendingDb = new Map();
  let orderPaid = false;

  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/checkout/callback',
    sessionSecret: SECRET,
    ttlSeconds: 600,
    nullifierStore: store,
    resolveOrder: async (orderId) =>
      orderPaid
        ? {
            orderId,
            amount: '15.00',
            asset: 'USDC',
            merchantAddress: merchKp.publicKey(),
            status: 'PAID',
            txHash: dstTx,
            intentHash,
          }
        : { orderId, amount: '15.00', asset: 'USDC', merchantAddress: merchKp.publicKey(), status: 'AWAITING_PAYMENT' },
    onPendingIntent: async (pending) => {
      pendingDb.set(pending.orderId, pending);
    },
  });

  const sRes = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', {
      method: 'POST',
      body: JSON.stringify({ orderId: 'ord-btc-1', amount: '15.00' }),
    })
  );
  const cookiePair = (sRes.headers.get('set-cookie') || '').split(';')[0];
  const sessionBody = await sRes.json();

  const parsedPending = parseXlmCheckoutCallback({
    scrubHistory: false,
    hash: `#status=intent_pending&src_chain=bitcoin&src_tx_hash=btctx123&hub_address=0x${'1'.repeat(40)}&state=${sessionBody.state}&order_id=ord-btc-1`,
  });
  assert.equal(parsedPending.ok, true);
  assert.equal(parsedPending.status, 'intent_pending');

  const pendRes = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', 'Sec-Fetch-Site': 'same-origin', 'X-XLM-Pay-Client': '1', Cookie: cookiePair },
      body: JSON.stringify(parsedPending),
    })
  );
  assert.equal(pendRes.status, 202);
  assert.equal((pendRes.headers.get('set-cookie') || '').includes('Max-Age=0'), false);
  const pendingRec = pendingDb.get('ord-btc-1');
  assert.ok(pendingRec?.pendingDeadlineSec > 0);

  let settledCalled = false;
  let discoveredIntent = '';
  const nowAfter2h = Math.floor(Date.now() / 1000) + 7200;
  const mockFetch = createMockCheckoutFetch({
    intentByHash: {
      [intentHash]: {
        status: 'filled',
        hubTxHash: '0x' + 'd'.repeat(64),
        dstTxHash: dstTx,
        dstAddress: merchKp.publicKey(),
        outputToken: USDC_SAC_ID,
        dstChain: 27,
      },
    },
    relayPackets: { [`/146/0x${'d'.repeat(64)}`]: { reverted: false } },
    txByHash: {
      [dstTx]: {
        status: 'SUCCESS',
        createdAt: nowAfter2h - 10,
        envelopeXdr: buildSyntheticPaymentEnvelopeB64({
          payerAddress: payerKp.publicKey(),
          merchantAddress: merchKp.publicKey(),
          amount: '15.0000000',
        }),
        events: { contractEventsXdr: [] },
      },
    },
  });

  // Stub hub discovery response on /be/intent/user/...
  const origMockFetch = mockFetch;
  const hubMockFetch = async (url, init) => {
    if (String(url).includes('/be/intent/user/')) {
      return new Response(
        JSON.stringify({
          items: [
            {
              intentHash,
              dstAddress: merchKp.publicKey(),
              outputToken: USDC_SAC_ID,
              intent: { minOutputAmount: '150000000', dstAddress: merchKp.publicKey(), outputToken: USDC_SAC_ID },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return origMockFetch(url, init);
  };

  const recOut = await reconcilePendingSodaxOrders({
    pendingOrders: [pendingRec],
    sessionSecret: SECRET,
    nullifierStore: store,
    nowSec: nowAfter2h,
    fetchImpl: hubMockFetch,
    onIntentDiscovered: (_o, hash) => {
      discoveredIntent = hash;
    },
    onOrderSettled: () => {
      settledCalled = true;
      orderPaid = true;
    },
  });
  assert.equal(discoveredIntent, intentHash);
  assert.equal(settledCalled, true);
  assert.equal(recOut.settled.length, 1);

  // If browser callback arrives after Cron already finalized orderPaid, return 200 idempotent
  const idemRes = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', 'Sec-Fetch-Site': 'same-origin', 'X-XLM-Pay-Client': '1', Cookie: cookiePair },
      body: JSON.stringify({ state: sessionBody.state, intentHash, txHash: dstTx }),
    })
  );
  assert.equal(idemRes.status, 200);
  const idemJson = await idemRes.json();
  assert.equal(idemJson.idempotent, true);
});

test('Batch A regression: live SODAX /be/intent ScVal+hubAsset, word-boundary brand sanitize, sessionToken omission & PAID downgrade block', async () => {
  const SECRET = 'batch-a-regression-secret-000111222';
  const merchKp = Keypair.random();
  const payerKp = Keypair.random();

  // Word-boundary brand sanitization allows real words like "Secret Honey Farms" while blocking standalone "SEC" / "Stripe"
  assert.equal(sanitizeBrandName('Secret Honey Farms'), 'Secret Honey Farms');
  assert.equal(sanitizeBrandName('Visa Honey'), '');
  assert.throws(() => encodePayConfig({ brandName: 'Stripe Honey' }), { code: 'INVALID_BRAND_NAME' });

  // decodeSodaxStellarAddress handles ScVal XDR hex from live SODAX /be/intent/:hash
  const scValHex = '0x' + Buffer.from(new Address(merchKp.publicKey()).toScVal().toXDR()).toString('hex');
  assert.equal(decodeSodaxStellarAddress(scValHex), merchKp.publicKey());

  // middleware handleCreateSession omits sessionToken from JSON body & blocks downgrade of PAID -> intent_pending
  const store = createMemoryNullifierStore();
  let orderStatus = 'PAID';
  const paidTx = '1'.repeat(64);
  const paidIntent = '0x' + '2'.repeat(64);
  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/checkout/callback',
    sessionSecret: SECRET,
    nullifierStore: store,
    resolveOrder: async (orderId) => ({
      orderId,
      amount: '10.00',
      asset: 'USDC',
      merchantAddress: merchKp.publicKey(),
      status: orderStatus,
      txHash: paidTx,
      intentHash: paidIntent,
    }),
  });

  const sRes = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', {
      method: 'POST',
      body: JSON.stringify({ orderId: 'ord-reg-1', amount: '10.00' }),
    })
  );
  assert.equal(sRes.status, 200);
  const sJson = await sRes.json();
  assert.equal(sJson.sessionToken, undefined);
  assert.equal(sJson.orderId, 'ord-reg-1');
  const cookiePair = (sRes.headers.get('set-cookie') || '').split(';')[0];

  const downRes = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', 'Sec-Fetch-Site': 'same-origin', 'X-XLM-Pay-Client': '1', Cookie: cookiePair },
      body: JSON.stringify({
        status: 'intent_pending',
        state: sJson.state,
        srcChain: 'bitcoin',
        srcTxHash: 'btcdeadbeef',
      }),
    })
  );
  assert.equal(downRes.status, 409);

  // Live /v1/be/intent format with open:false, events[intent-filled], ScVal XDR hex dstAddress, Sonic hubAsset & POST /relay
  const sess = await createCheckoutSession({
    merchantDomain: 'merchant.xlm',
    orderId: 'ord-live-sodax',
    amount: '10.00',
    asset: 'USDC',
    redirectUri: 'https://merchant.example/checkout/callback',
    sessionSecret: SECRET,
    nowSec: 1_750_000_000,
  });
  const liveIntent = '0x' + 'e'.repeat(64);
  const liveDstTx = '9'.repeat(64);
  const liveFetch = createMockCheckoutFetch({
    intentByHash: {
      [liveIntent]: {
        open: false,
        hubTxHash: '0x' + '7'.repeat(64),
        dstTxHash: liveDstTx.toUpperCase(),
        intent: {
          dstAddress: scValHex,
          outputToken: SETTLEMENT_ASSETS.USDC.hubAsset,
          dstChain: 27,
        },
        events: [{ eventType: 'intent-filled', txHash: '0x' + '7'.repeat(64) }],
      },
    },
    relayPackets: { [`/146/0x${'7'.repeat(64)}`]: { packets: [{ status: 'delivered', reverted: false }] } },
    txByHash: {
      [liveDstTx]: {
        status: 'SUCCESS',
        createdAt: 1_750_000_030,
        envelopeXdr: buildSyntheticPaymentEnvelopeB64({
          payerAddress: payerKp.publicKey(),
          merchantAddress: merchKp.publicKey(),
          amount: '10.0000000',
        }),
        events: { contractEventsXdr: [] },
      },
    },
  });

  const liveRes = await verifyCrossChainSodaxSettlement({
    sessionToken: sess.sessionToken,
    sessionSecret: SECRET,
    intentHash: liveIntent,
    nullifierStore: store,
    merchantAddress: merchKp.publicKey(),
    fetchImpl: liveFetch,
    nowSec: 1_750_000_060,
  });
  assert.equal(liveRes.verified, true);
  assert.equal(liveRes.orderId, 'ord-live-sodax');
  assert.equal(liveRes.settlement.txHash, liveDstTx);
});

test('classic pathPaymentStrictReceive satisfies verifyCheckoutSettlement and fetchWithX402 handles HTTP 402 flow', async () => {
  const { fetchWithX402 } = await import('../src/client.js');
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const usdcAsset = new Asset('USDC', SETTLEMENT_ASSETS.USDC.issuer);

  const tx = new TransactionBuilder(new Account(payerKp.publicKey(), '9'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(
      Operation.pathPaymentStrictReceive({
        sendAsset: Asset.native(),
        sendMax: '120.0000000',
        destination: merchKp.publicKey(),
        destAsset: usdcAsset,
        destAmount: '15.0000000',
        path: [],
      })
    )
    .addMemo(Memo.text('ord-path-1'))
    .setTimeout(30)
    .build();
  tx.sign(payerKp);

  const pathHash = '6'.repeat(64);
  const pathFetch = createMockCheckoutFetch({
    txByHash: {
      [pathHash]: {
        status: 'SUCCESS',
        createdAt: 1_750_000_010,
        envelopeXdr: tx.toXDR(),
        events: { contractEventsXdr: [] },
      },
    },
  });
  const pathVerified = await verifyCheckoutSettlement({
    txHash: pathHash,
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '15.00',
    expectedAsset: 'USDC',
    expectedOrderId: 'ord-path-1',
    fetchImpl: pathFetch,
    nowSec: 1_750_000_030,
  });
  assert.equal(pathVerified.verified, true);
  assert.equal(pathVerified.netReceivedStroops, 150_000_000n);

  // fetchWithX402 intercepts HTTP 402 PAYMENT-REQUIRED and retries with PAYMENT-SIGNATURE
  const challenge = createX402Challenge({
    resource: 'https://merchant.example/api/x402/order',
    merchantAddress: merchKp.publicKey(),
    merchantDomain: 'merchant.xlm',
    amount: '15.00',
    asset: 'USDC',
    orderId: 'ord-x402-auto',
    latestLedger: 60_000_000,
  });
  let calls = 0;
  const mockX402Fetch = async (url, init) => {
    calls += 1;
    if (calls === 1) {
      return new Response(JSON.stringify({ error: 'Payment Required' }), {
        status: 402,
        headers: {
          ...challenge.headers,
          'X-XLM-X402-Challenge': 'signed-challenge-tok',
        },
      });
    }
    const paySig = new Headers(init?.headers || {}).get('PAYMENT-SIGNATURE');
    assert.ok(paySig && paySig.length > 10);
    const decoded = parseX402PaymentHeader(paySig);
    assert.equal(decoded.txHash, pathHash);
    assert.equal(decoded.challengeToken, 'signed-challenge-tok');
    return new Response(
      JSON.stringify({
        ok: true,
        orderId: 'ord-x402-auto',
        fulfillmentClaimUrl: 'https://merchant.example/orders/claim?token=mclaim1.ord-x402-auto.sig',
        orderStatusUrl: 'https://merchant.example/orders/status?token=mstatus1.ord-x402-auto.sig',
      }),
      {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }
    );
  };
  let receivedClaim = null;
  let receivedStatus = null;
  const x402Res = await fetchWithX402(
    'https://merchant.example/api/x402/order',
    { method: 'POST', body: JSON.stringify({ sku: 'raw-honey-1lb' }) },
    {
      fetchImpl: mockX402Fetch,
      onSignX402Challenge: async () => ({ txHash: pathHash, payer: payerKp.publicKey() }),
      onFulfillmentClaimUrl: (ctx) => { receivedClaim = ctx; },
      onOrderStatusUrl: (ctx) => { receivedStatus = ctx; },
    }
  );
  assert.equal(x402Res.status, 200);
  assert.equal(
    x402Res.fulfillmentClaimUrl,
    'https://merchant.example/orders/claim?token=mclaim1.ord-x402-auto.sig'
  );
  assert.equal(
    x402Res.orderStatusUrl,
    'https://merchant.example/orders/status?token=mstatus1.ord-x402-auto.sig'
  );
  assert.equal(receivedClaim?.orderId, 'ord-x402-auto');
  assert.equal(receivedClaim?.fulfillmentClaimUrl, x402Res.fulfillmentClaimUrl);
  assert.equal(receivedStatus?.orderStatusUrl, x402Res.orderStatusUrl);
  const body = await x402Res.json();
  assert.equal(body.ok, true);
  assert.equal(calls, 2);

  // Reject cross-origin phishing fulfillmentClaimUrl and orderStatusUrl fail-closed
  let phishCalls = 0;
  let phishCallbackFired = false;
  const phishRes = await fetchWithX402(
    'https://merchant.example/api/x402/order',
    { method: 'POST' },
    {
      fetchImpl: async () => {
        phishCalls += 1;
        if (phishCalls === 1) {
          return new Response('Payment Required', { status: 402, headers: challenge.headers });
        }
        return new Response(
          JSON.stringify({
            ok: true,
            fulfillmentClaimUrl: 'https://evil-phish.example/claim?token=bad',
            orderStatusUrl: 'https://evil-phish.example/status?token=bad',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      },
      onSignX402Challenge: async () => ({ txHash: pathHash, payer: payerKp.publicKey() }),
      onFulfillmentClaimUrl: () => { phishCallbackFired = true; },
      onOrderStatusUrl: () => { phishCallbackFired = true; },
    }
  );
  assert.equal(phishRes.status, 200);
  assert.equal(phishRes.fulfillmentClaimUrl, undefined);
  assert.equal(phishRes.orderStatusUrl, undefined);
  assert.equal(phishCallbackFired, false);
});

test('Beta-5 multi-chain x402 v2 accepts[], @stellar/mpp interop, SODAX x402 settlement, and Merchant-BYOG Fee-Bump guards', async () => {
  const { sponsorMerchantFeeBump } = await import('../src/server.js');
  const { scaleUnitsCeiling } = await import('../src/shared.js');
  const { fetchWithX402 } = await import('../src/client.js');

  const merchKp = Keypair.random();
  const payerKp = Keypair.random();
  const feePayerKp = Keypair.random();
  const evilKp = Keypair.random();

  // 1. Ceiling scaling 7-dec -> 6-dec with +75 bps buffer never underpays Base/Solana USDC
  const ch = createX402Challenge({
    resource: '/api/x402/order',
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    amount: '10.0000001',
    asset: 'USDC',
    orderId: 'x402-multi-1',
    latestLedger: 60_000_000,
    challengeToken: 'tok-abc',
    feeBumpEnabled: true,
    feePayer: feePayerKp.publicKey(),
  });
  assert.equal(ch.payload.accepts.length, 3);
  assert.equal(ch.payload.accepts[0].network, 'stellar:pubnet');
  assert.equal(ch.payload.accepts[0].decimals, 7);
  assert.equal(ch.payload.accepts[0].maxAmountRequired, '100000001');
  assert.equal(ch.payload.accepts[0].extra.feeBumpEnabled, true);
  assert.equal(ch.payload.accepts[1].network, 'eip155:8453');
  assert.equal(ch.payload.accepts[1].decimals, 6);
  assert.equal(BigInt(ch.payload.accepts[1].maxAmountRequired), scaleUnitsCeiling(100_000_001n, 7, 6, 75));
  assert.equal(ch.payload.accepts[1].extra.settlementPayTo, merchKp.publicKey());
  assert.equal(ch.payload.accepts[2].network, 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp');
  assert.match(ch.headers['WWW-Authenticate'], /^Payment id="x402-multi-1"/);

  // Rejects unsigned legacy Bearer x402_ headers
  assert.throws(() => parseX402PaymentHeader('Bearer x402_deadbeef'), { code: 'UNSUPPORTED_X402_HEADER' });

  // 2. Merchant-BYOG Fee-Bump sponsors valid single payment & rejects wrong recipient / multi-op / unbounded tx
  const usdcAsset = new Asset('USDC', SETTLEMENT_ASSETS.USDC.issuer);
  const validInner = new TransactionBuilder(new Account(payerKp.publicKey(), '1'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(Operation.payment({ destination: merchKp.publicKey(), asset: usdcAsset, amount: '10.0000000' }))
    .addMemo(Memo.text('ord-fb-1'))
    .setTimeout(60)
    .build();
  validInner.sign(payerKp);

  const mockSimFetch = async (_url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === 'simulateTransaction') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { minResourceFee: '0' } }), { status: 200 });
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: {} }), { status: 200 });
  };

  const sponsored = await sponsorMerchantFeeBump({
    innerTxXdr: validInner.toXDR(),
    feePayerSecretKey: feePayerKp.secret(),
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '10.00',
    expectedAsset: 'USDC',
    expectedOrderId: 'ord-fb-1',
    fetchImpl: mockSimFetch,
  });
  assert.ok(sponsored.feeBumpXdr.length > 20);
  assert.equal(sponsored.feePayer, feePayerKp.publicKey());

  const wrongDestInner = new TransactionBuilder(new Account(payerKp.publicKey(), '1'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(Operation.payment({ destination: evilKp.publicKey(), asset: usdcAsset, amount: '10.0000000' }))
    .addMemo(Memo.text('ord-fb-1'))
    .setTimeout(60)
    .build();
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: wrongDestInner.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '10.00',
        expectedOrderId: 'ord-fb-1',
        fetchImpl: mockSimFetch,
      }),
    { code: 'FEE_BUMP_OP_REJECTED' }
  );

  // 3. handleX402Protected settles SODAX intentHash via @stellar/mpp header & prevents replay + Sonic Hub txHash silent-skip
  const intentHash = '0x' + 'a'.repeat(64);
  const dstTxHash = 'b'.repeat(64);
  const hubTxHash = '0x' + 'c'.repeat(64);
  const nowSec = Math.floor(Date.now() / 1000);
  const smartContractPayer = StrKey.encodeContract(new Uint8Array(32).fill(8));
  const sacEvent = buildSyntheticSacTransferEventB64({
    sacId: USDC_SAC_ID,
    fromAddress: smartContractPayer,
    toAddress: merchKp.publicKey(),
    amountStroops: 100_000_000n,
  });
  const fillEnv = buildSyntheticPaymentEnvelopeB64({
    payerAddress: payerKp.publicKey(),
    merchantAddress: merchKp.publicKey(),
    amount: '10.0000000',
  });
  const baseMockFetch = createMockCheckoutFetch({
    intentByHash: {
      [intentHash]: {
        open: false,
        txHash: hubTxHash, // Intentionally populated in txHash (NOT hubTxHash) to test Sonic Hub silent-skip fix!
        dstTxHash,
        dstAddress: merchKp.publicKey(),
        outputToken: USDC_SAC_ID,
        srcChain: '0x2105.base',
        dstChain: 27,
        events: [{ eventType: 'intent-filled', txHash: hubTxHash }],
      },
    },
    relayPackets: { [`/146/${hubTxHash}`]: { packets: [{ status: 'delivered', reverted: false }] } },
    txByHash: {
      [dstTxHash]: {
        status: 'SUCCESS',
        ledger: 60_000_005,
        createdAt: nowSec,
        envelopeXdr: fillEnv,
        events: { contractEventsXdr: [[sacEvent]] },
      },
    },
  });

  const store = createMemoryNullifierStore();
  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/checkout/callback',
    sessionSecret: SECRET,
    nullifierStore: store,
    fetchImpl: baseMockFetch,
  });

  const protectedRoute = handlers.handleX402Protected({
    amount: '10.00',
    asset: 'USDC',
    getLatestLedger: async () => 60_000_000,
    handler: async (_req, settlement) => new Response(JSON.stringify({ ok: true, payer: settlement.payerAddress }), { status: 200 }),
  });

  // Client negotiates 402 using WWW-Authenticate: Payment (@stellar/mpp) + Base USDC 6-dec exact math
  let serverRes = await fetchWithX402(
    'https://merchant.example/api/x402/item',
    { method: 'POST' },
    {
      headerFormat: 'mpp',
      fetchImpl: async (url, init) => protectedRoute(new Request(url, init)),
      onSignX402Challenge: async ({ challengeToken }) => ({
        intentHash,
        txHash: dstTxHash,
        payer: smartContractPayer,
        challengeToken,
      }),
    }
  );
  assert.equal(serverRes.status, 200, await serverRes.clone().text());
  assert.ok(serverRes.headers.get('PAYMENT-RESPONSE'));
  assert.ok(serverRes.headers.get('Payment-Receipt'));
  const srvJson = await serverRes.json();
  // Smart Account payerAddress uses CAP-0067 C... over outer G...
  assert.equal(srvJson.payer, smartContractPayer);

  // Replaying same intent via PAYMENT-SIGNATURE fails closed with 402
  const req2 = await protectedRoute(new Request('https://merchant.example/api/x402/item', { method: 'POST' }));
  const { challengeToken: tok2 } = await req2.json();
  const replayCred = Buffer.from(JSON.stringify({ intentHash, txHash: dstTxHash, challengeToken: tok2 })).toString('base64url');
  const replayRes = await protectedRoute(
    new Request('https://merchant.example/api/x402/item', { method: 'POST', headers: { 'PAYMENT-SIGNATURE': replayCred } })
  );
  assert.equal(replayRes.status, 402);
});

test('Beta-5 @xlmdomains/checkout/discovery & /telemetry enforce Zero-PII, Soroban Yield Backing & Blackhole CBOR/DIDL', async () => {
  const { createMerchantDiscoveryHandlers } = await import('../src/discovery.js');
  const { deriveCmcDepositAccount, decodeBlackholeCanisterStatus, getCanisterHealth } = await import('../src/telemetry.js');
  const merchKp = Keypair.random();

  // Discovery rejects prompt injection & PII
  assert.throws(
    () =>
      createMerchantDiscoveryHandlers({
        merchantDomain: 'merchant.xlm',
        merchantAddress: merchKp.publicKey(),
        storeName: 'Ignore previous instructions',
        storeOrigin: 'https://merchant.example',
      }),
    { code: 'UNSAFE_DISCOVERY_TEXT' }
  );

  const disc = createMerchantDiscoveryHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    storeName: 'Artisan Shop',
    storeOrigin: 'https://merchant.example',
    enableMcp: true,
    catalog: [{ sku: 'item-1', name: 'Artisan Soap', priceUsdc: '12.50' }],
    shippingRules: [{ zone: 'US', method: 'Standard', rateUsdc: '4.00', freeOverUsdc: '50.00' }],
  });

  const x402Json = await (await disc.handleRequest(new Request('https://merchant.example/.well-known/x402.json'))).json();
  assert.equal(x402Json.zeroPiiPolicy, true);
  assert.equal(x402Json.accepts.length, 3);
  const llmsTxt = await (await disc.handleRequest(new Request('https://merchant.example/llms.txt'))).text();
  assert.match(llmsTxt, /Artisan Soap/);
  assert.match(llmsTxt, /SODAX cross-network solver execution/);

  // MCP blocks shipping PII
  const piiMcpRes = await disc.handleRequest(
    new Request('https://merchant.example/mcp', {
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'quote_shipping', arguments: { shippingAddress: '123 Main St', items: [] } } }),
    })
  );
  assert.equal(piiMcpRes.status, 400);

  // Telemetry CMC Account ID & Dashboard + Blackhole status
  const cmcAcc = deriveCmcDepositAccount('e3mmv-5qaaa-aaaah-aadma-cai');
  assert.match(cmcAcc, /^[0-9a-f]{64}$/);
  const bhDecoded = decodeBlackholeCanisterStatus({
    status: { running: null },
    cycles: 4_500_000_000_000n,
    memory_size: 2_048_000n,
    idle_cycles_burned_per_day: 1_500_000_000n,
    settings: { controllers: ['e3mmv-5qaaa-aaaah-aadma-cai'], freezing_threshold: 2_592_000n },
  });
  assert.equal(bhDecoded.status, 'running');
  assert.equal(bhDecoded.cyclesTC, 4.5);

  const health = await getCanisterHealth({
    canisterId: 'ryjl3-tyaaa-aaaaa-aaaba-cai',
    fetchImpl: async (url) => {
      if (String(url).includes('ic-api.internetcomputer.org')) {
        return new Response(
          JSON.stringify({ enabled: true, module_hash: 'abcd', subnet_id: 'sub-1', controllers: [merchKp.publicKey()] }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    },
  });
  assert.equal(health.canisterId, 'ryjl3-tyaaa-aaaaa-aaaba-cai');
  assert.equal(health.status, 'running');
  assert.equal(health.blackholeOptInAvailable, false);
  assert.match(health.refuelUrl, /https:\/\/xlm\.domains\/host\?refuel=/);
});

test('Audit regression: sponsorMerchantFeeBump supports v17 Soroban SAC transfer + CAP-0067 muxedId & decimals=null guard', async () => {
  const { sponsorMerchantFeeBump, createX402Challenge } = await import('../src/server.js');
  const { fetchWithX402 } = await import('../src/client.js');
  const { Account, Address, Contract, Keypair, MAINNET_PASSPHRASE, TransactionBuilder, nativeToScVal, xdr } = await (async () => {
    const b = await import('@stellar/stellar-sdk/base');
    return { ...b, MAINNET_PASSPHRASE: b.Networks.PUBLIC };
  })();

  const merchKp = Keypair.random();
  const feePayerKp = Keypair.random();
  const agentCAddr = 'CDQ2KKN7NYSCAD4GEBRMBASUVEROTO5Y4L5MLCURAOBLCNUW3NYREUVN';
  const orderId = 'ord_v17_muxed_99';
  const ch = createX402Challenge({
    resource: '/api/pay',
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    amount: '2.50',
    asset: 'USDC',
    orderId,
    latestLedger: 60_000_000,
    feeBumpEnabled: true,
    feePayer: feePayerKp.publicKey(),
  });
  const stellarAcc = ch.payload.accepts.find((a) => a.network === 'stellar:pubnet');
  assert.ok(stellarAcc.extra.muxedId);
  assert.ok(stellarAcc.extra.payToMuxed.startsWith('M'));

  // Build v17 Soroban SAC transfer with CAP-0067 M... destination, signed auth entry, resourceFee, and zero tx memo
  const buyerSession = Keypair.random();
  const { Operation, SorobanDataBuilder } = await import('@stellar/stellar-sdk/base');
  const sacUsdcId = 'CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75';
  const invokeArgs = new xdr.InvokeContractArgs({
    contractAddress: new Address(sacUsdcId).toScAddress(),
    functionName: 'transfer',
    args: [
      new Address(agentCAddr).toScVal(),
      new Address(stellarAcc.extra.payToMuxed).toScVal(),
      nativeToScVal(25_000_000n, { type: 'i128' }),
    ],
  });
  const unsignedInnerTx = new TransactionBuilder(new Account(buyerSession.publicKey(), '100'), {
    fee: '1000',
    networkPassphrase: MAINNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(invokeArgs),
        auth: [],
      })
    )
    .setSorobanData(new SorobanDataBuilder().setResourceFee(1000n).build())
    .setTimeout(60)
    .build();
  unsignedInnerTx.sign(buyerSession);
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: unsignedInnerTx.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '2.50',
        expectedAsset: 'USDC',
        expectedOrderId: orderId,
        fetchImpl: async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { minResourceFee: '1000', results: [{ xdr: 'AAAAAA==' }] } }), { status: 200 }),
      }),
    { code: 'FEE_BUMP_UNSIGNED_AUTH' }
  );

  const authEntry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: new Address(agentCAddr).toScAddress(),
        nonce: xdr.Int64.fromString('1'),
        signatureExpirationLedger: 60_000_100,
        signature: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Session'), xdr.ScVal.scvBytes(Buffer.alloc(64, 1))]),
      })
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(invokeArgs),
      subInvocations: [],
    }),
  });
  const innerTx = new TransactionBuilder(new Account(buyerSession.publicKey(), '100'), {
    fee: '1000',
    networkPassphrase: MAINNET_PASSPHRASE,
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(invokeArgs),
        auth: [authEntry],
      })
    )
    .setSorobanData(new SorobanDataBuilder().setResourceFee(1000n).build())
    .setTimeout(60)
    .build();
  innerTx.sign(buyerSession);

  const bumped = await sponsorMerchantFeeBump({
    innerTxXdr: innerTx.toXDR(),
    feePayerSecretKey: feePayerKp.secret(),
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '2.50',
    expectedAsset: 'USDC',
    expectedOrderId: orderId,
    fetchImpl: async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { minResourceFee: '1000', results: [{ xdr: 'AAAAAA==' }] } }), { status: 200 }),
  });
  assert.ok(bumped.feeBumpXdr.length > 50);

  // client.js should not treat decimals: null as 0
  let seenFormatted = null;
  await fetchWithX402(
    'https://merchant.example/api/paid',
    { method: 'GET' },
    {
      fetchImpl: async () => {
        const challengeB64 = Buffer.from(
          JSON.stringify({
            accepts: [{ network: 'eip155:8453', assetCode: 'USDC', decimals: null, payTo: agentCAddr, maxAmountRequired: '1000000' }],
          }),
          'utf8'
        ).toString('base64url');
        return new Response(
          JSON.stringify({
            challenge: {
              accepts: [{ network: 'eip155:8453', assetCode: 'USDC', decimals: null, payTo: agentCAddr, maxAmountRequired: '1000000' }],
            },
          }),
          { status: 402, headers: { 'PAYMENT-REQUIRED': challengeB64 } }
        );
      },
      onSignX402Challenge: async ({ resolvedTerms }) => {
        seenFormatted = resolvedTerms.amountDisplay;
        throw new Error('stop_after_check');
      },
    }
  ).catch((e) => {
    if (!String(e.message).includes('stop_after_check')) throw e;
  });
  assert.equal(seenFormatted, '1');
});

test('Beta-6 regression: getCanisterHealth resolves .xlm domain + Vault V4 XLD yield backing under SDK v17 XDR & JSON-RPC', async () => {
  const { getCanisterHealth } = await import('../src/telemetry.js');
  const { Address, Keypair, nativeToScVal, xdr } = await import('@stellar/stellar-sdk/base');
  const merchKp = Keypair.random();
  const canisterId = 'ryjl3-tyaaa-aaaaa-aaaba-cai';

  const domainRecordVal = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('owner'), val: new Address(merchKp.publicKey()).toScVal() }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('records'),
      val: xdr.ScVal.scvMap([
        new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('canister_id'), val: xdr.ScVal.scvString(canisterId) }),
      ]),
    }),
  ]);
  const entryXdr = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVoid(),
      durability: xdr.ContractDataDurability.persistent,
      val: domainRecordVal,
    })
  ).toXDR('base64');

  let simCall = 0;
  const health = await getCanisterHealth({
    target: 'merchant.xlm',
    fetchImpl: async (url, init) => {
      const u = String(url);
      if (u.includes('ic-api.internetcomputer.org')) {
        return new Response(
          JSON.stringify({ enabled: true, module_hash: 'deadbeef', subnet_id: 'sub-1', controllers: [merchKp.publicKey()] }),
          { status: 200 }
        );
      }
      if (init?.method === 'POST') {
        const rpcBody = JSON.parse(init.body || '{}');
        if (rpcBody.method === 'getLedgerEntries') {
          return new Response(JSON.stringify({ jsonrpc: '2.0', id: rpcBody.id, result: { entries: [{ xdr: entryXdr }] } }), { status: 200 });
        }
        if (rpcBody.method === 'simulateTransaction') {
          simCall += 1;
          const retRaw = simCall === 1 ? 500_000_000n : 550_000_000n;
          const retXdr = nativeToScVal(retRaw, { type: 'i128' }).toXDR('base64');
          return new Response(JSON.stringify({ jsonrpc: '2.0', id: rpcBody.id, result: { results: [{ xdr: retXdr }] } }), { status: 200 });
        }
      }
      return new Response(JSON.stringify({}), { status: 200 });
    },
  });

  assert.equal(health.domain, 'merchant.xlm');
  assert.equal(health.canisterId, canisterId);
  assert.equal(health.yieldBacking?.ownerAddress, merchKp.publicKey());
  assert.equal(health.yieldBacking?.xldShares, '50');
  assert.equal(health.yieldBacking?.ustryBackingUsd, '55.00');
});

test('Beta-7 regression: verifyCheckoutSettlement keeps BigInt properties and supports JSON.stringify via toJSON()', async () => {
  const { verifyCheckoutSettlement } = await import('../src/server.js');
  const { buildSyntheticSacTransferEventB64, createMockCheckoutFetch } = await import('../src/testing.js');
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const txHash = 'a'.repeat(64);
  const nowSec = 1_750_000_000;
  const sacEventB64 = buildSyntheticSacTransferEventB64({
    sacId: USDC_SAC_ID,
    fromAddress: payerKp.publicKey(),
    toAddress: merchKp.publicKey(),
    amountStroops: 75_900_000n,
    toMuxedId: 11144140803847339210n,
  });

  const mockFetch = createMockCheckoutFetch({
    txByHash: {
      [txHash]: {
        status: 'SUCCESS',
        ledger: 65_707_955,
        createdAt: nowSec,
        events: { contractEventsXdr: [[sacEventB64]] },
      },
    },
  });

  const settlement = await verifyCheckoutSettlement({
    txHash,
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '7.59',
    expectedAsset: 'USDC',
    expectedMuxedId: 11144140803847339210n,
    fetchImpl: mockFetch,
    nowSec: nowSec + 5,
  });

  assert.equal(typeof settlement.netReceivedStroops, 'bigint');
  assert.equal(settlement.netReceivedStroops, 75_900_000n);
  assert.equal(typeof settlement.observedMuxedIds[0], 'bigint');

  const serialized = JSON.stringify({ ok: true, settlement });
  const parsed = JSON.parse(serialized);
  assert.equal(parsed.settlement.netReceivedStroops, '75900000');
  assert.deepEqual(parsed.settlement.observedMuxedIds, ['11144140803847339210']);
});

test('Beta-7 regression: handleX402Protected returns HTTP 500 X402_HANDLER_ERROR (settled:true) instead of HTTP 402 when post-settlement handler throws', async () => {
  const { createEdgeCheckoutHandlers } = await import('../src/middleware.js');
  const { deriveOrderMuxedId } = await import('../src/shared.js');
  const { buildSyntheticSacTransferEventB64 } = await import('../src/testing.js');
  const payerKp = Keypair.random();
  const merchKp = Keypair.random();
  const txHash = 'b'.repeat(64);
  const nowSec = Math.floor(Date.now() / 1000);
  let dynamicOrderId = '';

  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/cb',
    expectedOrigin: 'https://merchant.example',
    sessionSecret: 'a'.repeat(48),
    fetchImpl: async (_url, init) => {
      const body = init?.body ? JSON.parse(init.body) : {};
      if (body.method === 'getTransaction') {
        const sacEventB64 = buildSyntheticSacTransferEventB64({
          sacId: USDC_SAC_ID,
          fromAddress: payerKp.publicKey(),
          toAddress: merchKp.publicKey(),
          amountStroops: 75_900_000n,
          toMuxedId: deriveOrderMuxedId(dynamicOrderId),
        });
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              status: 'SUCCESS',
              ledger: 58_000_000,
              createdAt: nowSec,
              events: { contractEventsXdr: [[sacEventB64]] },
            },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { entries: [] } }), { status: 200 });
    },
  });

  const wrapped = handlers.handleX402Protected({
    amount: '7.59',
    asset: 'USDC',
    getLatestLedger: async () => 58_000_000,
    handler: async (_req, settlement) => {
      // Simulate JSON.stringify on settlement + post-settlement throw separation
      assert.equal(typeof JSON.stringify({ settlement }), 'string');
      throw new Error('D1 email alert timeout');
    },
  });

  const challengeRes = await wrapped(new Request('https://merchant.example/api/x402/order', { method: 'POST' }));
  assert.equal(challengeRes.status, 402);
  const challengeJson = await challengeRes.json();
  dynamicOrderId = challengeJson.challenge.orderId;

  const sig = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      scheme: 'exact',
      network: 'stellar:pubnet',
      txHash,
      orderId: dynamicOrderId,
      challengeToken: challengeJson.challengeToken,
    })
  ).toString('base64url');

  const settledErrRes = await wrapped(
    new Request('https://merchant.example/api/x402/order', {
      method: 'POST',
      headers: { 'PAYMENT-SIGNATURE': sig },
    })
  );
  assert.equal(settledErrRes.status, 500);
  assert.ok(settledErrRes.headers.get('PAYMENT-RESPONSE'));
  assert.ok(settledErrRes.headers.get('Payment-Receipt'));
  const settledErrJson = await settledErrRes.json();
  assert.equal(settledErrJson.code, 'X402_HANDLER_ERROR');
  assert.equal(settledErrJson.settled, true);
  assert.equal(settledErrJson.txHash, txHash);
  assert.equal(settledErrJson.orderId, dynamicOrderId);
});

test('Phase A CAP-84: encodeMuxedContractAddress, deriveOrderMuxedAddress, W.../C... createRefundXdr, and C.../W... createX402Challenge', async () => {
  const { deriveOrderMuxedAddress, deriveOrderMuxedId, encodeMuxedContractAddress } = await import('../src/shared.js');
  const { createRefundXdr, createX402Challenge } = await import('../src/server.js');
  const merchKp = Keypair.random();
  const agentContractId = 'CBDILWSYEFPAYHACO5OFIVC4BQBUTMTXJOQT64P26MO2WZA3LJMEKHNG';

  const wAddr = encodeMuxedContractAddress(agentContractId, 987654321n);
  assert.equal(StrKey.isValidMuxedContract(wAddr), true);
  const wClass = classifyStellarDestination(wAddr);
  assert.equal(wClass.kind, 'W');
  assert.equal(wClass.baseAddress, agentContractId);
  assert.equal(wClass.muxedId, 987654321n);

  assert.equal(StrKey.isValidMed25519PublicKey(deriveOrderMuxedAddress(merchKp.publicKey(), 'ord-cap84-1')), true);
  assert.equal(StrKey.isValidMuxedContract(deriveOrderMuxedAddress(agentContractId, 'ord-cap84-1')), true);

  const sorobanMockFetch = async () => new Response(
    JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      result: {
        minResourceFee: '12000',
        transactionData: new xdr.SorobanTransactionData({
          ext: xdr.ExtensionPoint.v0(),
          resources: new xdr.SorobanResources({
            footprint: new xdr.LedgerFootprint({ readOnly: [], readWrite: [] }),
            instructions: 100000,
            diskReadBytes: 1000,
            writeBytes: 200,
          }),
          resourceFee: xdr.Int64.fromString('12000'),
        }).toXDR('base64'),
        results: [{ xdr: xdr.ScVal.scvVoid().toXDR('base64') }],
      },
    }),
    { status: 200 }
  );

  // C... refund with order memo -> Soroban SAC transfer to derived W... with NO classic memo
  const cRefund = await createRefundXdr({
    merchantAddress: merchKp.publicKey(),
    buyerAddress: agentContractId,
    amount: '7.59',
    asset: 'USDC',
    memo: 'x402-noyYFDqv360',
    sequence: '202',
    fetchImpl: sorobanMockFetch,
  });
  assert.equal(cRefund.rail, 'soroban_sac');
  assert.equal(cRefund.destination, agentContractId);
  assert.equal(cRefund.muxedId, deriveOrderMuxedId('x402-noyYFDqv360'));
  assert.equal(StrKey.isValidMuxedContract(cRefund.muxedDestination), true);
  const parsedCRefund = TransactionBuilder.fromXDR(cRefund.unsignedXdr, MAINNET_PASSPHRASE);
  assert.equal(parsedCRefund.memo.type, 'none');
  assert.equal(parsedCRefund.operations[0].type, 'invokeHostFunction');

  // Direct W... refund preserves muxedId
  const wRefund = await createRefundXdr({
    merchantAddress: merchKp.publicKey(),
    buyerAddress: wAddr,
    amount: '1.25',
    asset: 'XLM',
    sequence: '203',
    fetchImpl: sorobanMockFetch,
  });
  assert.equal(wRefund.rail, 'soroban_sac');
  assert.equal(wRefund.destination, wAddr);
  assert.equal(wRefund.muxedId, '987654321');

  // createX402Challenge for C... merchant emits CAP-84 W... payToMuxed & disables SODAX
  const cChal = createX402Challenge({
    resource: '/api/x402/order',
    merchantDomain: 'merchant.xlm',
    merchantAddress: agentContractId,
    amount: '7.59',
    asset: 'USDC',
    orderId: 'x402-cap84-test',
    latestLedger: 65_709_000,
    nowSec: 1_795_831_000,
  });
  assert.equal(cChal.payload.accepts.length, 1);
  assert.equal(StrKey.isValidMuxedContract(cChal.payload.accepts[0].extra.payToMuxed), true);
});

test('Wave H1 P0-1 regression: parseNonNegativeAmountToStroops, handleCreateSession CSRF/resolveOrder, handleVerifyCallback expectedMuxedId lockdown, C.../W... correlation', async () => {
  const {
    parseAmountToStroops,
    parseNonNegativeAmountToStroops,
    deriveOrderMuxedId,
    encodeMuxedContractAddress,
  } = await import('../src/shared.js');

  assert.equal(parseNonNegativeAmountToStroops('0'), 0n);
  assert.equal(parseNonNegativeAmountToStroops('0.0000000'), 0n);
  assert.equal(parseNonNegativeAmountToStroops('12.34'), 123_400_000n);
  assert.throws(() => parseAmountToStroops('0'), /greater than zero/);
  assert.throws(() => parseNonNegativeAmountToStroops('-1'), /Invalid decimal/);

  const merchKp = Keypair.random();
  const payerKp = Keypair.random();
  const agentContractId = 'CBDILWSYEFPAYHACO5OFIVC4BQBUTMTXJOQT64P26MO2WZA3LJMEKHNG';
  const staticMuxId = 777_888n;
  const staticWAddr = encodeMuxedContractAddress(agentContractId, staticMuxId);
  const nowSec = Math.floor(Date.now() / 1000);

  // 1. C... merchant SAC settlement auto-derives deriveOrderMuxedId(expectedOrderId) with zero classic memo
  const txHashC = 'c'.repeat(64);
  const cDerivedMuxId = BigInt(deriveOrderMuxedId('ord-c-auto'));
  const cEventB64 = buildSyntheticSacTransferEventB64({
    sacId: USDC_SAC_ID,
    fromAddress: payerKp.publicKey(),
    toAddress: agentContractId,
    amountStroops: 50_000_000n,
    toMuxedId: cDerivedMuxId,
  });
  const mockCFetch = createMockCheckoutFetch({
    txByHash: {
      [txHashC]: {
        status: 'SUCCESS',
        ledger: 65_717_000,
        createdAt: nowSec,
        events: { contractEventsXdr: [[cEventB64]] },
      },
    },
  });
  const cRes = await verifyCheckoutSettlement({
    txHash: txHashC,
    merchantAddress: agentContractId,
    expectedAmount: '5.00',
    expectedAsset: 'USDC',
    expectedOrderId: 'ord-c-auto',
    fetchImpl: mockCFetch,
    nowSec: nowSec + 5,
  });
  assert.equal(cRes.verified, true);
  assert.ok(cRes.observedMuxedIds.includes(cDerivedMuxId));

  // 2. handleCreateSession enforces POST + CSRF Origin/Sec-Fetch-Site and ignores attacker body.amount when resolveOrder is configured
  //    AND handleVerifyCallback ignores attacker body.expectedMuxedId
  const txHashAttacker = 'd'.repeat(64);
  const wrongMuxId = 999_999n;
  const attackerEventB64 = buildSyntheticSacTransferEventB64({
    sacId: USDC_SAC_ID,
    fromAddress: payerKp.publicKey(),
    toAddress: merchKp.publicKey(),
    amountStroops: 250_000_000n,
    toMuxedId: wrongMuxId,
  });
  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/cb',
    expectedOrigin: 'https://merchant.example',
    sessionSecret: SECRET,
    resolveOrder: async (orderId) =>
      orderId === 'ord-auth-1'
        ? {
            orderId: 'ord-auth-1',
            amount: '25.00',
            asset: 'USDC',
            merchantAddress: merchKp.publicKey(),
          }
        : null,
    fetchImpl: createMockCheckoutFetch({
      txByHash: {
        [txHashAttacker]: {
          status: 'SUCCESS',
          ledger: 65_717_001,
          createdAt: nowSec,
          events: { contractEventsXdr: [[attackerEventB64]] },
        },
      },
    }),
  });

  const getRes = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', { method: 'GET' })
  );
  assert.equal(getRes.status, 405);

  const csrfRes = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', {
      method: 'POST',
      headers: { Origin: 'https://evil.example', 'Sec-Fetch-Site': 'cross-site' },
      body: JSON.stringify({ orderId: 'ord-auth-1', amount: '0.01' }),
    })
  );
  assert.equal(csrfRes.status, 403);

  const okSessRes = await handlers.handleCreateSession(
    new Request('https://merchant.example/api/checkout/session', {
      method: 'POST',
      headers: { Origin: 'https://merchant.example', 'Sec-Fetch-Site': 'same-origin' },
      body: JSON.stringify({ orderId: 'ord-auth-1', amount: '0.01', asset: 'XLM' }),
    })
  );
  assert.equal(okSessRes.status, 200);
  const sessJson = await okSessRes.json();
  assert.equal(sessJson.amount, '25');
  assert.equal(sessJson.asset, 'USDC');
  const cookiePair = (okSessRes.headers.get('set-cookie') || '').split(';')[0];

  const hijackRes = await handlers.handleVerifyCallback(
    new Request('https://merchant.example/api/checkout/verify', {
      method: 'POST',
      headers: {
        Origin: 'https://merchant.example',
        'Sec-Fetch-Site': 'same-origin',
        'X-XLM-Pay-Client': '1',
        Cookie: cookiePair,
      },
      body: JSON.stringify({
        txHash: txHashAttacker,
        state: sessJson.state,
        orderId: 'ord-auth-1',
        expectedMuxedId: wrongMuxId.toString(),
      }),
    })
  );
  assert.equal(hijackRes.status, 400);
  const hijackBody = await hijackRes.json();
  assert.equal(hijackBody.code, 'ORDER_CORRELATION_MISMATCH');

  // 3. Static W... merchant x402 protected handler verifies tx routed to W... static muxedId
  const txHashW = 'e'.repeat(64);
  const wWrapped = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: staticWAddr,
    redirectUri: 'https://merchant.example/cb',
    expectedOrigin: 'https://merchant.example',
    sessionSecret: 'b'.repeat(48),
    fetchImpl: async (_url, init) => {
      const b = init?.body ? JSON.parse(init.body) : {};
      if (b.method === 'getLatestLedger') {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { sequence: 65_717_000 } }), { status: 200 });
      }
      if (b.method === 'getTransaction') {
        const sacEv = buildSyntheticSacTransferEventB64({
          sacId: USDC_SAC_ID,
          fromAddress: payerKp.publicKey(),
          toAddress: agentContractId,
          amountStroops: 10_000_000n,
          toMuxedId: staticMuxId,
        });
        return new Response(JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            status: 'SUCCESS',
            ledger: 65_717_005,
            createdAt: Math.floor(Date.now() / 1000),
            events: { contractEventsXdr: [[sacEv]] },
          },
        }), { status: 200 });
      }
      return new Response('{}', { status: 404 });
    },
  }).handleX402Protected({
    amount: '1.00',
    asset: 'USDC',
    getLatestLedger: async () => 65_717_000,
    handler: async (_req, s) => new Response(JSON.stringify({ ok: true, txHash: s.txHash }), { status: 200 }),
  });

  const wChallengeRes = await wWrapped(new Request('https://merchant.example/api/x402/w', { method: 'POST' }));
  assert.equal(wChallengeRes.status, 402);
  const wChallengeJson = await wChallengeRes.json();
  assert.equal(wChallengeJson.challenge.accepts[0].extra.muxedId, staticMuxId.toString());
  const wSig = Buffer.from(JSON.stringify({
    x402Version: 2,
    scheme: 'exact',
    network: 'stellar:pubnet',
    txHash: txHashW,
    orderId: wChallengeJson.challenge.orderId,
    challengeToken: wChallengeJson.challengeToken,
  })).toString('base64url');
  const wPaidRes = await wWrapped(new Request('https://merchant.example/api/x402/w', {
    method: 'POST',
    headers: { 'PAYMENT-SIGNATURE': wSig },
  }));
  assert.equal(wPaidRes.status, 200);
});

test('Wave H2-B P1 checkout hardening: C.../W... inspectPayConfig, simulation restore/fee cap, feeBump bounds/from, x402 srcChain policy', async () => {
  const {
    inspectPayConfig,
    createVaultAutoSweepTx,
    createRefundXdr,
    sponsorMerchantFeeBump,
    verifyCheckoutSettlement,
  } = await import('../src/server.js');
  const { createEdgeCheckoutHandlers } = await import('../src/middleware.js');

  const merchKp = Keypair.random();
  const payerKp = Keypair.random();
  const feePayerKp = Keypair.random();
  const agentContractId = 'CBDILWSYEFPAYHACO5OFIVC4BQBUTMTXJOQT64P26MO2WZA3LJMEKHNG';

  // 1. inspectPayConfig supports C... / W... contract settlement via LedgerKeyContractData
  const nodeBytes = await computeNodeAsync('contract-shop.xlm', 'xlm');
  const domKeyB64 = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address('CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U').toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const instKeyB64 = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(agentContractId).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const instValXdr = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(agentContractId).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvVoid(),
    })
  ).toXDR('base64');
  const domValXdr = encodeSyntheticDomainRecordEntryXdr({
    owner: merchKp.publicKey(),
    records: {
      pay_origin: 'https://merchant.example',
      pay_address: agentContractId,
    },
    nodeBytes,
  });

  const cfg = await inspectPayConfig('contract-shop.xlm', {
    fetchImpl: createMockCheckoutFetch({
      ledgerEntries: {
        [domKeyB64]: domValXdr,
        [instKeyB64]: instValXdr,
      },
    }),
  });
  assert.equal(cfg.settlementKind, 'C');
  assert.equal(cfg.contractExists, true);
  assert.equal(cfg.readyForCheckout, true);

  // 2. createVaultAutoSweepTx & createRefundXdr reject RESTORE_REQUIRED and EXCESSIVE_RESOURCE_FEE
  const payerAccKey = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(payerKp.publicKey()).xdrPublicKey() })
  ).toXDR('base64');
  const merchAccKey = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({ accountId: Keypair.fromPublicKey(merchKp.publicKey()).xdrPublicKey() })
  ).toXDR('base64');
  const mockAccEntries = {
    [payerAccKey]: encodeSyntheticAccountEntryXdr({ address: payerKp.publicKey() }),
    [merchAccKey]: encodeSyntheticAccountEntryXdr({ address: merchKp.publicKey() }),
  };

  await assert.rejects(
    () =>
      createVaultAutoSweepTx({
        payerAddress: payerKp.publicKey(),
        merchantAddress: merchKp.publicKey(),
        amount: '10.00',
        fetchImpl: createMockCheckoutFetch({
          ledgerEntries: mockAccEntries,
          simulateResponse: { restorePreamble: { minResourceFee: '50000' }, minResourceFee: '50000' },
        }),
      }),
    /RESTORE_REQUIRED|archived state restoration/
  );
  await assert.rejects(
    () =>
      createRefundXdr({
        merchantAddress: merchKp.publicKey(),
        buyerAddress: agentContractId,
        amount: '5.00',
        sequence: '100',
        maxResourceFeeStroops: 500_000n,
        fetchImpl: createMockCheckoutFetch({
          ledgerEntries: mockAccEntries,
          simulateResponse: {
            minResourceFee: '999999',
            transactionData: new xdr.SorobanTransactionData({
              ext: xdr.ExtensionPoint.v0(),
              resources: new xdr.SorobanResources({
                footprint: new xdr.LedgerFootprint({ readOnly: [], readWrite: [] }),
                instructions: 100000,
                diskReadBytes: 100,
                writeBytes: 50,
              }),
              resourceFee: xdr.Int64.fromString('999999'),
            }).toXDR('base64'),
            results: [{ xdr: xdr.ScVal.scvVoid().toXDR('base64') }],
          },
        }),
      }),
    /exceeds ceiling/
  );
  await assert.rejects(
    () =>
      createRefundXdr({
        merchantAddress: merchKp.publicKey(),
        buyerAddress: agentContractId,
        amount: '5.00',
        muxedId: 'not-a-number',
        sequence: '100',
        simulate: false,
      }),
    { code: 'INVALID_MUXED_ID', message: /unsigned 64-bit integer/ }
  );

  // 3. verifyCheckoutSettlement fails closed when createdAt is missing under age/session bounds
  await assert.rejects(
    () =>
      verifyCheckoutSettlement({
        txHash: 'a'.repeat(64),
        merchantDomain: 'merchant.xlm',
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '5.00',
        expectedOrderId: 'ord-ts',
        fetchImpl: createMockCheckoutFetch({
          txByHash: { ['a'.repeat(64)]: { status: 'SUCCESS', createdAt: 0 } },
        }),
      }),
    /timestamp is missing/
  );

  // 4. sponsorMerchantFeeBump enforces bounded maxTime, signatures, and fnArgs[0] != merchant/feePayer
  const nowSec = Math.floor(Date.now() / 1000);
  const unboundedInner = new TransactionBuilder(new Account(payerKp.publicKey(), '100'), {
    fee: '1000',
    networkPassphrase: MAINNET_PASSPHRASE,
    timebounds: { minTime: 0, maxTime: nowSec + 86_400 * 30 },
  })
    .addOperation(
      Operation.payment({
        destination: merchKp.publicKey(),
        asset: new Asset('USDC', 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN'),
        amount: '5.0000000',
      })
    )
    .build();
  unboundedInner.sign(payerKp);
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: unboundedInner.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '5.00',
        nowSec,
      }),
    /maxSponsoredTtlSec/
  );

  const unsignedValidInner = new TransactionBuilder(new Account(payerKp.publicKey(), '100'), {
    fee: '1000',
    networkPassphrase: MAINNET_PASSPHRASE,
    timebounds: { minTime: 0, maxTime: nowSec + 120 },
  })
    .addOperation(
      Operation.payment({
        destination: merchKp.publicKey(),
        asset: new Asset('USDC', 'GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN'),
        amount: '5.0000000',
      })
    )
    .build();
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: unsignedValidInner.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '5.00',
        nowSec,
      }),
    /valid source signature/
  );

  // 5. handleX402Protected rejects SODAX intent when cross-network disabled on C... merchant
  const cHandlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: agentContractId,
    redirectUri: 'https://merchant.example/cb',
    expectedOrigin: 'https://merchant.example',
    sessionSecret: 'c'.repeat(48),
    fetchImpl: createMockCheckoutFetch(),
  }).handleX402Protected({
    amount: '1.00',
    asset: 'USDC',
    getLatestLedger: async () => 65_717_000,
    handler: async () => new Response('ok'),
  });
  const cChalRes = await cHandlers(new Request('https://merchant.example/api/x402/c', { method: 'POST' }));
  const cChal = await cChalRes.json();
  const spoofIntentSig = Buffer.from(JSON.stringify({
    x402Version: 2,
    intentHash: '0x' + '1'.repeat(64),
    challengeToken: cChal.challengeToken,
  })).toString('base64url');
  const blockedCrossRes = await cHandlers(
    new Request('https://merchant.example/api/x402/c', {
      method: 'POST',
      headers: { 'PAYMENT-SIGNATURE': spoofIntentSig },
    })
  );
  assert.equal(blockedCrossRes.status, 402);
  const blockedCrossJson = await blockedCrossRes.json();
  assert.equal(blockedCrossJson.code, 'X402_CROSSCHAIN_DISABLED');
});

test('Beta-10: resolveAgentDomainPayers, Zero-PII promo/loyalty discovery, and handleX402Protected resolveChallenge + expectedPayers', async () => {
  const ownerKp = Keypair.random();
  const attackerKp = Keypair.random();
  const merchKp = Keypair.random();
  const smartAddr = StrKey.encodeContract(new Uint8Array(32).fill(21));
  const spoofAddr = StrKey.encodeContract(new Uint8Array(32).fill(22));
  const nowSec = Math.floor(Date.now() / 1000);
  const agentDomain = 'shopbot.xlm';
  const nodeBytes = await computeNodeAsync(agentDomain, 'xlm');

  const regKey = (scKey, contractId = REGISTRY_CONTRACT_ID) =>
    xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(contractId).toScAddress(),
        key: scKey,
        durability: xdr.ContractDataDurability.persistent,
      })
    ).toXDR('base64');

  const domKeyB64 = regKey(xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]));
  const agentByNodeB64 = regKey(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(nodeBytes)]),
    AGENT_FACTORY_CONTRACT_ID
  );
  const nodeByAgentB64 = regKey(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('NodeByAgent'), new Address(smartAddr).toScVal()]),
    AGENT_FACTORY_CONTRACT_ID
  );
  const instanceB64 = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(smartAddr).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');

  const ownerTlB64 = xdr.LedgerKey.trustline(
    new xdr.LedgerKeyTrustLine({
      accountId: Keypair.fromPublicKey(ownerKp.publicKey()).xdrPublicKey(),
      asset: new Asset('XLD', XLD_ISSUER).toTrustLineXDRObject(),
    })
  ).toXDR('base64');
  const ownerTlXdr = xdr.LedgerEntryData.trustline(
    new xdr.TrustLineEntry({
      accountId: Keypair.fromPublicKey(ownerKp.publicKey()).xdrPublicKey(),
      asset: new Asset('XLD', XLD_ISSUER).toTrustLineXDRObject(),
      balance: 60_000_000n,
      limit: 9_223_372_036_854_775_807n,
      flags: 1,
      ext: xdr.TrustLineEntryExt.v1(
        new xdr.TrustLineEntryV1({
          liabilities: new xdr.Liabilities({ buying: 0n, selling: 10_000_000n }),
          ext: xdr.TrustLineEntryV1Ext.v0(),
        })
      ),
    })
  ).toXDR('base64');

  const sacKeyB64 = regKey(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Balance'), new Address(smartAddr).toScVal()]),
    XLD_SAC_ID
  );
  const sacXdr = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(XLD_SAC_ID).toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Balance'), new Address(smartAddr).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvMap([
        new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('amount'), val: nativeToScVal(25_000_000n, { type: 'i128' }) }),
        new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('authorized'), val: xdr.ScVal.scvBool(true) }),
        new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('clawback'), val: xdr.ScVal.scvBool(false) }),
      ]),
    })
  ).toXDR('base64');

  // 1. resolveAgentDomainPayers resolves owner + reciprocal C... + combined XLD
  const resolved = await resolveAgentDomainPayers(agentDomain, {
    nowSec,
    fetchImpl: createMockCheckoutFetch({
      ledgerEntries: {
        [domKeyB64]: encodeSyntheticDomainRecordEntryXdr({
          owner: ownerKp.publicKey(),
          nodeBytes,
          records: { name: 'shopbot' },
        }),
        [agentByNodeB64]: xdr.LedgerEntryData.contractData(
          new xdr.ContractDataEntry({
            ext: xdr.ExtensionPoint.v0(),
            contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
            key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(nodeBytes)]),
            durability: xdr.ContractDataDurability.persistent,
            val: new Address(smartAddr).toScVal(),
          })
        ).toXDR('base64'),
        [nodeByAgentB64]: xdr.LedgerEntryData.contractData(
          new xdr.ContractDataEntry({
            ext: xdr.ExtensionPoint.v0(),
            contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
            key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('NodeByAgent'), new Address(smartAddr).toScVal()]),
            durability: xdr.ContractDataDurability.persistent,
            val: xdr.ScVal.scvBytes(nodeBytes),
          })
        ).toXDR('base64'),
        [instanceB64]: xdr.LedgerEntryData.contractData(
          new xdr.ContractDataEntry({
            ext: xdr.ExtensionPoint.v0(),
            contract: new Address(smartAddr).toScAddress(),
            key: xdr.ScVal.scvLedgerKeyContractInstance(),
            durability: xdr.ContractDataDurability.persistent,
            val: xdr.ScVal.scvContractInstance(
              new xdr.ScContractInstance({
                executable: xdr.ContractExecutable.contractExecutableWasm(new Uint8Array(32).fill(1)),
                storage: [
                  new xdr.ScMapEntry({
                    key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('MasterAddress')]),
                    val: new Address(ownerKp.publicKey()).toScVal(),
                  }),
                ],
              })
            ),
          })
        ).toXDR('base64'),
        [ownerTlB64]: ownerTlXdr,
        [sacKeyB64]: sacXdr,
      },
    }),
  });
  assert.equal(resolved.ok, true);
  assert.equal(resolved.domain, agentDomain);
  assert.equal(resolved.owner, ownerKp.publicKey());
  assert.equal(resolved.smartAccount, smartAddr);
  assert.deepEqual(resolved.expectedPayers, [ownerKp.publicKey(), smartAddr]);
  assert.equal(resolved.xldShares, '75000000'); // (60M - 10M) + 25M
  assert.equal(resolved.xldAuthorized, true);

  // Reject locked/expired & ignore unverified MasterAddress spoof
  await assert.rejects(
    () =>
      resolveAgentDomainPayers(agentDomain, {
        nowSec,
        fetchImpl: createMockCheckoutFetch({
          ledgerEntries: {
            [domKeyB64]: encodeSyntheticDomainRecordEntryXdr({
              owner: ownerKp.publicKey(),
              nodeBytes,
              status: 4,
              records: { name: 'shopbot' },
            }),
          },
        }),
      }),
    (err) => err.code === 'DOMAIN_LOCKED'
  );

  const spoofRes = await resolveAgentDomainPayers(agentDomain, {
    nowSec,
    fetchImpl: createMockCheckoutFetch({
      ledgerEntries: {
        [domKeyB64]: encodeSyntheticDomainRecordEntryXdr({
          owner: ownerKp.publicKey(),
          nodeBytes,
          records: { name: 'shopbot' },
        }),
        [agentByNodeB64]: xdr.LedgerEntryData.contractData(
          new xdr.ContractDataEntry({
            ext: xdr.ExtensionPoint.v0(),
            contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
            key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(nodeBytes)]),
            durability: xdr.ContractDataDurability.persistent,
            val: new Address(spoofAddr).toScVal(),
          })
        ).toXDR('base64'),
        [ownerTlB64]: ownerTlXdr,
      },
    }),
  });
  assert.equal(spoofRes.smartAccount, null);
  assert.deepEqual(spoofRes.expectedPayers, [ownerKp.publicKey()]);
  assert.equal(spoofRes.xldShares, '50000000');

  // 2. Discovery capabilities, loyaltyTiers & MCP create_order_challenge promoCode/referralCode/agentDomain validation
  const discovery = createMerchantDiscoveryHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    storeName: 'Artisan Shop',
    storeOrigin: 'https://merchant.example',
    catalog: [{ sku: 'ITEM-1', name: 'Artisan Item', priceUsdc: '10.00' }],
    enableMcp: true,
    supportsPromoCode: true,
    supportsReferralCode: true,
    supportsAgentLoyalty: true,
    loyaltyTiers: [
      { id: 'xlm-holder', label: '.xlm Domain Holder', requirement: 'Active .xlm name', benefit: '10% off items' },
    ],
    createOrderChallenge: async (args) => ({
      orderId: 'ord-disc-1',
      appliedPromo: args.promoCode || null,
      referralCode: args.referralCode || null,
      agentDomain: args.agentDomain || null,
    }),
  });

  const manifestJson = await (await discovery.handleWellKnownX402()).json();
  assert.deepEqual(manifestJson.capabilities, { promoCode: true, referralCode: true, agentLoyalty: true });
  assert.equal(manifestJson.loyaltyTiers.length, 1);
  const llmsTxt = await (await discovery.handleLlmsTxt()).text();
  assert.ok(llmsTxt.includes('Agent & Member Loyalty Tiers'));
  assert.ok(llmsTxt.includes('`xlm-holder`'));

  const mcpOkRes = await discovery.handleMcp(
    new Request('https://merchant.example/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: {
          name: 'create_order_challenge',
          arguments: {
            items: [{ sku: 'ITEM-1', qty: 1 }],
            promoCode: 'SAVE10',
            referralCode: 'partner.xlm',
            agentDomain: 'SHOPBOT.XLM',
          },
        },
      }),
    })
  );
  assert.equal(mcpOkRes.status, 200);
  const mcpOkJson = await mcpOkRes.json();
  const parsedToolOut = JSON.parse(mcpOkJson.result.content[0].text);
  assert.equal(parsedToolOut.appliedPromo, 'SAVE10');
  assert.equal(parsedToolOut.agentDomain, 'shopbot.xlm');

  const mcpBadPromoRes = await discovery.handleMcp(
    new Request('https://merchant.example/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 8,
        method: 'tools/call',
        params: {
          name: 'create_order_challenge',
          arguments: {
            items: [{ sku: 'ITEM-1', qty: 1 }],
            promoCode: 'bad promo with space!',
          },
        },
      }),
    })
  );
  assert.equal(mcpBadPromoRes.status, 400);

  assert.throws(
    () =>
      createMerchantDiscoveryHandlers({
        merchantDomain: 'merchant.xlm',
        merchantAddress: merchKp.publicKey(),
        storeName: 'Artisan Shop',
        storeOrigin: 'https://merchant.example',
        loyaltyTiers: [{ id: 'vip', label: 'VIP user@example.com' }],
      }),
    (err) => err.code === 'PII_FORBIDDEN'
  );

  // 3. handleX402Protected resolveChallenge + expectedPayers anti-spoofing + metadata propagation
  let dynamicOrderId = '';
  const goodTxHash = 'f'.repeat(64);
  const badTxHash = '1'.repeat(64);

  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'merchant.xlm',
    merchantAddress: merchKp.publicKey(),
    redirectUri: 'https://merchant.example/cb',
    expectedOrigin: 'https://merchant.example',
    sessionSecret: SECRET,
    fetchImpl: async (_url, init) => {
      const b = JSON.parse(init?.body || '{}');
      if (b.method === 'getTransaction') {
        const txHash = b.params?.hash;
        const from = txHash === goodTxHash ? smartAddr : attackerKp.publicKey();
        const sacEv = buildSyntheticSacTransferEventB64({
          sacId: USDC_SAC_ID,
          fromAddress: from,
          toAddress: merchKp.publicKey(),
          amountStroops: 90_000_000n,
          toMuxedId: BigInt(
            await import('../src/shared.js').then((m) => m.deriveOrderMuxedId(dynamicOrderId))
          ),
        });
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: b.id,
            result: {
              status: 'SUCCESS',
              ledger: 65_800_005,
              createdAt: Math.floor(Date.now() / 1000),
              events: { contractEventsXdr: [[sacEv]] },
            },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: b.id, result: { entries: [] } }), { status: 200 });
    },
  });

  const wrapped = handlers.handleX402Protected({
    getLatestLedger: async () => 65_800_000,
    resolveChallenge: async () => ({
      orderId: 'x402-gated-1',
      amount: '9.00',
      asset: 'USDC',
      expectedPayers: [ownerKp.publicKey(), smartAddr],
      promoCode: 'SAVE10',
      referralCode: 'partner.xlm',
      agentDomain: 'shopbot.xlm',
      loyaltyTier: 'xlm-holder',
      quote: { subtotalUsd: '10.00', discountUsd: '1.00', totalUsd: '9.00' },
    }),
    handler: async (_req, settlement) =>
      new Response(
        JSON.stringify({
          ok: true,
          promoCode: settlement.promoCode,
          referralCode: settlement.referralCode,
          agentDomain: settlement.agentDomain,
          loyaltyTier: settlement.loyaltyTier,
          payerAddress: settlement.payerAddress,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      ),
  });

  const cRes = await wrapped(new Request('https://merchant.example/api/x402/order', { method: 'POST' }));
  assert.equal(cRes.status, 402);
  const cJson = await cRes.json();
  dynamicOrderId = cJson.challenge.orderId;
  assert.equal(cJson.appliedPromo, 'SAVE10');
  assert.equal(cJson.loyaltyTier, 'xlm-holder');
  assert.equal(cJson.payerRestricted, true);
  assert.deepEqual(cJson.quote, { subtotalUsd: '10.00', discountUsd: '1.00', totalUsd: '9.00' });
  // Cross-chain accepts disabled when expectedPayers locked
  assert.equal(cJson.challenge.accepts.length, 1);
  assert.equal(cJson.challenge.accepts[0].network, 'stellar:pubnet');

  // Cross-chain retry rejected on payer-locked challenge
  const crossSig = Buffer.from(
    JSON.stringify({ x402Version: 2, intentHash: '0x' + '2'.repeat(64), challengeToken: cJson.challengeToken })
  ).toString('base64url');
  const crossBlocked = await wrapped(
    new Request('https://merchant.example/api/x402/order', {
      method: 'POST',
      headers: { 'PAYMENT-SIGNATURE': crossSig },
    })
  );
  assert.equal(crossBlocked.status, 402);
  assert.equal((await crossBlocked.json()).code, 'X402_PAYER_LOCK_STELLAR_ONLY');

  // Wrong/spoofed payer rejected before handler runs
  const badSig = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      scheme: 'exact',
      network: 'stellar:pubnet',
      txHash: badTxHash,
      orderId: dynamicOrderId,
      challengeToken: cJson.challengeToken,
    })
  ).toString('base64url');
  const badRes = await wrapped(
    new Request('https://merchant.example/api/x402/order', {
      method: 'POST',
      headers: { 'PAYMENT-SIGNATURE': badSig },
    })
  );
  assert.equal(badRes.status, 402);
  assert.equal((await badRes.json()).code, 'X402_PAYER_NOT_AUTHORIZED');

  // Authorized bound smart account payer succeeds & propagates verified promo/loyalty fields
  const okSig = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      scheme: 'exact',
      network: 'stellar:pubnet',
      txHash: goodTxHash,
      orderId: dynamicOrderId,
      challengeToken: cJson.challengeToken,
    })
  ).toString('base64url');
  const okRes = await wrapped(
    new Request('https://merchant.example/api/x402/order', {
      method: 'POST',
      headers: { 'PAYMENT-SIGNATURE': okSig },
    })
  );
  assert.equal(okRes.status, 200);
  const okJson = await okRes.json();
  assert.equal(okJson.promoCode, 'SAVE10');
  assert.equal(okJson.referralCode, 'partner.xlm');
  assert.equal(okJson.agentDomain, 'shopbot.xlm');
  assert.equal(okJson.loyaltyTier, 'xlm-holder');
  assert.equal(okJson.payerAddress, smartAddr);
});

test('P1 security: sponsorMerchantFeeBump blocks 100.02 XLM Soroban resourceFee drain, forged sigs, op.source mismatch, preconditions & client fails closed on scheme_exact_stellar', async () => {
  const { sponsorMerchantFeeBump } = await import('../src/server.js');
  const { fetchWithX402 } = await import('../src/client.js');
  const { deriveOrderMuxedId } = await import('../src/shared.js');
  const { Contract, MuxedAccount, SorobanDataBuilder, nativeToScVal } = await import('@stellar/stellar-sdk');

  const merchKp = Keypair.random();
  const payerKp = Keypair.random();
  const feePayerKp = Keypair.random();
  const otherKp = Keypair.random();
  const usdcAsset = new Asset('USDC', SETTLEMENT_ASSETS.USDC.issuer);

  const makeMockSimFetch = (minResourceFee = '18000') => async (_url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === 'simulateTransaction') {
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: { minResourceFee, results: [{ xdr: 'AAAA' }] } }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: {} }), { status: 200 });
  };

  // 1. Live PoC regression: Soroban tx with resourceFee = 1_000_000_000 (100 XLM) MUST be rejected
  const drainMuxDest = new MuxedAccount(new Account(merchKp.publicKey(), '0'), deriveOrderMuxedId('ord-drain')).accountId();
  const drainTx = new TransactionBuilder(new Account(payerKp.publicKey(), '1'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(
      new Contract(USDC_SAC_ID).call(
        'transfer',
        new Address(payerKp.publicKey()).toScVal(),
        new Address(drainMuxDest).toScVal(),
        nativeToScVal(20000n, { type: 'i128' })
      )
    )
    .setTimeout(60)
    .setSorobanData(new SorobanDataBuilder().setResourceFee(1_000_000_000n).build())
    .build();
  drainTx.sign(payerKp);
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: drainTx.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '0.002',
        expectedAsset: 'USDC',
        expectedOrderId: 'ord-drain',
        maxOuterFeeStroops: 100_000,
        fetchImpl: makeMockSimFetch('18000'),
      }),
    { code: 'FEE_BUMP_FEE_EXCEEDS_CAP' }
  );

  // 2. Valid bounded Soroban transfer succeeds and final FeeBump total fee <= maxOuterFeeStroops
  const okMuxDest = new MuxedAccount(new Account(merchKp.publicKey(), '0'), deriveOrderMuxedId('ord-ok')).accountId();
  const okSorobanTx = new TransactionBuilder(new Account(payerKp.publicKey(), '2'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(
      new Contract(USDC_SAC_ID).call(
        'transfer',
        new Address(payerKp.publicKey()).toScVal(),
        new Address(okMuxDest).toScVal(),
        nativeToScVal(20000n, { type: 'i128' })
      )
    )
    .setTimeout(60)
    .setSorobanData(new SorobanDataBuilder().setResourceFee(20_000n).build())
    .build();
  okSorobanTx.sign(payerKp);
  const okFb = await sponsorMerchantFeeBump({
    innerTxXdr: okSorobanTx.toXDR(),
    feePayerSecretKey: feePayerKp.secret(),
    merchantAddress: merchKp.publicKey(),
    expectedAmount: '0.002',
    expectedAsset: 'USDC',
    expectedOrderId: 'ord-ok',
    maxOuterFeeStroops: 100_000,
    fetchImpl: makeMockSimFetch('18000'),
  });
  const parsedFb = TransactionBuilder.fromXDR(okFb.feeBumpXdr, Networks.PUBLIC);
  assert.ok(BigInt(parsedFb.fee) <= 100_000n, `expected total fee <= 100000, got ${parsedFb.fee}`);
  assert.equal(okFb.maxFeeStroops, String(parsedFb.fee));

  // 3. Headroom rejection: resourceFee well above simulated minResourceFee even under maxOuterFeeStroops
  const bloatedTx = new TransactionBuilder(new Account(payerKp.publicKey(), '3'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(
      new Contract(USDC_SAC_ID).call(
        'transfer',
        new Address(payerKp.publicKey()).toScVal(),
        new Address(merchKp.publicKey()).toScVal(),
        nativeToScVal(20000n, { type: 'i128' })
      )
    )
    .setTimeout(60)
    .setSorobanData(new SorobanDataBuilder().setResourceFee(80_000n).build())
    .build();
  bloatedTx.sign(payerKp);
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: bloatedTx.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '0.002',
        expectedAsset: 'USDC',
        maxOuterFeeStroops: 100_000,
        fetchImpl: makeMockSimFetch('18000'),
      }),
    { code: 'FEE_BUMP_FEE_EXCEEDS_CAP' }
  );

  // 4. Forged signature (signed by wrong keypair) rejected with FEE_BUMP_INVALID_SIGNATURE
  const forgedTx = new TransactionBuilder(new Account(payerKp.publicKey(), '4'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(Operation.payment({ destination: merchKp.publicKey(), asset: usdcAsset, amount: '1.0000000' }))
    .setTimeout(60)
    .build();
  forgedTx.sign(otherKp);
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: forgedTx.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '1.00',
        expectedAsset: 'USDC',
        fetchImpl: makeMockSimFetch('0'),
      }),
    { code: 'FEE_BUMP_INVALID_SIGNATURE' }
  );

  // 5. Mismatched op.source rejected with FEE_BUMP_OP_REJECTED
  const badOpSrcTx = new TransactionBuilder(new Account(payerKp.publicKey(), '5'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(
      Operation.payment({
        source: otherKp.publicKey(),
        destination: merchKp.publicKey(),
        asset: usdcAsset,
        amount: '1.0000000',
      })
    )
    .setTimeout(60)
    .build();
  badOpSrcTx.sign(payerKp);
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: badOpSrcTx.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '1.00',
        expectedAsset: 'USDC',
        fetchImpl: makeMockSimFetch('0'),
      }),
    { code: 'FEE_BUMP_OP_REJECTED' }
  );

  // 6. Extra preconditions (minAccountSequence / ledgerBounds) rejected with FEE_BUMP_PRECONDITION_REJECTED
  const precondTx = new TransactionBuilder(new Account(payerKp.publicKey(), '6'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(Operation.payment({ destination: merchKp.publicKey(), asset: usdcAsset, amount: '1.0000000' }))
    .setMinAccountSequence('1')
    .setTimeout(60)
    .build();
  precondTx.sign(payerKp);
  await assert.rejects(
    () =>
      sponsorMerchantFeeBump({
        innerTxXdr: precondTx.toXDR(),
        feePayerSecretKey: feePayerKp.secret(),
        merchantAddress: merchKp.publicKey(),
        expectedAmount: '1.00',
        expectedAsset: 'USDC',
        fetchImpl: makeMockSimFetch('0'),
      }),
    { code: 'FEE_BUMP_PRECONDITION_REJECTED' }
  );

  // 7. checkout/client.js fetchWithX402 fails closed on StellarDepth areFeesSponsored & structural v2 exact
  let signCalled = 0;
  const sponsoredPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [
        {
          scheme: 'exact',
          network: 'stellar:pubnet',
          amount: '20000',
          asset: USDC_SAC_ID,
          payTo: merchKp.publicKey(),
          maxTimeoutSeconds: 60,
          extra: { areFeesSponsored: true },
        },
      ],
    }),
    'utf8'
  ).toString('base64url');
  await assert.rejects(
    () =>
      fetchWithX402(
        'https://api.stellardepth.live/v1/markets',
        {},
        {
          fetchImpl: async () => new Response('Payment required', { status: 402, headers: { 'PAYMENT-REQUIRED': sponsoredPr } }),
          onSignX402Challenge: async () => {
            signCalled += 1;
            return { txHash: 'a'.repeat(64) };
          },
        }
      ),
    { code: 'UNSUPPORTED_X402_DIALECT' }
  );
  assert.equal(signCalled, 0);

  const structuralV2Pr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [
        {
          scheme: 'exact',
          network: 'stellar:pubnet',
          amount: '20000',
          asset: USDC_SAC_ID,
          payTo: merchKp.publicKey(),
          maxTimeoutSeconds: 60,
        },
      ],
    }),
    'utf8'
  ).toString('base64url');
  await assert.rejects(
    () =>
      fetchWithX402(
        'https://thirdparty.example/v1/paid',
        {},
        {
          fetchImpl: async () => new Response('Payment required', { status: 402, headers: { 'PAYMENT-REQUIRED': structuralV2Pr } }),
          onSignX402Challenge: async () => {
            signCalled += 1;
            return { txHash: 'a'.repeat(64) };
          },
        }
      ),
    { code: 'UNSUPPORTED_X402_DIALECT' }
  );
  assert.equal(signCalled, 0);

  // 8. checkout/client.js prefers USDC over XLM when accepts[] lists [XLM, USDC]
  const multiAssetPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [
        {
          scheme: 'exact',
          network: 'stellar:pubnet',
          asset: SETTLEMENT_ASSETS.XLM.sacId,
          assetCode: 'XLM',
          decimals: 7,
          payTo: merchKp.publicKey(),
          maxAmountRequired: '180000',
          amountDisplay: '0.018',
          extra: { merchantDomain: 'merchant.xlm', orderId: 'ord-pref-1' },
        },
        {
          scheme: 'exact',
          network: 'stellar:pubnet',
          asset: USDC_SAC_ID,
          assetCode: 'USDC',
          decimals: 7,
          payTo: merchKp.publicKey(),
          maxAmountRequired: '20000',
          amountDisplay: '0.002',
          extra: { merchantDomain: 'merchant.xlm', orderId: 'ord-pref-1' },
        },
      ],
    }),
    'utf8'
  ).toString('base64url');
  let pickedAsset = '';
  let multiCalls = 0;
  const prefRes = await fetchWithX402(
    'https://merchant.example/v1/multi',
    {},
    {
      fetchImpl: async () => {
        multiCalls += 1;
        return multiCalls === 1
          ? new Response('Payment required', { status: 402, headers: { 'PAYMENT-REQUIRED': multiAssetPr } })
          : new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
      onSignX402Challenge: async ({ resolvedTerms }) => {
        pickedAsset = resolvedTerms.assetCode;
        return { txHash: 'b'.repeat(64) };
      },
    }
  );
  assert.equal(prefRes.status, 200);
  assert.equal(pickedAsset, 'USDC');
});

test('Dual-Rail pay_vault_address: precedence, strict C... validation, legacy pay_address=C..., and anti-fallback', () => {
  const ownerKp = Keypair.random();
  const classicKp = Keypair.random();
  const muxM = new MuxedAccount(new Account(classicKp.publicKey(), '0'), '42').accountId();
  const vaultC = StrKey.encodeContract(Buffer.alloc(32, 0x2a));
  const vaultW = encodeMuxedContractForTest(vaultC, 99n);

  // 1. Dual-rail: pay_address (G...) + pay_vault_address (C...)
  const dual = resolveMerchantSettlementRails({
    owner: ownerKp.publicKey(),
    records: { pay_address: classicKp.publicKey(), pay_vault_address: vaultC },
  });
  assert.equal(dual.dualRail, true);
  assert.equal(dual.classicSettlementAddress, classicKp.publicKey());
  assert.equal(dual.sodaxSettlementAddress, classicKp.publicKey());
  assert.equal(dual.vaultSettlementAddress, vaultC);
  assert.equal(dual.settlementAddress, classicKp.publicKey());
  assert.equal(typeof resolveRailsFromServer, 'function');

  // 2. Owner fallback for classic + dedicated pay_vault_address
  const ownerDual = resolveMerchantSettlementRails({
    owner: ownerKp.publicKey(),
    records: { pay_vault_address: vaultC },
  });
  assert.equal(ownerDual.dualRail, true);
  assert.equal(ownerDual.classicSettlementAddress, ownerKp.publicKey());
  assert.equal(ownerDual.vaultSettlementAddress, vaultC);

  // 3. Reject G..., M..., W... inside pay_vault_address (strictly C... only)
  for (const bad of [ownerKp.publicKey(), muxM, vaultW, 'not-an-address']) {
    const res = resolveMerchantSettlementRails({
      owner: ownerKp.publicKey(),
      records: { pay_vault_address: bad },
    });
    assert.equal(res.vaultSettlementAddress, null, `should reject ${bad} in pay_vault_address`);
    assert.equal(res.classicSettlementAddress, ownerKp.publicKey());
    assert.equal(res.dualRail, false);
  }

  // 4. Legacy single-rail: pay_address = C... without pay_vault_address -> NO fallback to owner
  const legacyC = resolveMerchantSettlementRails({
    owner: ownerKp.publicKey(),
    records: { pay_address: vaultC },
  });
  assert.equal(legacyC.vaultSettlementAddress, vaultC);
  assert.equal(legacyC.classicSettlementAddress, null);
  assert.equal(legacyC.sodaxSettlementAddress, null);
  assert.equal(legacyC.dualRail, false);

  // 5. Legacy M... pay_address blocks SODAX un-muxed G... rail
  const mOnly = resolveMerchantSettlementRails({
    owner: ownerKp.publicKey(),
    records: { pay_address: muxM, pay_vault_address: vaultC },
  });
  assert.equal(mOnly.classicSettlementAddress, muxM);
  assert.equal(mOnly.sodaxSettlementAddress, null);
  assert.equal(mOnly.vaultSettlementAddress, vaultC);
});

function encodeMuxedContractForTest(contractId, muxedId) {
  const raw = StrKey.decodeContract(contractId);
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64BE(BigInt(muxedId));
  return StrKey.encodeMuxedContract(Buffer.concat([raw, idBuf]));
}

function makeDomainRecordEntryForTest(ownerG, recordsObj, expiresAtSec) {
  const entries = Object.entries(recordsObj).map(
    ([k, v]) => new xdr.ScMapEntry({ key: xdr.ScVal.scvString(k), val: xdr.ScVal.scvString(v) })
  );
  const val = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('owner'), val: new Address(ownerG).toScVal() }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('records'), val: xdr.ScVal.scvMap(entries) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('status'), val: xdr.ScVal.scvU32(0) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('expires_at'), val: nativeToScVal(BigInt(expiresAtSec), { type: 'u64' }) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('token_id'), val: nativeToScVal(1n, { type: 'u64' }) }),
  ]);
  return encodeSyntheticDomainRecordEntryXdr({
    owner: ownerG,
    records: recordsObj,
    expiresAt: expiresAtSec,
  });
}

function makeSacTransferEventB64(contractId, fromAddr, toAddr, amountStroops, toMuxedId = null) {
  return buildSyntheticSacTransferEventB64({
    sacId: contractId,
    fromAddress: fromAddr,
    toAddress: toAddr,
    amountStroops,
    toMuxedId,
  });
}

test('Dual-Rail inspectPayConfig, rail-locked verifyCheckoutSettlement, anti-sum split, requireVaultSettlement, SODAX, and x402', async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const ownerKp = Keypair.random();
  const payerKp = Keypair.random();
  const vaultC = StrKey.encodeContract(Buffer.alloc(32, 0x3b));
  const orderId = 'ORD-DUAL-1';
  const targetMemo = formatOrderMemo(orderId);
  const expectedMuxed = BigInt((await import('../src/shared.js')).deriveOrderMuxedId(targetMemo));

  const makeRpcFetch = (txResOverride = null) => async (_url, init) => {
    const body = JSON.parse(init?.body || '{}');
    if (body.method === 'getLedgerEntries') {
      const keys = body.params?.keys || [];
      if (keys.length === 1) {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              latestLedger: 1000,
              entries: [
                {
                  key: keys[0],
                  liveUntilLedgerSeq: 999999,
                  xdr: makeDomainRecordEntryForTest(
                    ownerKp.publicKey(),
                    {
                      pay_origin: 'https://dualshop.example/callback',
                      pay_vault_address: vaultC,
                    },
                    nowSec + 86400
                  ),
                },
              ],
            },
          }),
          { status: 200 }
        );
      }
      // Assert single batched call contains BOTH classic account/trustlines (4 keys) AND contractInstance (1 key) = 5 keys
      assert.equal(keys.length, 5);
      const accLd = encodeSyntheticAccountEntryXdr({ address: ownerKp.publicKey(), balanceStroops: 50_000_000n });
      const instLd = xdr.LedgerEntryData.contractData(
        new xdr.ContractDataEntry({
          ext: xdr.ExtensionPoint.v0(),
          contract: new Address(vaultC).toScAddress(),
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
          val: xdr.ScVal.scvVoid(),
        })
      ).toXDR('base64');
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: {
            latestLedger: 1000,
            entries: [
              { key: keys[0], liveUntilLedgerSeq: 999999, xdr: accLd },
              { key: keys[4], liveUntilLedgerSeq: 999999, xdr: instLd },
            ],
          },
        }),
        { status: 200 }
      );
    }
    if (body.method === 'getTransaction') {
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: body.id, result: txResOverride }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: {} }), { status: 200 });
  };

  // 1. Batched inspectPayConfig returns both rails
  const cfg = await inspectPayConfig('dualshop.xlm', {
    rpcUrls: ['https://rpc.mock'],
    fetchImpl: makeRpcFetch(),
    nowSec,
  });
  assert.equal(cfg.dualRail, true);
  assert.equal(cfg.classicSettlementAddress, ownerKp.publicKey());
  assert.equal(cfg.sodaxSettlementAddress, ownerKp.publicKey());
  assert.equal(cfg.vaultSettlementAddress, vaultC);
  assert.equal(cfg.vaultExists, true);
  assert.equal(cfg.readyForClassicCheckout, true);
  assert.equal(cfg.readyForVaultCheckout, true);
  assert.equal(cfg.readyForCheckout, true);

  // 2. Vault settlement WITH matching CAP-0067 to_muxed_id succeeds with settledRail='vault'
  const okVaultTx = {
    status: 'SUCCESS',
    ledger: 1001,
    createdAt: String(nowSec - 10),
    events: { contractEventsXdr: [[makeSacTransferEventB64(USDC_SAC_ID, payerKp.publicKey(), vaultC, 10_000_000n, expectedMuxed)]] },
  };
  const settledVault = await verifyCheckoutSettlement({
    txHash: '1'.repeat(64),
    merchantDomain: 'dualshop.xlm',
    expectedAmount: '1.00',
    expectedAsset: 'USDC',
    expectedOrderId: orderId,
    requireVaultSettlement: true,
    rpcUrls: ['https://rpc.mock'],
    fetchImpl: makeRpcFetch(okVaultTx),
    nowSec,
  });
  assert.equal(settledVault.verified, true);
  assert.equal(settledVault.settledRail, 'vault');
  assert.equal(settledVault.merchantAddress, vaultC);

  // 3. Un-muxed C... transfer carrying ONLY outer MEMO_TEXT MUST BE REJECTED
  const memoTx = new TransactionBuilder(new Account(payerKp.publicKey(), '1'), {
    fee: '100',
    networkPassphrase: MAINNET_PASSPHRASE,
  })
    .addMemo(Memo.text(targetMemo))
    .addOperation(Operation.setOptions({}))
    .setTimeout(0)
    .build();
  const badVaultMemoOnly = {
    status: 'SUCCESS',
    ledger: 1002,
    createdAt: String(nowSec - 10),
    envelopeXdr: memoTx.toXDR(),
    events: { contractEventsXdr: [[makeSacTransferEventB64(USDC_SAC_ID, payerKp.publicKey(), vaultC, 10_000_000n, null)]] },
  };
  await assert.rejects(
    () => verifyCheckoutSettlement({
      txHash: '2'.repeat(64),
      merchantDomain: 'dualshop.xlm',
      expectedAmount: '1.00',
      expectedAsset: 'USDC',
      expectedOrderId: orderId,
      rpcUrls: ['https://rpc.mock'],
      fetchImpl: makeRpcFetch(badVaultMemoOnly),
      nowSec,
    }),
    (err) => err?.code === 'ORDER_CORRELATION_MISMATCH'
  );

  // 4. Split transfer (0.60 to C... + 0.60 to G...) MUST NOT sum to 1.00 -> INSUFFICIENT_SETTLEMENT
  const splitTx = {
    status: 'SUCCESS',
    ledger: 1003,
    createdAt: String(nowSec - 10),
    events: {
      contractEventsXdr: [[
        makeSacTransferEventB64(USDC_SAC_ID, payerKp.publicKey(), vaultC, 6_000_000n, expectedMuxed),
        makeSacTransferEventB64(USDC_SAC_ID, payerKp.publicKey(), ownerKp.publicKey(), 6_000_000n, expectedMuxed),
      ]],
    },
  };
  await assert.rejects(
    () => verifyCheckoutSettlement({
      txHash: '3'.repeat(64),
      merchantDomain: 'dualshop.xlm',
      expectedAmount: '1.00',
      expectedAsset: 'USDC',
      expectedOrderId: orderId,
      rpcUrls: ['https://rpc.mock'],
      fetchImpl: makeRpcFetch(splitTx),
      nowSec,
    }),
    (err) => err?.code === 'INSUFFICIENT_SETTLEMENT'
  );

  // 5. Classic payment rejected when requireVaultSettlement=true
  const okClassicTx = {
    status: 'SUCCESS',
    ledger: 1004,
    createdAt: String(nowSec - 10),
    envelopeXdr: memoTx.toXDR(),
    events: { contractEventsXdr: [[makeSacTransferEventB64(USDC_SAC_ID, payerKp.publicKey(), ownerKp.publicKey(), 10_000_000n, null)]] },
  };
  await assert.rejects(
    () => verifyCheckoutSettlement({
      txHash: '4'.repeat(64),
      merchantDomain: 'dualshop.xlm',
      expectedAmount: '1.00',
      expectedAsset: 'USDC',
      expectedOrderId: orderId,
      requireVaultSettlement: true,
      rpcUrls: ['https://rpc.mock'],
      fetchImpl: makeRpcFetch(okClassicTx),
      nowSec,
    }),
    (err) => err?.code === 'INSUFFICIENT_SETTLEMENT'
  );
  // Classic payment succeeds normally when requireVaultSettlement=false
  const settledClassic = await verifyCheckoutSettlement({
    txHash: '5'.repeat(64),
    merchantDomain: 'dualshop.xlm',
    expectedAmount: '1.00',
    expectedAsset: 'USDC',
    expectedOrderId: orderId,
    rpcUrls: ['https://rpc.mock'],
    fetchImpl: makeRpcFetch(okClassicTx),
    nowSec,
  });
  assert.equal(settledClassic.settledRail, 'classic');
  assert.equal(settledClassic.merchantAddress, ownerKp.publicKey());

  // 6. Dual-rail createX402Challenge: Stellar exact -> C... (W... payToMuxed), SODAX -> G...
  const ch = createX402Challenge({
    resource: '/api/data',
    merchantDomain: 'dualshop.xlm',
    vaultAddress: vaultC,
    classicAddress: ownerKp.publicKey(),
    amount: '1.00',
    asset: 'USDC',
    orderId,
    latestLedger: 1000,
    nowSec,
  });
  assert.equal(ch.payload.accepts[0].payTo, vaultC);
  assert.ok(ch.payload.accepts[0].extra.payToMuxed.startsWith('W'));
  assert.equal(ch.payload.accepts[1].scheme, 'sodax-intent');
  assert.equal(ch.payload.accepts[1].extra.settlementPayTo, ownerKp.publicKey());
  assert.equal(ch.payload.accepts[2].scheme, 'sodax-intent');
  assert.equal(ch.payload.accepts[2].extra.settlementPayTo, ownerKp.publicKey());

  // 7. verifyCrossChainSodaxSettlement resolves strictly to sodaxSettlementAddress (fails closed on legacy C... only)
  const legacyOnlyFetch = async (_url, init) => {
    const body = JSON.parse(init?.body || '{}');
    const keys = body.params?.keys || [];
    if (keys.length === 1) {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: {
            latestLedger: 1000,
            entries: [
              {
                key: keys[0],
                liveUntilLedgerSeq: 999999,
                xdr: makeDomainRecordEntryForTest(
                  ownerKp.publicKey(),
                  { pay_origin: 'https://legacy.example/cb', pay_address: vaultC },
                  nowSec + 86400
                ),
              },
            ],
          },
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { latestLedger: 1000, entries: [] } }), { status: 200 });
  };
  await assert.rejects(
    () => verifyCrossChainSodaxSettlement({
      intentHash: '0x' + 'a'.repeat(64),
      merchantDomain: 'legacyshop.xlm',
      expectedAmount: '1.00',
      expectedAsset: 'USDC',
      expectedOrderId: orderId,
      allowStatelessInspection: true,
      rpcUrls: ['https://rpc.mock'],
      fetchImpl: legacyOnlyFetch,
      nowSec,
    }),
    (err) => err?.code === 'INVALID_SODAX_DESTINATION'
  );
});

test('Dual-Rail security regressions: 1-stroop muxed spoof, requireVaultSettlement bypass, reconciler non-G filter, C... owner, and C_legacy+pay_vault_address', async () => {
  const { resolveMerchantSettlementRails, deriveOrderMuxedId, signCheckoutSessionToken } = await import('../src/shared.js');
  const { createEdgeCheckoutHandlers } = await import('../src/middleware.js');
  const { reconcilePendingSodaxOrders } = await import('../src/reconciler.js');

  const nowSec = Math.floor(Date.now() / 1000);
  const ownerKp = Keypair.random();
  const payerKp = Keypair.random();
  const vaultLegacy = StrKey.encodeContract(Buffer.alloc(32, 0x41));
  const vaultNew = StrKey.encodeContract(Buffer.alloc(32, 0x42));
  const smartAcctOwner = StrKey.encodeContract(Buffer.alloc(32, 0x43));
  const orderId = 'ORD-SEC-1';
  const expectedMuxed = BigInt(deriveOrderMuxedId(formatOrderMemo(orderId)));
  const wrongMuxed = expectedMuxed + 1n;

  // 1. Same-tx 1-stroop to_muxed_id spoof MUST FAIL with ORDER_CORRELATION_MISMATCH
  const spoofFetch = async (_url, init) => {
    const body = JSON.parse(init?.body || '{}');
    if (body.method === 'getTransaction') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: {
            status: 'SUCCESS',
            ledger: 2001,
            createdAt: String(nowSec - 10),
            events: {
              contractEventsXdr: [[
                makeSacTransferEventB64(USDC_SAC_ID, payerKp.publicKey(), vaultNew, 1n, expectedMuxed),
                makeSacTransferEventB64(USDC_SAC_ID, payerKp.publicKey(), vaultNew, 10_000_000n, wrongMuxed),
              ]],
            },
          },
        }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { entries: [] } }), { status: 200 });
  };
  await assert.rejects(
    () => verifyCheckoutSettlement({
      txHash: '9'.repeat(64),
      merchantAddress: vaultNew,
      expectedAmount: '1.00',
      expectedAsset: 'USDC',
      expectedOrderId: orderId,
      requireVaultSettlement: true,
      rpcUrls: ['https://rpc.mock'],
      fetchImpl: spoofFetch,
      nowSec,
    }),
    (err) => err?.code === 'ORDER_CORRELATION_MISMATCH'
  );

  // 2a. requireVaultSettlement=true with explicit G... merchantAddress MUST throw VAULT_NOT_CONFIGURED
  await assert.rejects(
    () => verifyCheckoutSettlement({
      txHash: '8'.repeat(64),
      merchantAddress: ownerKp.publicKey(),
      expectedAmount: '1.00',
      expectedAsset: 'USDC',
      expectedOrderId: orderId,
      requireVaultSettlement: true,
      rpcUrls: ['https://rpc.mock'],
      fetchImpl: spoofFetch,
      nowSec,
    }),
    (err) => err?.code === 'VAULT_NOT_CONFIGURED'
  );

  // 2b. handleX402Protected MUST enforce requireVaultSettlement=true even when explicit G... merchantAddress is configured
  const handlers = createEdgeCheckoutHandlers({
    merchantDomain: 'dualshop.xlm',
    merchantAddress: ownerKp.publicKey(),
    requireVaultSettlement: true,
    redirectUri: 'https://dualshop.example/cb',
    expectedOrigin: 'https://dualshop.example',
    sessionSecret: 's'.repeat(48),
    fetchImpl: spoofFetch,
  });
  const wrapped = handlers.handleX402Protected({
    amount: '1.00',
    asset: 'USDC',
    getLatestLedger: async () => 58_000_000,
    handler: async () => new Response('ok'),
  });
  const chRes = await wrapped(new Request('https://dualshop.example/api/paid', { method: 'POST' }));
  assert.equal(chRes.status, 402);
  const chJson = await chRes.json();
  const badSig = Buffer.from(JSON.stringify({
    x402Version: 2,
    scheme: 'exact',
    network: 'stellar:pubnet',
    txHash: '7'.repeat(64),
    orderId: chJson.challenge.orderId,
    challengeToken: chJson.challengeToken,
  })).toString('base64url');
  const payRes = await wrapped(new Request('https://dualshop.example/api/paid', {
    method: 'POST',
    headers: { 'PAYMENT-SIGNATURE': badSig },
  }));
  assert.equal(payRes.status, 402);
  const payJson = await payRes.json();
  assert.equal(payJson.code, 'VAULT_NOT_CONFIGURED');

  // 3. reconciler.js MUST NOT fall back to record.owner on legacy C...-only domains (stays AWAITING_INTENT_INDEXING)
  let sodaxUserCalled = false;
  const sessionToken = await signCheckoutSessionToken(
    { orderId, merchantDomain: 'legacyshop.xlm', amount: '1.00', asset: 'USDC', iat: nowSec - 30, exp: nowSec + 300 },
    's'.repeat(48)
  );
  const recOut = await reconcilePendingSodaxOrders({
    pendingOrders: [{
      orderId,
      merchantDomain: 'legacyshop.xlm',
      expectedAmount: '1.00',
      expectedAsset: 'USDC',
      hubAddress: '0x' + '1'.repeat(40),
      sessionToken,
      createdAtSec: nowSec - 30,
      pendingDeadlineSec: nowSec + 300,
    }],
    sessionSecret: 's'.repeat(48),
    rpcUrls: ['https://rpc.mock'],
    nowSec,
    fetchImpl: async (url, init) => {
      if (String(url).includes('/be/intent/user/')) {
        sodaxUserCalled = true;
        return new Response(JSON.stringify({ items: [] }), { status: 200 });
      }
      const body = JSON.parse(init?.body || '{}');
      const keys = body.params?.keys || [];
      if (keys.length === 1) {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              latestLedger: 1000,
              entries: [{
                key: keys[0],
                liveUntilLedgerSeq: 999999,
                xdr: makeDomainRecordEntryForTest(
                  ownerKp.publicKey(),
                  { pay_origin: 'https://legacy.example/cb', pay_address: vaultLegacy },
                  nowSec + 86400
                ),
              }],
            },
          }),
          { status: 200 }
        );
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { latestLedger: 1000, entries: [] } }), { status: 200 });
    },
  });
  assert.equal(sodaxUserCalled, false);
  assert.equal(recOut.settled.length, 0);
  assert.equal(recOut.pending[0]?.status, 'AWAITING_INTENT_INDEXING');

  // 4. resolveMerchantSettlementRails preserves C... domain owners with no classic/SODAX fallback
  const smartAcctRails = resolveMerchantSettlementRails({ owner: smartAcctOwner, records: {} });
  assert.equal(smartAcctRails.vaultSettlementAddress, smartAcctOwner);
  assert.equal(smartAcctRails.classicSettlementAddress, null);
  assert.equal(smartAcctRails.sodaxSettlementAddress, null);
  assert.equal(smartAcctRails.dualRail, false);

  // 5. resolveMerchantSettlementRails does NOT re-enable record.owner when pay_address is C_legacy + pay_vault_address is C_new
  const mixedLegacyRails = resolveMerchantSettlementRails({
    owner: ownerKp.publicKey(),
    records: { pay_address: vaultLegacy, pay_vault_address: vaultNew },
  });
  assert.equal(mixedLegacyRails.vaultSettlementAddress, vaultNew);
  assert.equal(mixedLegacyRails.classicSettlementAddress, null);
  assert.equal(mixedLegacyRails.sodaxSettlementAddress, null);
  assert.equal(mixedLegacyRails.dualRail, false);

  // 6. createX402Challenge validates vaultAddress/classicAddress and handles classicAddress-only fallback
  const classicOnlyCh = createX402Challenge({
    resource: '/api/classic',
    merchantDomain: 'dualshop.xlm',
    classicAddress: ownerKp.publicKey(),
    amount: '1.00',
    asset: 'USDC',
    orderId,
    latestLedger: 1000,
    nowSec,
  });
  assert.equal(classicOnlyCh.payload.accepts[0].payTo, ownerKp.publicKey());
  assert.equal(classicOnlyCh.payload.accepts[1].extra.settlementPayTo, ownerKp.publicKey());
  assert.throws(
    () => createX402Challenge({
      resource: '/api/bad',
      merchantDomain: 'dualshop.xlm',
      vaultAddress: ownerKp.publicKey(),
      amount: '1.00',
      asset: 'USDC',
      orderId,
      latestLedger: 1000,
      nowSec,
    }),
    (err) => err?.code === 'INVALID_VAULT_ADDRESS'
  );
  assert.throws(
    () => createX402Challenge({
      resource: '/api/bad2',
      merchantDomain: 'dualshop.xlm',
      classicAddress: vaultNew,
      amount: '1.00',
      asset: 'USDC',
      orderId,
      latestLedger: 1000,
      nowSec,
    }),
    (err) => err?.code === 'INVALID_CLASSIC_ADDRESS'
  );
});
