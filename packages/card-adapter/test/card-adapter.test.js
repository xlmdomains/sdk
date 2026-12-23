import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  ByokCardBridge,
  DEFAULT_PCI_IFRAME_ORIGINS,
  EphemeralCardVault,
  LithicPlugin,
  PrivacyPlugin,
  RainPlugin,
  ShadowFiatSpendLedger,
  StripeIssuingPlugin,
  WirexNavokaPlugin,
  canonicalizeJcs,
  injectCardIntoPciIframe,
  passesLuhn,
  scrubCardData,
  signPurchaseMandate,
  verifyPurchaseMandate,
} from '../src/index.js';

function makeTestVisaPan() {
  return ['4111', '1111', '1111', '1111'].join('');
}

function makeFakeSecretKey(prefix) {
  return `${prefix}_${['live', 'test', '99887766554433221100aabb'].join('_')}`;
}

test('passesLuhn and scrubCardData redact Luhn PANs, CVVs, issuer keys, and Stellar seeds', () => {
  const testPan = makeTestVisaPan();
  assert.equal(passesLuhn(testPan), true);
  assert.equal(passesLuhn(['4111', '1111', '1111', '1112'].join('')), false);

  const rawStripe = makeFakeSecretKey('sk');
  const rawWhsec = `whsec_${'a1b2c3d4e5f6g7h8i9j0'}`;
  const rawSeed = `S${'A'.repeat(55)}`;

  const dirty = {
    cardNumber: testPan,
    cvc: '731',
    apiKey: rawStripe,
    nested: {
      note: `Charge card ${testPan} using key ${rawStripe} / ${rawWhsec} / signer ${rawSeed}`,
    },
    err: new Error(`Failed with pan=${testPan} cvv=731`),
  };

  const clean = scrubCardData(dirty);
  const serialized = JSON.stringify(clean);
  assert.equal(clean.cardNumber, '[REDACTED_CARD_PAN]');
  assert.equal(clean.cvc, '[REDACTED_CVV]');
  assert.equal(clean.apiKey, '[REDACTED_ISSUER_KEY]');
  assert.ok(!serialized.includes(testPan));
  assert.ok(!serialized.includes(rawStripe));
  assert.ok(!serialized.includes(rawWhsec));
  assert.ok(!serialized.includes(rawSeed));
  assert.ok(!serialized.includes('cvv=731'));
});

test('canonicalizeJcs + signPurchaseMandate + verifyPurchaseMandate enforce Ed25519 signature, replay nullifier, origin, and cap', () => {
  assert.equal(canonicalizeJcs({ b: 2, a: { d: 4, c: 3 } }), '{"a":{"c":3,"d":4},"b":2}');

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const nowMs = 1_800_000_000_000;
  const mandate = signPurchaseMandate(
    {
      mandateId: 'mnd_001',
      agentDomain: 'agent.yourstore.xlm',
      merchantDomain: 'merchant.xlm',
      merchantOrigin: 'https://checkout.shopifycs.com',
      currency: 'USD',
      maxAmountCents: 5000,
      issuedAtMs: nowMs,
      expiresAtMs: nowMs + 60_000,
    },
    privateKey
  );

  const nullifiers = new Set();
  const res = verifyPurchaseMandate(mandate, publicKey, {
    amountCents: 2500,
    merchantOrigin: 'https://checkout.shopifycs.com',
    merchantDomain: 'merchant.xlm',
    nullifierSet: nullifiers,
    nowMs: nowMs + 1000,
  });
  assert.equal(res.verified, true);

  // Replay with same mandateId fails closed
  assert.throws(
    () =>
      verifyPurchaseMandate(mandate, publicKey, {
        amountCents: 2500,
        merchantOrigin: 'https://checkout.shopifycs.com',
        nullifierSet: nullifiers,
        nowMs: nowMs + 2000,
      }),
    /replay rejected/
  );

  // Expiry & cap & tamper & origin mismatch fail closed
  assert.throws(
    () =>
      verifyPurchaseMandate(mandate, publicKey, {
        amountCents: 2500,
        merchantOrigin: 'https://checkout.shopifycs.com',
        nowMs: nowMs + 90_000,
      }),
    /expired/
  );
  assert.throws(
    () =>
      verifyPurchaseMandate(mandate, publicKey, {
        amountCents: 7500,
        merchantOrigin: 'https://checkout.shopifycs.com',
        nowMs: nowMs + 1000,
      }),
    /cap exceeded/
  );
  assert.throws(
    () =>
      verifyPurchaseMandate(mandate, publicKey, {
        amountCents: 1000,
        merchantOrigin: 'https://evil.example',
        merchantDomain: 'merchant.xlm',
        nowMs: nowMs + 1000,
      }),
    /merchantOrigin mismatch/
  );
  // Omitting bound merchantOrigin or merchantDomain must fail closed
  assert.throws(
    () =>
      verifyPurchaseMandate(mandate, publicKey, {
        amountCents: 1000,
        merchantDomain: 'merchant.xlm',
        nowMs: nowMs + 1000,
      }),
    /requires merchantOrigin/
  );
  assert.throws(
    () =>
      verifyPurchaseMandate(mandate, publicKey, {
        amountCents: 1000,
        merchantOrigin: 'https://checkout.shopifycs.com',
        nowMs: nowMs + 1000,
      }),
    /requires merchantDomain/
  );
  const tampered = { ...mandate, payload: { ...mandate.payload, maxAmountCents: 999999 } };
  assert.throws(() => verifyPurchaseMandate(tampered, publicKey, { amountCents: 1000, nowMs }), /signature verification failed/);
});

test('ShadowFiatSpendLedger enforces rolling 24h cap and prunes aged entries', () => {
  const t0 = 1_800_000_000_000;
  const ledger = new ShadowFiatSpendLedger({ dailyCapCents: 10_000, windowMs: 86_400_000 });
  const r1 = ledger.reserve(6_000, 'm1', t0);
  assert.equal(r1.remainingDailyCents, 4_000);
  assert.throws(() => ledger.reserve(5_000, 'm2', t0 + 1000), /cap exceeded/);
  // 24h+ later old entry prunes
  const r2 = ledger.reserve(5_000, 'm3', t0 + 86_500_000);
  assert.equal(r2.remainingDailyCents, 5_000);
});

test('EphemeralCardVault holds secrets behind opaque handle and zeroizes Buffers on consume/error', async () => {
  const vault = new EphemeralCardVault({ defaultTtlMs: 60_000 });
  const pan = makeTestVisaPan();
  const summary = vault.store({
    pan,
    cvv: '842',
    expMonth: 12,
    expYear: 2029,
    brand: 'visa',
    externalCardId: 'ic_test_1',
  });
  assert.ok(summary.cardHandleId.startsWith('card_hdl_'));
  assert.equal(summary.last4, '1111');
  assert.ok(!JSON.stringify(summary).includes(pan));
  assert.ok(!JSON.stringify(summary).includes('842'));

  let seenPan = '';
  await vault.withSensitiveFieldsOnce(summary.cardHandleId, async (fields) => {
    seenPan = fields.pan;
    assert.equal(fields.cvv, '842');
  });
  assert.equal(seenPan, pan);
  assert.equal(vault._inspectBufferZeroedForTest(summary.cardHandleId), true);
  await assert.rejects(() => vault.withSensitiveFieldsOnce(summary.cardHandleId, async () => {}), /Unknown or expired/);
});

test('injectCardIntoPciIframe blocks non-allowlisted frames and types strictly into PCI iframe', async () => {
  assert.ok(DEFAULT_PCI_IFRAME_ORIGINS.includes('https://js.stripe.com'));
  const pan = makeTestVisaPan();
  const vault = new EphemeralCardVault();

  // Case 1: Only untrusted top-frame origin present -> fails closed AND wipes vault handle
  const h1 = vault.store({ pan, cvv: '999', expMonth: 5, expYear: 2028 });
  const untrustedPage = {
    frames: () => [{ url: () => 'https://untrusted-checkout.example/pay', $: async () => ({ fill: async () => {} }) }],
  };
  await assert.rejects(
    () => injectCardIntoPciIframe({ page: untrustedPage, vault, cardHandleId: h1.cardHandleId }),
    /Refusing top-frame PAN injection/
  );
  assert.equal(vault._inspectBufferZeroedForTest(h1.cardHandleId), true);

  // Case 2: Trusted Stripe Elements iframe present -> fills fields and wipes Buffer
  const h2 = vault.store({ pan, cvv: '999', expMonth: 5, expYear: 2028 });
  const filled = [];
  const trustedPage = {
    frames: () => [
      { url: () => 'https://merchant-site.example/checkout', $: async () => null },
      {
        url: () => 'https://js.stripe.com/v3/elements-inner-card-123.html',
        $: async (sel) => ({
          fill: async (val) => {
            filled.push({ sel, len: val.length });
          },
        }),
      },
    ],
  };
  const injRes = await injectCardIntoPciIframe({ page: trustedPage, vault, cardHandleId: h2.cardHandleId });
  assert.equal(injRes.injected, true);
  assert.equal(injRes.last4, '1111');
  assert.equal(injRes.filledCount, 3);
  assert.equal(filled.length, 3);
  assert.ok(!JSON.stringify(injRes).includes(pan));
  assert.equal(vault._inspectBufferZeroedForTest(h2.cardHandleId), true);
});

test('ByokCardBridge issues scoped handles across all 5 BYOK issuer plugins and scrubs upstream error secrets', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pan = makeTestVisaPan();
  const fakeKey = makeFakeSecretKey('sk');

  const plugins = [
    new StripeIssuingPlugin({
      apiKey: fakeKey,
      cardholderId: 'ich_123',
      fetchImpl: async () =>
        new Response(JSON.stringify({ id: 'ic_1', number: pan, cvc: '123', exp_month: 8, exp_year: 2029, brand: 'visa' }), {
          status: 200,
        }),
    }),
    new PrivacyPlugin({
      apiKey: fakeKey,
      fetchImpl: async () =>
        new Response(JSON.stringify({ token: 'priv_1', pan, cvv: '123', exp_month: '08', exp_year: '2029' }), {
          status: 200,
        }),
    }),
    new LithicPlugin({
      apiKey: fakeKey,
      fetchImpl: async () =>
        new Response(JSON.stringify({ token: 'lit_1', pan, cvv: '123', exp_month: '08', exp_year: '2029' }), {
          status: 200,
        }),
    }),
    new RainPlugin({
      apiKey: fakeKey,
      companyId: 'cmp_1',
      userId: 'usr_1',
      fetchImpl: async () =>
        new Response(JSON.stringify({ id: 'rain_1', number: pan, cvc: '123', expirationMonth: '08', expirationYear: '2029' }), {
          status: 200,
        }),
    }),
    new WirexNavokaPlugin({
      apiKey: fakeKey,
      accountId: 'wx_1',
      fetchImpl: async () =>
        new Response(JSON.stringify({ cardId: 'wx_card_1', pan, cvv: '123', expMonth: '08', expYear: '2029' }), {
          status: 200,
        }),
    }),
  ];

  for (const plugin of plugins) {
    const bridge = new ByokCardBridge({ plugin, dailyCapCents: 10_000 });
    const nowMs = Date.now();
    const mandate = signPurchaseMandate(
      {
        agentDomain: 'agent.yourstore.xlm',
        merchantOrigin: 'https://checkout.stripe.com',
        maxAmountCents: 2500,
        issuedAtMs: nowMs,
        expiresAtMs: nowMs + 60_000,
      },
      privateKey
    );
    const out = await bridge.issueScopedHandle({
      mandate,
      publicKey,
      amountCents: 1500,
      merchantOrigin: 'https://checkout.stripe.com',
      nowMs: nowMs + 500,
    });
    assert.ok(out.cardHandleId.startsWith('card_hdl_'));
    assert.equal(out.last4, '1111');
    assert.equal(out.remainingDailyCents, 8500);
    assert.ok(!JSON.stringify(out).includes(pan));
    assert.ok(!JSON.stringify(out).includes(fakeKey));
    bridge.dispose();
  }

  // Error path scrubs echoed PAN / key from failing issuer API response
  const failingPlugin = new StripeIssuingPlugin({
    apiKey: fakeKey,
    cardholderId: 'ich_err',
    fetchImpl: async () =>
      new Response(JSON.stringify({ error: { message: `Declined for ${pan} using ${fakeKey}` } }), { status: 400 }),
  });
  const errBridge = new ByokCardBridge({ plugin: failingPlugin });
  const t = Date.now();
  const errMandate = signPurchaseMandate({ maxAmountCents: 1000, issuedAtMs: t, expiresAtMs: t + 10_000 }, privateKey);
  let thrown = null;
  try {
    await errBridge.issueScopedHandle({ mandate: errMandate, publicKey, amountCents: 500, nowMs: t + 100 });
  } catch (e) {
    thrown = e;
  }
  assert.ok(thrown);
  assert.ok(!thrown.message.includes(pan));
  assert.ok(!thrown.message.includes(fakeKey));
  assert.ok(thrown.message.includes('[REDACTED_CARD_PAN]'));
});

test('Wave H2-B P1 card-adapter hardening: all_time/allTime/expand[], origin pinning, rollback on fail, TypedArray scrub', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pan = makeTestVisaPan();
  const fakeKey = makeFakeSecretKey('sk');

  // 1. TypedArray & ArrayBuffer scrub protection
  const panView = new Uint8Array(Buffer.from(pan, 'utf8'));
  const panAb = panView.buffer.slice(0);
  assert.equal(scrubCardData(panView), '[REDACTED_BUFFER]');
  assert.equal(scrubCardData(panAb), '[REDACTED_BUFFER]');

  // 2. StripeIssuingPlugin uses 'all_time' + 'expand[]=number' + 'expand[]=cvc'
  let seenStripeBody = '';
  const stripePlugin = new StripeIssuingPlugin({
    apiKey: fakeKey,
    cardholderId: 'ich_h2b',
    fetchImpl: async (_url, init) => {
      seenStripeBody = String(init.body || '');
      return new Response(JSON.stringify({ id: 'ic_h2b', number: pan, cvc: '321', exp_month: 9, exp_year: 2029 }), { status: 200 });
    },
  });
  await stripePlugin.issueSingleUseCard({ amountCents: 500 });
  assert.ok(seenStripeBody.includes('interval%5D=all_time'));
  assert.ok(!seenStripeBody.includes('per_authorization'));
  assert.ok(seenStripeBody.includes('expand%5B%5D=number'));
  assert.ok(seenStripeBody.includes('expand%5B%5D=cvc'));

  // 3. RainPlugin uses frequency: 'allTime'
  let seenRainBody = null;
  const rainPlugin = new RainPlugin({
    apiKey: fakeKey,
    companyId: 'cmp_1',
    userId: 'usr_1',
    fetchImpl: async (_url, init) => {
      seenRainBody = JSON.parse(init.body);
      return new Response(JSON.stringify({ id: 'rain_h2b', number: pan, cvc: '321', expirationMonth: '09', expirationYear: '2029' }), { status: 200 });
    },
  });
  await rainPlugin.issueSingleUseCard({ amountCents: 500 });
  assert.equal(seenRainBody.limit.frequency, 'allTime');

  // 4. Quota & nullifier rollback when issuer API throws (same mandate can succeed on retry)
  let failOnce = true;
  const flakyBridge = new ByokCardBridge({
    dailyCapCents: 1000,
    plugin: {
      name: 'flaky',
      issueSingleUseCard: async () => {
        if (failOnce) {
          failOnce = false;
          throw new Error('Upstream 503');
        }
        return { pan, cvv: '321', expMonth: 9, expYear: 2029, brand: 'visa', externalCardId: 'ext_1' };
      },
    },
  });
  const nowMs = Date.now();
  const retryMandate = signPurchaseMandate(
    { merchantOrigin: 'https://shop.example', maxAmountCents: 1000, issuedAtMs: nowMs, expiresAtMs: nowMs + 60_000 },
    privateKey
  );
  await assert.rejects(
    () => flakyBridge.issueScopedHandle({ mandate: retryMandate, publicKey, amountCents: 800, merchantOrigin: 'https://shop.example', nowMs: nowMs + 100 }),
    /Upstream 503/
  );
  assert.equal(flakyBridge.ledger.getSpentCents(nowMs + 100), 0);
  assert.equal(flakyBridge.nullifiers.has(retryMandate.payload.mandateId), false);
  const retried = await flakyBridge.issueScopedHandle({ mandate: retryMandate, publicKey, amountCents: 800, merchantOrigin: 'https://shop.example', nowMs: nowMs + 200 });
  assert.equal(retried.remainingDailyCents, 200);

  // 5. Top-frame merchantOrigin phishing protection wipes vault and rejects injection
  const phishingPage = {
    url: () => 'https://evil-phish.example/pay',
    frames: () => [{ url: () => 'https://js.stripe.com/v3/inner.html', $: async () => ({ fill: async () => {} }) }],
  };
  await assert.rejects(
    () => flakyBridge.injectCardIntoCheckout({ page: phishingPage, cardHandleId: retried.cardHandleId }),
    /Top-frame page origin.*does not match/
  );
  assert.equal(flakyBridge.vault._inspectBufferZeroedForTest(retried.cardHandleId), true);
  flakyBridge.dispose();
});
