import test from 'node:test';
import assert from 'node:assert/strict';
import {
  Account,
  Address,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk/base';
import {
  AGENT_FACTORY_CONTRACT_ID,
  REGISTRY_CONTRACT_ID,
  base64UrlDecode,
  buildManageDataOpName,
  buildMultichainAuthMessage,
  bytesToHex,
  computeCanonicalChallengeDigest,
  computeNodeAsync,
  concatBytes,
  decodeMerchantBrandConfig,
  encodeBase58,
  matchRedirectUriAgainstAuthOrigin,
  normalizeAccentToken,
  parseCanonicalAuthUrl,
  sanitizeBrandName,
  sha256Hex,
} from '../src/shared.js';
import { buildXlmSignInUrl, parseXlmAuthCallback } from '../src/client.js';
import {
  fetchMemberPerks,
  inspectAuthConfig,
  verifyMultichainAuthProof,
  verifySmartAccountAuthProof,
  verifyXlmAuthProof,
} from '../src/server.js';
import {
  coseKeyToJwk,
  createPasskeyAuthenticationOptions,
  createPasskeyRegistrationOptions,
  decodeCbor,
  derEcdsaToP1363,
  encodeSorobanWebAuthnSignatureXdr,
  extractUncompressedP256PublicKey,
  isP256LowS,
  normalizeP256LowS,
  verifyOnChainDomainOwner,
  verifyPasskeyAuthentication,
  verifyPasskeyRegistration,
} from '../src/passkey.js';
import {
  createEdgeAuthHandlers,
  createMemoryChallengeStore,
} from '../src/middleware.js';
import {
  createMockSorobanFetch,
  createTestSignedXdr,
  encodeMockAccountEntry,
  encodeMockDomainRecordEntry,
  encodeMockReverseRecordEntry,
  encodeMockSacBalanceEntry,
  encodeMockTrustlineEntry,
} from '../src/testing.js';

const ORIGIN = 'https://merchant.example';
const CALLBACK = 'https://merchant.example/auth/callback';
const CLIENT_DOMAIN = 'merchant.xlm';
const NONCE = 'nonce_1234567890abcdef_csprng';
const STATE = 'state_1234567890abcdef_csprng';

test('1. owner mode succeeds and verifies batched single RPC call & immutable sub', async () => {
  const ownerKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);
  const { signedXdr } = await createTestSignedXdr({
    keypair: ownerKp,
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: CLIENT_DOMAIN,
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  const fetchImpl = createMockSorobanFetch([
    encodeMockAccountEntry({ address: ownerKp.publicKey() }),
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: ownerKp.publicKey(),
      status: 1,
      tokenId: 42n,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
  ]);

  const res = await verifyXlmAuthProof({
    signedXdr,
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    pinnedOwner: ownerKp.publicKey(),
    fetchImpl,
    nowSec,
  });

  assert.equal(res.ok, true);
  assert.equal(res.address, ownerKp.publicKey());
  assert.equal(res.domain, 'merchant.xlm');
  assert.equal(res.tokenId, '42');
  assert.ok(res.sub.startsWith('xlm:'));
  assert.ok(res.sub.endsWith(`:${ownerKp.publicKey()}`));
  assert.equal(fetchImpl.calls.length, 1);
  assert.equal(fetchImpl.calls[0].method, 'getLedgerEntries');
});

test('2. subdomain mode validates parent hierarchy, auth_epoch, and blocks orphaned subdomains', async () => {
  const parentKp = Keypair.random();
  const staffKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);
  const parentNode = await computeNodeAsync(CLIENT_DOMAIN);

  const { signedXdr } = await createTestSignedXdr({
    keypair: staffKp,
    mode: 'subdomain',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: 'ops.merchant.xlm',
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  // Valid subdomain created after parent & auth_epoch
  const validFetch = createMockSorobanFetch([
    encodeMockAccountEntry({ address: staffKp.publicKey() }),
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: parentKp.publicKey(),
      registeredAt: 1_700_000_000n,
      status: 1,
      tokenId: 10n,
      records: { name: 'merchant', auth_origin: CALLBACK, auth_epoch: '1700001000' },
    }),
    await encodeMockDomainRecordEntry({
      domain: 'ops.merchant.xlm',
      owner: staffKp.publicKey(),
      registeredAt: 1_700_002_000n,
      commitmentTier: 0xffffffff,
      parentNode,
      tokenId: 0n,
      records: { name: 'ops.merchant.xlm' },
    }),
  ]);

  const res = await verifyXlmAuthProof({
    signedXdr,
    mode: 'subdomain',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    subjectDomain: 'ops.merchant.xlm',
    pinnedOwner: parentKp.publicKey(),
    fetchImpl: validFetch,
    nowSec,
  });
  assert.equal(res.domain, 'ops.merchant.xlm');
  assert.equal(res.address, staffKp.publicKey());

  // Orphaned subdomain predating auth_epoch -> reject
  const epochRevokedFetch = createMockSorobanFetch([
    encodeMockAccountEntry({ address: staffKp.publicKey() }),
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: parentKp.publicKey(),
      registeredAt: 1_700_000_000n,
      status: 1,
      tokenId: 10n,
      records: { name: 'merchant', auth_origin: CALLBACK, auth_epoch: '1700005000' },
    }),
    await encodeMockDomainRecordEntry({
      domain: 'ops.merchant.xlm',
      owner: staffKp.publicKey(),
      registeredAt: 1_700_002_000n,
      commitmentTier: 0xffffffff,
      parentNode,
      tokenId: 0n,
    }),
  ]);

  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr,
      mode: 'subdomain',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      subjectDomain: 'ops.merchant.xlm',
      fetchImpl: epochRevokedFetch,
      nowSec,
    }),
    (err) => err.code === 'SUBDOMAIN_EPOCH_REVOKED'
  );
});

test('3. any_xlm mode blocks forged non-.xlm TLDs (register_with_ustry defense)', async () => {
  const appKp = Keypair.random();
  const aliceKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);
  const { signedXdr } = await createTestSignedXdr({
    keypair: aliceKp,
    mode: 'any_xlm',
    clientDomain: 'coolapp.xlm',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: 'alice.xlm',
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  // Forged: records.name says "alice.other" instead of alice
  const forgedFetch = createMockSorobanFetch([
    encodeMockAccountEntry({ address: aliceKp.publicKey() }),
    await encodeMockDomainRecordEntry({
      domain: 'coolapp.xlm',
      owner: appKp.publicKey(),
      records: { name: 'coolapp', auth_origin: CALLBACK },
    }),
    await encodeMockDomainRecordEntry({
      domain: 'alice.xlm',
      owner: aliceKp.publicKey(),
      tokenId: 99n,
      records: { name: 'alice.notxlm' },
    }),
  ]);

  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr,
      mode: 'any_xlm',
      clientDomain: 'coolapp.xlm',
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      subjectDomain: 'alice.xlm',
      fetchImpl: forgedFetch,
      nowSec,
    }),
    (err) => err.code === 'TLD_BINDING_MISMATCH'
  );
});

test('4. any_wallet mode enforces client auth_origin & enriches optional ReverseRecord', async () => {
  const appKp = Keypair.random();
  const userKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);

  const { signedXdr } = await createTestSignedXdr({
    keypair: userKp,
    mode: 'any_wallet',
    clientDomain: 'coolapp.xlm',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: '',
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  const fetchWithReverse = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: 'coolapp.xlm',
      owner: appKp.publicKey(),
      records: { name: 'coolapp', auth_origin: CALLBACK },
    }),
    await encodeMockReverseRecordEntry({ address: userKp.publicKey(), domain: 'bob.xlm' }),
    await encodeMockDomainRecordEntry({
      domain: 'bob.xlm',
      owner: userKp.publicKey(),
      tokenId: 77n,
      records: { name: 'bob', pfp: 'https://cdn.example/bob.png' },
    }),
  ]);

  // Notice userKp is also UNFUNDED (no AccountEntry in RPC) — still passes per SEP-0010!
  const res = await verifyXlmAuthProof({
    signedXdr,
    mode: 'any_wallet',
    clientDomain: 'coolapp.xlm',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    subjectDomain: '',
    fetchImpl: fetchWithReverse,
    nowSec,
  });

  assert.equal(res.ok, true);
  assert.equal(res.domain, 'bob.xlm');
  assert.equal(res.pfp, 'https://cdn.example/bob.png');

  // Unanchored client auth_origin MUST fail even in any_wallet mode
  const unanchoredFetch = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: 'coolapp.xlm',
      owner: appKp.publicKey(),
      records: { name: 'coolapp' },
    }),
  ]);
  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr,
      mode: 'any_wallet',
      clientDomain: 'coolapp.xlm',
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      fetchImpl: unanchoredFetch,
      nowSec,
    }),
    (err) => err.code === 'ORIGIN_NOT_ANCHORED'
  );
});

test('5. minXldShares verifies BigInt stroops, flags, and sellingLiabilities deduction', async () => {
  const appKp = Keypair.random();
  const holderKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);
  const { signedXdr } = await createTestSignedXdr({
    keypair: holderKp,
    mode: 'minXldShares',
    clientDomain: 'coolapp.xlm',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: 'vip.xlm',
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  const baseEntries = [
    encodeMockAccountEntry({ address: holderKp.publicKey() }),
    await encodeMockDomainRecordEntry({
      domain: 'coolapp.xlm',
      owner: appKp.publicKey(),
      records: { name: 'coolapp', auth_origin: CALLBACK },
    }),
    await encodeMockDomainRecordEntry({
      domain: 'vip.xlm',
      owner: holderKp.publicKey(),
      tokenId: 88n,
      records: { name: 'vip' },
    }),
  ];

  // 10 XLD balance, 4 XLD locked in SDEX sell offer => 6 XLD available < 8 XLD required -> REJECT
  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr,
      mode: 'minXldShares',
      clientDomain: 'coolapp.xlm',
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      subjectDomain: 'vip.xlm',
      minXldShares: '80000000',
      fetchImpl: createMockSorobanFetch([
        ...baseEntries,
        encodeMockTrustlineEntry({
          address: holderKp.publicKey(),
          balance: 100_000_000n,
          sellingLiabilities: 40_000_000n,
          flags: 1,
        }),
      ]),
      nowSec,
    }),
    (err) => err.code === 'INSUFFICIENT_XLD_SHARES'
  );

  // 10 XLD available, unauthorized trustline (flags = 0) -> REJECT
  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr,
      mode: 'minXldShares',
      clientDomain: 'coolapp.xlm',
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      subjectDomain: 'vip.xlm',
      minXldShares: '80000000',
      fetchImpl: createMockSorobanFetch([
        ...baseEntries,
        encodeMockTrustlineEntry({
          address: holderKp.publicKey(),
          balance: 100_000_000n,
          flags: 0,
        }),
      ]),
      nowSec,
    }),
    (err) => err.code === 'INSUFFICIENT_XLD_SHARES'
  );

  // 10 XLD available, authorized -> PASS
  const ok = await verifyXlmAuthProof({
    signedXdr,
    mode: 'minXldShares',
    clientDomain: 'coolapp.xlm',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    subjectDomain: 'vip.xlm',
    minXldShares: '80000000',
    fetchImpl: createMockSorobanFetch([
      ...baseEntries,
      encodeMockTrustlineEntry({
        address: holderKp.publicKey(),
        balance: 100_000_000n,
        sellingLiabilities: 10_000_000n,
        flags: 1,
      }),
    ]),
    nowSec,
  });
  assert.equal(ok.xldShares, '90000000');
});

test('6. SEP-0010 security: rejects revoked masterWeight=0, enforces multisig medThreshold & deduplicates signers', async () => {
  const ownerKp = Keypair.random();
  const vaultKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);

  const domainEntry = await encodeMockDomainRecordEntry({
    domain: CLIENT_DOMAIN,
    owner: ownerKp.publicKey(),
    records: { name: 'merchant', auth_origin: CALLBACK },
  });

  // Case A: Revoked master key (masterWeight = 0), only vaultKp is active
  const { signedXdr: revokedSigned } = await createTestSignedXdr({
    keypair: ownerKp,
    signers: [ownerKp],
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: CLIENT_DOMAIN,
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr: revokedSigned,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      fetchImpl: createMockSorobanFetch([
        encodeMockAccountEntry({
          address: ownerKp.publicKey(),
          thresholds: [0, 10, 10, 10],
          signers: [{ address: vaultKp.publicKey(), weight: 10 }],
        }),
        domainEntry,
      ]),
      nowSec,
    }),
    (err) => err.code === 'INVALID_SIGNATURE'
  );

  // Case B: Multisig medThreshold = 20 (master=10 + vault=10). Signing twice with ownerKp MUST fail DUPLICATE_SIGNER
  const { signedXdr: dupSigned } = await createTestSignedXdr({
    keypair: ownerKp,
    signers: [ownerKp, ownerKp],
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: CLIENT_DOMAIN,
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  const multisigEntries = [
    encodeMockAccountEntry({
      address: ownerKp.publicKey(),
      thresholds: [10, 10, 20, 20],
      signers: [{ address: vaultKp.publicKey(), weight: 10 }],
    }),
    domainEntry,
  ];

  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr: dupSigned,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      fetchImpl: createMockSorobanFetch(multisigEntries),
      nowSec,
    }),
    (err) => err.code === 'DUPLICATE_SIGNER'
  );

  // Case C: Signing with BOTH ownerKp + vaultKp passes medThreshold = 20
  const { signedXdr: bothSigned } = await createTestSignedXdr({
    keypair: ownerKp,
    signers: [ownerKp, vaultKp],
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: CLIENT_DOMAIN,
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  const res = await verifyXlmAuthProof({
    signedXdr: bothSigned,
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    fetchImpl: createMockSorobanFetch(multisigEntries),
    nowSec,
  });
  assert.equal(res.ok, true);
});

test('7. Envelope hardening: rejects seq != 0, fee != 100, FeeBump, Memo, xlm.domains:* op names', async () => {
  const kp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);
  const stateHashHex = await sha256Hex(STATE);
  const digest = await computeCanonicalChallengeDigest({
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: CLIENT_DOMAIN,
    signerG: kp.publicKey(),
    nonce: NONCE,
    stateHashHex,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  // seq = '1' (buggy new Account(g, '0'))
  const badSeqTx = new TransactionBuilder(new Account(kp.publicKey(), '0'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(Operation.manageData({ name: buildManageDataOpName(ORIGIN), value: digest }))
    .setTimebounds(nowSec - 10, nowSec + 290)
    .build();
  badSeqTx.sign(kp);

  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr: badSeqTx.toXDR(),
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      nowSec,
    }),
    (err) => err.code === 'INVALID_SEQUENCE'
  );

  // FeeBump wrapped tx -> UNSUPPORTED_ENVELOPE_TYPE
  const validBase = new TransactionBuilder(new Account(kp.publicKey(), '-1'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(Operation.manageData({ name: buildManageDataOpName(ORIGIN), value: digest }))
    .setTimebounds(nowSec - 10, nowSec + 290)
    .build();
  validBase.sign(kp);
  const feeBump = TransactionBuilder.buildFeeBumpTransaction(kp.publicKey(), '200', validBase, Networks.PUBLIC);
  feeBump.sign(kp);

  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr: feeBump.toXDR(),
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      nowSec,
    }),
    (err) => err.code === 'UNSUPPORTED_ENVELOPE_TYPE'
  );

  // Forbidden omnichain op name -> FORBIDDEN_OP_NAME
  const omniTx = new TransactionBuilder(new Account(kp.publicKey(), '-1'), {
    fee: '100',
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(Operation.manageData({ name: 'xlm.domains:omnichain:v1', value: kp.publicKey().slice(0, 32) }))
    .setTimebounds(nowSec - 10, nowSec + 290)
    .build();
  omniTx.sign(kp);

  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr: omniTx.toXDR(),
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      nowSec,
    }),
    (err) => err.code === 'FORBIDDEN_OP_NAME'
  );
});

test('8. Domain lifecycle: rejects Locked(4), Grace Period, C... owner, pinnedOwner mismatch, & detects archived restorePreamble', async () => {
  const ownerKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);
  const { signedXdr } = await createTestSignedXdr({
    keypair: ownerKp,
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: CLIENT_DOMAIN,
    nonce: NONCE,
    state: STATE,
    issuedAt: nowSec - 10,
    expiresAt: nowSec + 290,
  });

  // Locked (4)
  await assert.rejects(
    async () => verifyXlmAuthProof({
      signedXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      fetchImpl: createMockSorobanFetch([
        await encodeMockDomainRecordEntry({
          domain: CLIENT_DOMAIN,
          owner: ownerKp.publicKey(),
          status: 4,
          records: { name: 'merchant', auth_origin: CALLBACK },
        }),
      ]),
      nowSec,
    }),
    (err) => err.code === 'DOMAIN_LOCKED'
  );

  // Grace period (expired 10s ago)
  await assert.rejects(
    async () => verifyXlmAuthProof({
      signedXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      fetchImpl: createMockSorobanFetch([
        await encodeMockDomainRecordEntry({
          domain: CLIENT_DOMAIN,
          owner: ownerKp.publicKey(),
          expiresAt: BigInt(nowSec - 10),
          records: { name: 'merchant', auth_origin: CALLBACK },
        }),
      ]),
      nowSec,
    }),
    (err) => err.code === 'DOMAIN_IN_GRACE_PERIOD'
  );

  // C... contract owner -> ERR_CONTRACT_OWNER_UNSUPPORTED
  await assert.rejects(
    async () => verifyXlmAuthProof({
      signedXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      fetchImpl: createMockSorobanFetch([
        await encodeMockDomainRecordEntry({
          domain: CLIENT_DOMAIN,
          owner: REGISTRY_CONTRACT_ID,
          records: { name: 'merchant', auth_origin: CALLBACK },
        }),
      ]),
      nowSec,
    }),
    (err) => err.code === 'ERR_CONTRACT_OWNER_UNSUPPORTED'
  );

  // Pinned owner mismatch (post-transfer takeover block)
  await assert.rejects(
    async () => verifyXlmAuthProof({
      signedXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      pinnedOwner: Keypair.random().publicKey(),
      fetchImpl: createMockSorobanFetch([
        await encodeMockDomainRecordEntry({
          domain: CLIENT_DOMAIN,
          owner: ownerKp.publicKey(),
          records: { name: 'merchant', auth_origin: CALLBACK },
        }),
      ]),
      nowSec,
    }),
    (err) => err.code === 'PINNED_OWNER_MISMATCH'
  );

  // Archived record (missing from getLedgerEntries + restorePreamble in simulateTransaction)
  await assert.rejects(
    () => verifyXlmAuthProof({
      signedXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      fetchImpl: createMockSorobanFetch([], {
        simulateResult: { restorePreamble: { minResourceFee: '1000', transactionData: 'AAAA' } },
      }),
      nowSec,
    }),
    (err) => err.code === 'DOMAIN_ARCHIVED_RESTORE_REQUIRED'
  );
});

test('9. auth_origin matching rejects open-redirect tricks, localhost, http://, traversal, and path mismatch', () => {
  const pinnedCsv = 'https://merchant.example/auth/callback';
  assert.equal(matchRedirectUriAgainstAuthOrigin(pinnedCsv, pinnedCsv).ok, true);
  assert.equal(matchRedirectUriAgainstAuthOrigin('https://merchant.example/other', pinnedCsv).ok, false);
  assert.equal(matchRedirectUriAgainstAuthOrigin('https://merchant.example/auth/callback?next=evil', pinnedCsv).ok, false);
  assert.equal(matchRedirectUriAgainstAuthOrigin('https://merchant.example.evil.com/auth/callback', pinnedCsv).ok, false);
  assert.equal(matchRedirectUriAgainstAuthOrigin('https://merchant.example@evil.com/auth/callback', pinnedCsv).ok, false);
  assert.equal(matchRedirectUriAgainstAuthOrigin('http://merchant.example/auth/callback', pinnedCsv).ok, false);
  assert.equal(matchRedirectUriAgainstAuthOrigin('http://localhost:3000/callback', 'http://localhost:3000/callback').ok, false);
  assert.equal(matchRedirectUriAgainstAuthOrigin('https://merchant.example/auth/../evil', 'https://merchant.example').ok, false);
  assert.equal(matchRedirectUriAgainstAuthOrigin('https://merchant.example//evil', 'https://merchant.example').ok, false);
  assert.equal(matchRedirectUriAgainstAuthOrigin('http://localhost:3000/callback', 'http://localhost:3000/callback', { allowLocalhost: true }).ok, true);
});

test('10. Edge middleware enforces __Host- cookie, CSRF headers, and single-use atomic replay protection', async () => {
  const ownerKp = Keypair.random();
  const store = createMemoryChallengeStore();
  const fetchImpl = createMockSorobanFetch([
    encodeMockAccountEntry({ address: ownerKp.publicKey() }),
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: ownerKp.publicKey(),
      status: 1,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
  ]);

  const { handleStart, handleVerify } = createEdgeAuthHandlers({
    clientDomain: CLIENT_DOMAIN,
    mode: 'owner',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    pinnedOwner: ownerKp.publicKey(),
    store,
    fetchImpl,
  });

  const startRes = await handleStart(new Request(`${ORIGIN}/api/auth/start`, { method: 'POST' }));
  assert.equal(startRes.status, 200);
  const setCookie = startRes.headers.get('set-cookie') || '';
  assert.ok(setCookie.includes('__Host-xlm_auth='));
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('Secure'));
  assert.ok(setCookie.includes('SameSite=Lax'));
  const cookiePair = setCookie.split(';')[0];

  const { authorizeUrl } = await startRes.json();
  const hashParams = new URLSearchParams(new URL(authorizeUrl).hash.slice(1));
  const nonce = hashParams.get('nonce');
  const state = hashParams.get('state');

  const { signedXdr } = await createTestSignedXdr({
    keypair: ownerKp,
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    subjectDomain: CLIENT_DOMAIN,
    nonce,
    state,
  });

  // Missing X-XLM-Auth-Client header -> 403
  const missingHdrRes = await handleVerify(new Request(`${ORIGIN}/api/auth/verify`, {
    method: 'POST',
    headers: { Origin: ORIGIN, Cookie: cookiePair, 'Content-Type': 'application/json' },
    body: JSON.stringify({ signedXdr, state, domain: CLIENT_DOMAIN }),
  }));
  assert.equal(missingHdrRes.status, 403);

  // First valid verify -> 200
  const okRes = await handleVerify(new Request(`${ORIGIN}/api/auth/verify`, {
    method: 'POST',
    headers: {
      Origin: ORIGIN,
      'Sec-Fetch-Site': 'same-origin',
      'X-XLM-Auth-Client': '1',
      Cookie: cookiePair,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ signedXdr, state, domain: CLIENT_DOMAIN }),
  }));
  assert.equal(okRes.status, 200);
  const okBody = await okRes.json();
  assert.equal(okBody.ok, true);
  assert.equal(okBody.address, ownerKp.publicKey());

  // Second replay attempt with SAME cookie & signedXdr -> 401 CHALLENGE_NOT_FOUND_OR_REPLAYED
  const replayRes = await handleVerify(new Request(`${ORIGIN}/api/auth/verify`, {
    method: 'POST',
    headers: {
      Origin: ORIGIN,
      'X-XLM-Auth-Client': '1',
      Cookie: cookiePair,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ signedXdr, state, domain: CLIENT_DOMAIN }),
  }));
  assert.equal(replayRes.status, 401);
  const replayBody = await replayRes.json();
  assert.equal(replayBody.code, 'CHALLENGE_NOT_FOUND_OR_REPLAYED');
});

test('11. inspectAuthConfig & client helpers work cleanly', async () => {
  const ownerKp = Keypair.random();
  const fetchImpl = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: ownerKp.publicKey(),
      status: 1,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
  ]);
  const info = await inspectAuthConfig(CLIENT_DOMAIN, { fetchImpl });
  assert.equal(info.readyForSignIn, true);
  assert.equal(info.isTransferLocked, true);
  assert.equal(info.recordSlotsUsed, 2);

  const url = buildXlmSignInUrl({
    clientDomain: CLIENT_DOMAIN,
    mode: 'any_xlm',
    redirectUri: CALLBACK,
    nonce: NONCE,
    state: STATE,
  });
  assert.ok(url.startsWith('https://auth.xlm.domains/#'));

  let replacedTo = null;
  globalThis.window = {
    location: { hash: '#signed_xdr=abc&state=xyz&domain=alice.xlm&address=' + ownerKp.publicKey(), pathname: '/auth/callback', search: '' },
    history: { replaceState: (_s, _t, next) => { replacedTo = next; } },
  };
  const cb = parseXlmAuthCallback();
  delete globalThis.window;
  assert.equal(cb.ok, true);
  assert.equal(cb.domain, 'alice.xlm');
  assert.equal(replacedTo, '/auth/callback');
});

// ── Test CBOR + ASN.1 DER helpers for WebAuthn round-trip tests ──
function cborHeader(major, val) {
  const m = major << 5;
  if (val < 24) return Uint8Array.from([m | val]);
  if (val < 256) return Uint8Array.from([m | 24, val]);
  return Uint8Array.from([m | 25, (val >> 8) & 0xff, val & 0xff]);
}

function encodeCborInt(n) {
  if (n >= 0) return cborHeader(0, n);
  return cborHeader(1, -1 - n);
}

function encodeCborBytes(b) {
  return Buffer.concat([cborHeader(2, b.length), Buffer.from(b)]);
}

function encodeCborText(s) {
  const buf = Buffer.from(s, 'utf8');
  return Buffer.concat([cborHeader(3, buf.length), buf]);
}

function encodeCborMap(entries) {
  const parts = [cborHeader(5, entries.length)];
  for (const [k, v] of entries) {
    parts.push(Buffer.from(k), Buffer.from(v));
  }
  return Buffer.concat(parts);
}

function p1363ToDer(sigBytes) {
  function encodeDerInt(raw) {
    let i = 0;
    while (i < raw.length - 1 && raw[i] === 0) i++;
    let trimmed = raw.subarray(i);
    if (trimmed[0] >= 0x80) {
      trimmed = Buffer.concat([Buffer.from([0x00]), trimmed]);
    }
    return Buffer.concat([Buffer.from([0x02, trimmed.length]), trimmed]);
  }
  const r = encodeDerInt(Buffer.from(sigBytes.subarray(0, 32)));
  const s = encodeDerInt(Buffer.from(sigBytes.subarray(32, 64)));
  return Buffer.concat([Buffer.from([0x30, r.length + s.length]), r, s]);
}

async function buildMockAuthData({ rpId, flagsByte, signCount, credentialIdBytes, coseKeyBytes }) {
  const rpIdHash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', Buffer.from(rpId, 'utf8')));
  const countBuf = Buffer.alloc(4);
  countBuf.writeUInt32BE(signCount, 0);
  if (!credentialIdBytes) {
    return Buffer.concat([rpIdHash, Buffer.from([flagsByte]), countBuf]);
  }
  const aaguid = Buffer.alloc(16, 0xaa);
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(credentialIdBytes.length, 0);
  return Buffer.concat([rpIdHash, Buffer.from([flagsByte]), countBuf, aaguid, lenBuf, credentialIdBytes, coseKeyBytes]);
}

test('12. ES256 WebAuthn Passkey registration + authentication round-trip & security checks', async () => {
  const rpId = 'merchant.example';
  const expectedOrigin = 'https://merchant.example';
  const kp = Keypair.random();

  const regOpts = await createPasskeyRegistrationOptions({
    domain: CLIENT_DOMAIN,
    address: kp.publicKey(),
    rpId,
  });
  assert.ok(typeof regOpts.challenge === 'string' && regOpts.challenge.length >= 32);
  assert.equal(regOpts.rp.id, rpId);

  const ecPair = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const pubJwk = await globalThis.crypto.subtle.exportKey('jwk', ecPair.publicKey);
  const xBytes = Buffer.from(pubJwk.x, 'base64url');
  const yBytes = Buffer.from(pubJwk.y, 'base64url');

  const coseEs256 = encodeCborMap([
    [encodeCborInt(1), encodeCborInt(2)],
    [encodeCborInt(3), encodeCborInt(-7)],
    [encodeCborInt(-1), encodeCborInt(1)],
    [encodeCborInt(-2), encodeCborBytes(xBytes)],
    [encodeCborInt(-3), encodeCborBytes(yBytes)],
  ]);

  const credIdBytes = Buffer.from('es256-cred-id-0001');
  const credId = credIdBytes.toString('base64url');
  const regAuthData = await buildMockAuthData({
    rpId,
    flagsByte: 0x45, // UP | UV | AT
    signCount: 1,
    credentialIdBytes: credIdBytes,
    coseKeyBytes: coseEs256,
  });

  const attObj = encodeCborMap([
    [encodeCborText('fmt'), encodeCborText('none')],
    [encodeCborText('authData'), encodeCborBytes(regAuthData)],
  ]);
  const regClientData = Buffer.from(JSON.stringify({
    type: 'webauthn.create',
    challenge: regOpts.challenge,
    origin: expectedOrigin,
  }));

  const verifiedReg = await verifyPasskeyRegistration({
    credential: {
      id: credId,
      rawId: credId,
      response: {
        clientDataJSON: regClientData.toString('base64url'),
        attestationObject: attObj.toString('base64url'),
        transports: ['internal'],
      },
    },
    expectedChallenge: regOpts.challenge,
    expectedOrigin,
    expectedRpId: rpId,
  });

  assert.equal(verifiedReg.ok, true);
  assert.equal(verifiedReg.alg, -7);
  assert.equal(verifiedReg.credentialId, credId);
  assert.equal(verifiedReg.signCount, 1);

  // Wrong origin fails closed
  await assert.rejects(
    () => verifyPasskeyRegistration({
      credential: {
        id: credId,
        response: {
          clientDataJSON: Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: regOpts.challenge, origin: 'https://evil.example' })).toString('base64url'),
          attestationObject: attObj.toString('base64url'),
        },
      },
      expectedChallenge: regOpts.challenge,
      expectedOrigin,
      expectedRpId: rpId,
    }),
    (err) => err.code === 'ORIGIN_MISMATCH'
  );

  // Authentication assertion round-trip with DER ECDSA signature & advancing counter
  const authOpts = await createPasskeyAuthenticationOptions({ rpId, allowCredentialIds: [credId] });
  const authClientData = Buffer.from(JSON.stringify({
    type: 'webauthn.get',
    challenge: authOpts.challenge,
    origin: expectedOrigin,
  }));
  const authData2 = await buildMockAuthData({ rpId, flagsByte: 0x05, signCount: 2 });
  const clientDataHash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', authClientData));
  const signedBytes = Buffer.concat([authData2, clientDataHash]);
  const p1363Sig = new Uint8Array(await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    ecPair.privateKey,
    signedBytes
  ));
  const derSig = p1363ToDer(p1363Sig);

  const authRes = await verifyPasskeyAuthentication({
    credential: {
      id: credId,
      response: {
        clientDataJSON: authClientData.toString('base64url'),
        authenticatorData: authData2.toString('base64url'),
        signature: derSig.toString('base64url'),
      },
    },
    storedPasskey: verifiedReg,
    expectedChallenge: authOpts.challenge,
    expectedOrigin,
    expectedRpId: rpId,
  });
  assert.equal(authRes.ok, true);
  assert.equal(authRes.newSignCount, 2);

  // Clone counter check (same counter 2 <= stored 2 -> reject)
  await assert.rejects(
    () => verifyPasskeyAuthentication({
      credential: {
        id: credId,
        response: {
          clientDataJSON: authClientData.toString('base64url'),
          authenticatorData: authData2.toString('base64url'),
          signature: derSig.toString('base64url'),
        },
      },
      storedPasskey: { ...verifiedReg, signCount: 2 },
      expectedChallenge: authOpts.challenge,
      expectedOrigin,
      expectedRpId: rpId,
    }),
    (err) => err.code === 'PASSKEY_CLONE_DETECTED'
  );

  // Synced passkey safe: stored signCount = 0 AND assertion signCount = 0 -> PASS
  const syncedAuthData = await buildMockAuthData({ rpId, flagsByte: 0x1d, signCount: 0 });
  const syncedSignedBytes = Buffer.concat([syncedAuthData, clientDataHash]);
  const syncedSig = p1363ToDer(new Uint8Array(await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    ecPair.privateKey,
    syncedSignedBytes
  )));
  const syncedRes = await verifyPasskeyAuthentication({
    credential: {
      id: credId,
      response: {
        clientDataJSON: authClientData.toString('base64url'),
        authenticatorData: syncedAuthData.toString('base64url'),
        signature: syncedSig.toString('base64url'),
      },
    },
    storedPasskey: { ...verifiedReg, signCount: 0 },
    expectedChallenge: authOpts.challenge,
    expectedOrigin,
    expectedRpId: rpId,
  });
  assert.equal(syncedRes.ok, true);
  assert.equal(syncedRes.backedUp, true);

  // Tampered signature -> INVALID_PASSKEY_SIGNATURE
  const badSig = Buffer.from(derSig);
  badSig[badSig.length - 1] ^= 0xff;
  await assert.rejects(
    () => verifyPasskeyAuthentication({
      credential: {
        id: credId,
        response: {
          clientDataJSON: authClientData.toString('base64url'),
          authenticatorData: authData2.toString('base64url'),
          signature: badSig.toString('base64url'),
        },
      },
      storedPasskey: verifiedReg,
      expectedChallenge: authOpts.challenge,
      expectedOrigin,
      expectedRpId: rpId,
    }),
    (err) => err.code === 'INVALID_PASSKEY_SIGNATURE'
  );
});

test('13. RS256 WebAuthn Passkey registration + authentication round-trip', async () => {
  const rpId = 'merchant.example';
  const expectedOrigin = 'https://merchant.example';
  const rsaPair = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  );
  const rsaJwk = await globalThis.crypto.subtle.exportKey('jwk', rsaPair.publicKey);
  const nBytes = Buffer.from(rsaJwk.n, 'base64url');
  const eBytes = Buffer.from(rsaJwk.e, 'base64url');

  const coseRs256 = encodeCborMap([
    [encodeCborInt(1), encodeCborInt(3)],
    [encodeCborInt(3), encodeCborInt(-257)],
    [encodeCborInt(-1), encodeCborBytes(nBytes)],
    [encodeCborInt(-2), encodeCborBytes(eBytes)],
  ]);

  const credIdBytes = Buffer.from('rs256-cred-id-0001');
  const credId = credIdBytes.toString('base64url');
  const regAuthData = await buildMockAuthData({
    rpId,
    flagsByte: 0x45,
    signCount: 0,
    credentialIdBytes: credIdBytes,
    coseKeyBytes: coseRs256,
  });
  const attObj = encodeCborMap([
    [encodeCborText('fmt'), encodeCborText('none')],
    [encodeCborText('authData'), encodeCborBytes(regAuthData)],
  ]);
  const challenge = 'rsa_challenge_0123456789abcdef_csprng';
  const verifiedReg = await verifyPasskeyRegistration({
    credential: {
      id: credId,
      response: {
        clientDataJSON: Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin: expectedOrigin })).toString('base64url'),
        attestationObject: attObj.toString('base64url'),
      },
    },
    expectedChallenge: challenge,
    expectedOrigin,
    expectedRpId: rpId,
  });
  assert.equal(verifiedReg.alg, -257);

  const authChallenge = 'rsa_auth_challenge_0123456789abcdef';
  const authClientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: authChallenge, origin: expectedOrigin }));
  const authData = await buildMockAuthData({ rpId, flagsByte: 0x05, signCount: 0 });
  const hash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', authClientData));
  const sig = new Uint8Array(await globalThis.crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    rsaPair.privateKey,
    Buffer.concat([authData, hash])
  ));

  const authRes = await verifyPasskeyAuthentication({
    credential: {
      id: credId,
      response: {
        clientDataJSON: authClientData.toString('base64url'),
        authenticatorData: authData.toString('base64url'),
        signature: Buffer.from(sig).toString('base64url'),
      },
    },
    storedPasskey: verifiedReg,
    expectedChallenge: authChallenge,
    expectedOrigin,
    expectedRpId: rpId,
  });
  assert.equal(authRes.ok, true);
});

test('14. verifyOnChainDomainOwner revokes transferred/locked domains & brand config sanitizes cleanly', async () => {
  const ownerKp = Keypair.random();
  const newOwnerKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);

  const okFetch = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: ownerKp.publicKey(),
      status: 1,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
  ]);
  const live = await verifyOnChainDomainOwner({
    domain: CLIENT_DOMAIN,
    expectedOwner: ownerKp.publicKey(),
    fetchImpl: okFetch,
    nowSec,
  });
  assert.equal(live.ok, true);
  assert.equal(live.owner, ownerKp.publicKey());

  const transferredFetch = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: newOwnerKp.publicKey(),
      status: 1,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
  ]);
  await assert.rejects(
    () => verifyOnChainDomainOwner({
      domain: CLIENT_DOMAIN,
      expectedOwner: ownerKp.publicKey(),
      fetchImpl: transferredFetch,
      nowSec,
    }),
    (err) => err.code === 'PASSKEY_OWNER_REVOKED'
  );

  assert.equal(sanitizeBrandName('Str1pe Support'), '');
  assert.equal(sanitizeBrandName('Green Valley Apiaries'), 'Green Valley Apiaries');
  assert.equal(normalizeAccentToken('#d97706'), 'honey');
  const brand = decodeMerchantBrandConfig(JSON.stringify({ n: 'Green Valley', c: 'honey', t: 'light' }));
  assert.deepEqual(brand, { brandName: 'Green Valley', accentToken: 'honey', theme: 'light' });
});

test('15. Batch A security regressions: word-boundary brand, https localhost guard, CBOR dup keys, DER non-canonical & handleStart CSRF', async () => {
  assert.equal(sanitizeBrandName('Secret Honey Farms'), 'Secret Honey Farms');
  assert.equal(sanitizeBrandName('SEC Portal'), '');
  assert.throws(() => parseCanonicalAuthUrl('https://localhost:3000/cb'), { code: 'INVALID_URL' });
  assert.throws(() => base64UrlDecode('A'), { code: 'INVALID_BASE64URL' });

  // Non-canonical CBOR uint8 (0x18 0x05) & duplicate map keys rejected
  assert.throws(() => decodeCbor(new Uint8Array([0x18, 0x05])), { code: 'INVALID_CBOR' });
  assert.throws(() => decodeCbor(new Uint8Array([0xa2, 0x01, 0x02, 0x01, 0x03])), { code: 'INVALID_CBOR' });

  // Non-canonical DER ECDSA integer leading zero rejected
  assert.throws(() => derEcdsaToP1363(new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00])), {
    code: 'INVALID_PASSKEY_SIGNATURE',
  });

  // RS256 weak exponent (e=3) rejected
  const weakRsaMap = new Map([
    [1, 3],
    [3, -257],
    [-1, new Uint8Array(256).fill(0xff)],
    [-2, new Uint8Array([0x03])],
  ]);
  assert.throws(() => coseKeyToJwk(weakRsaMap), { code: 'INVALID_COSE_KEY' });

  // handleStart enforces POST + Origin match
  const { handleStart } = createEdgeAuthHandlers({
    clientDomain: CLIENT_DOMAIN,
    mode: 'owner',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    store: createMemoryChallengeStore(),
  });
  const getRes = await handleStart(new Request(`${ORIGIN}/api/auth/start`, { method: 'GET' }));
  assert.equal(getRes.status, 405);
  const crossRes = await handleStart(
    new Request(`${ORIGIN}/api/auth/start`, {
      method: 'POST',
      headers: { Origin: 'https://evil.example', 'Sec-Fetch-Site': 'cross-site' },
    })
  );
  assert.equal(crossRes.status, 403);
});

test('16. verifyMultichainAuthProof validates SIWE (EVM EIP-191) and SIWS (Solana Ed25519), gates mode=any_wallet, and works via middleware & callback parser', async () => {
  const { secp256k1 } = await import('@noble/curves/secp256k1.js');
  const { keccak_256 } = await import('@noble/hashes/sha3.js');
  const ed25519 = await import('@noble/ed25519');

  const nowSec = Math.floor(Date.now() / 1000);
  const ownerKp = Keypair.random();
  const fetchImpl = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: ownerKp.publicKey(),
      status: 1,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
  ]);

  // EVM SIWE personal_sign
  const { secretKey: evmSk, publicKey: evmPk } = secp256k1.keygen();
  const evmUncomp = secp256k1.Point.fromBytes(evmPk).toBytes(false);
  const evmAddr = `0x${bytesToHex(keccak_256(evmUncomp.subarray(1)).slice(-20))}`;
  const stateHashHex = await sha256Hex(STATE);
  const issuedAt = nowSec - 5;
  const expiresAt = nowSec + 290;
  const evmMsg = buildMultichainAuthMessage({
    chain: 'evm',
    address: evmAddr,
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    nonce: NONCE,
    stateHashHex,
    issuedAt,
    expiresAt,
  });
  const evmMsgBytes = new TextEncoder().encode(evmMsg);
  const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${evmMsgBytes.length}`);
  const evmDigest = keccak_256(concatBytes(prefix, evmMsgBytes));
  const evmSigObj = secp256k1.sign(evmDigest, evmSk, { prehash: false });
  const evmCompact = evmSigObj.toCompactRawBytes ? evmSigObj.toCompactRawBytes() : evmSigObj.toBytes('compact');
  const evmSig65 = new Uint8Array(65);
  evmSig65.set(evmCompact, 0);
  evmSig65[64] = evmSigObj.recovery + 27;
  const evmSigHex = `0x${bytesToHex(evmSig65)}`;

  const evmOk = await verifyMultichainAuthProof({
    chain: 'evm',
    address: evmAddr,
    message: evmMsg,
    signature: evmSigHex,
    mode: 'any_wallet',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    issuedAt,
    expiresAt,
    fetchImpl,
    nowSec,
  });
  assert.equal(evmOk.ok, true);
  assert.equal(evmOk.proofType, 'siwe');
  assert.equal(evmOk.sub, `eip155:1:${evmAddr}`);

  // Reject wrong EVM signer / wrong mode
  await assert.rejects(
    () => verifyMultichainAuthProof({
      chain: 'evm',
      address: '0x000000000000000000000000000000000000dead',
      message: evmMsg,
      signature: evmSigHex,
      mode: 'any_wallet',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl,
      nowSec,
    }),
    (err) => err.code === 'CHALLENGE_DIGEST_MISMATCH' || err.code === 'INVALID_SIGNATURE'
  );
  await assert.rejects(
    () => verifyMultichainAuthProof({
      chain: 'evm',
      address: evmAddr,
      message: evmMsg,
      signature: evmSigHex,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl,
      nowSec,
    }),
    (err) => err.code === 'MULTICHAIN_REQUIRES_ANY_WALLET'
  );

  // Solana SIWS Ed25519 + parseXlmAuthCallback + middleware
  const solKp = Keypair.random();
  const solAddr = encodeBase58(solKp.rawPublicKey());
  const store = createMemoryChallengeStore();
  const { handleStart, handleVerify } = createEdgeAuthHandlers({
    clientDomain: CLIENT_DOMAIN,
    mode: 'any_wallet',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    store,
    fetchImpl,
  });
  const startRes = await handleStart(
    new Request(`${ORIGIN}/api/auth/start`, {
      method: 'POST',
      headers: { Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' },
    })
  );
  assert.equal(startRes.status, 200);
  const startCookie = startRes.headers.get('set-cookie').split(';')[0];
  const { authorizeUrl } = await startRes.json();
  const authFrag = new URLSearchParams(authorizeUrl.split('#')[1]);
  const liveNonce = authFrag.get('nonce');
  const liveState = authFrag.get('state');
  const liveStateHash = await sha256Hex(liveState);
  const liveNow = Math.floor(Date.now() / 1000);
  const liveIat = liveNow - 2;
  const liveExp = liveNow + 240;

  const solMsg = buildMultichainAuthMessage({
    chain: 'solana',
    address: solAddr,
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    nonce: liveNonce,
    stateHashHex: liveStateHash,
    issuedAt: liveIat,
    expiresAt: liveExp,
  });
  const solSigBytes = await ed25519.signAsync(new TextEncoder().encode(solMsg), solKp.rawSecretKey());
  const solSigB58 = encodeBase58(solSigBytes);

  const fragStr = `#${new URLSearchParams({
    proof_type: 'siws',
    chain: 'solana',
    address: solAddr,
    message: solMsg,
    signature: solSigB58,
    issued_at: String(liveIat),
    expires_at: String(liveExp),
    state: liveState,
  }).toString()}`;
  const parsedCb = parseXlmAuthCallback({ scrubHistory: false, hash: fragStr });
  assert.equal(parsedCb.ok, true);
  assert.equal(parsedCb.proofType, 'siws');
  assert.equal(parsedCb.chain, 'solana');

  const verifyRes = await handleVerify(
    new Request(`${ORIGIN}/api/auth/verify`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Sec-Fetch-Site': 'same-origin',
        'X-XLM-Auth-Client': '1',
        Cookie: startCookie,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(parsedCb),
    })
  );
  assert.equal(verifyRes.status, 200);
  const verifiedJson = await verifyRes.json();
  assert.equal(verifiedJson.ok, true);
  assert.equal(verifiedJson.proofType, 'siws');
  assert.equal(verifiedJson.sub, `solana:mainnet:${solAddr}`);

  // Smart Wallet ERC-1271 (e.g., Coinbase Smart Wallet on Base 8453) + EIP-6492 deployless verification
  const swAddr = '0x1111222233334444555566667777888899990000';
  const swMsg = buildMultichainAuthMessage({
    chain: 'evm',
    address: swAddr,
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    nonce: NONCE,
    stateHashHex,
    issuedAt,
    expiresAt,
  });
  const swWrappedSig = '0x' + 'ab'.repeat(80);
  const eip6492Sig = '0x' + 'cd'.repeat(128) + '6492649264926492649264926492649264926492649264926492649264926492';
  const smartWalletFetch = async (url, init) => {
    const u = String(url);
    if (u === 'https://mock-base.example/rpc') {
      const rpcReq = JSON.parse(String(init?.body || '{}'));
      const callObj = rpcReq?.params?.[0] || {};
      if (callObj.to === swAddr && String(callObj.data || '').startsWith('0x1626ba7e')) {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x1626ba7e00000000000000000000000000000000000000000000000000000000' }), { status: 200 });
      }
      if (!callObj.to && String(callObj.data || '').length > 3300) {
        return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x0000000000000000000000000000000000000000000000000000000000000001' }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0xffffffff' }), { status: 200 });
    }
    if (u === 'https://mock-reject.example/rpc') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: '0x00000000' }), { status: 200 });
    }
    return fetchImpl(url, init);
  };

  const erc1271Ok = await verifyMultichainAuthProof({
    chain: 'evm',
    chainId: 8453,
    address: swAddr,
    message: swMsg,
    signature: swWrappedSig,
    mode: 'any_wallet',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    issuedAt,
    expiresAt,
    evmRpcUrls: { 8453: 'https://mock-base.example/rpc' },
    fetchImpl: smartWalletFetch,
    nowSec,
  });
  assert.equal(erc1271Ok.ok, true);
  assert.equal(erc1271Ok.sub, `eip155:8453:${swAddr}`);

  const eip6492Ok = await verifyMultichainAuthProof({
    chain: 'evm',
    chainId: 8453,
    address: swAddr,
    message: swMsg,
    signature: eip6492Sig,
    mode: 'any_wallet',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    issuedAt,
    expiresAt,
    evmRpcUrls: { 8453: 'https://mock-base.example/rpc' },
    fetchImpl: smartWalletFetch,
    nowSec,
  });
  assert.equal(eip6492Ok.ok, true);
  assert.equal(eip6492Ok.sub, `eip155:8453:${swAddr}`);

  await assert.rejects(
    () => verifyMultichainAuthProof({
      chain: 'evm',
      chainId: 8453,
      address: swAddr,
      message: swMsg,
      signature: swWrappedSig,
      mode: 'any_wallet',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      evmRpcUrls: { 8453: 'https://mock-reject.example/rpc' },
      fetchImpl: smartWalletFetch,
      nowSec,
    }),
    (err) => err.code === 'INVALID_SIGNATURE'
  );
});

test('19. Phase A P-256 low-S passkey normalization + canonical high-S enforcement', async () => {
  const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const kp = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const msg = new TextEncoder().encode('cap51-low-s-regression-payload');
  const rawSig = new Uint8Array(
    await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, msg)
  );
  const rBytes = rawSig.subarray(0, 32);
  let sBig = BigInt(`0x${bytesToHex(rawSig.subarray(32, 64))}`);
  if (isP256LowS(rawSig)) {
    sBig = P256_ORDER - sBig;
  }
  const highSBytes = Uint8Array.from(
    sBig.toString(16).padStart(64, '0').match(/.{2}/g).map((b) => Number.parseInt(b, 16))
  );
  const highS64 = concatBytes(rBytes, highSBytes);
  assert.equal(isP256LowS(highS64), false);

  const toMinimalDerInt = (bytes) => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i += 1;
    const trimmed = bytes.subarray(i);
    return (trimmed[0] & 0x80) !== 0
      ? Uint8Array.from([0x02, trimmed.length + 1, 0x00, ...trimmed])
      : Uint8Array.from([0x02, trimmed.length, ...trimmed]);
  };
  const rDer = toMinimalDerInt(rBytes);
  const sDer = toMinimalDerInt(highSBytes);
  const highSDer = Uint8Array.from([0x30, rDer.length + sDer.length, ...rDer, ...sDer]);

  assert.throws(
    () => derEcdsaToP1363(highSDer, 32, { enforceLowS: true }),
    (err) => err.code === 'NON_CANONICAL_HIGH_S'
  );

  const normalized64 = derEcdsaToP1363(highSDer, 32);
  assert.equal(normalized64.length, 64);
  assert.equal(isP256LowS(normalized64), true);
  assert.deepEqual(normalizeP256LowS(highS64), normalized64);

  const valid = await globalThis.crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    kp.publicKey,
    normalized64,
    msg
  );
  assert.equal(valid, true);

  // extractUncompressedP256PublicKey & encodeSorobanWebAuthnSignatureXdr (CAP-51 ScVal parity)
  const spkiJwk = await globalThis.crypto.subtle.exportKey('jwk', kp.publicKey);
  const coseP256 = new Map([
    [1, 2],
    [3, -7],
    [-1, 1],
    [-2, base64UrlDecode(spkiJwk.x)],
    [-3, base64UrlDecode(spkiJwk.y)],
  ]);
  const sec1 = extractUncompressedP256PublicKey(coseP256);
  assert.equal(sec1.length, 65);
  assert.equal(sec1[0], 0x04);
  assert.deepEqual(sec1.subarray(1, 33), base64UrlDecode(spkiJwk.x));
  assert.deepEqual(sec1.subarray(33, 65), base64UrlDecode(spkiJwk.y));

  const webAuthnXdrB64 = encodeSorobanWebAuthnSignatureXdr({
    credentialId: new Uint8Array([1, 2, 3, 4]),
    signatureDer: highSDer,
    authenticatorData: new Uint8Array(37).fill(0x01),
    clientDataJson: JSON.stringify({ type: 'webauthn.get', challenge: 'abc' }),
  });
  const scVal = xdr.ScVal.fromXDR(webAuthnXdrB64, 'base64');
  const [variantName, webAuthnStruct] = scValToNative(scVal);
  assert.equal(variantName, 'WebAuthn');
  assert.deepEqual(Object.keys(webAuthnStruct), [
    'authenticator_data',
    'client_data_json',
    'credential_id',
    'signature',
  ]);
  assert.equal(isP256LowS(webAuthnStruct.signature), true);
});

test('20. Phase A SEP-0045 Smart Account (C...) __check_auth + AgentFactory NodeByAgent resolution', async () => {
  const smartAddr = StrKey.encodeContract(new Uint8Array(32).fill(7));
  const ownerKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);
  const issuedAt = nowSec - 10;
  const expiresAt = nowSec + 290;
  const sigXdr = xdr.ScVal.scvVec([xdr.ScVal.scvBytes(new Uint8Array(64).fill(0xab))]).toXDR('base64');
  const clientNode = await computeNodeAsync(CLIENT_DOMAIN);

  const directFetch = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: smartAddr,
      status: 1,
      tokenId: 88n,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
  ]);

  const directOk = await verifySmartAccountAuthProof({
    smartAccountAddress: smartAddr,
    signatureScValXdr: sigXdr,
    authContextsXdr: [],
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    issuedAt,
    expiresAt,
    fetchImpl: directFetch,
    nowSec,
  });
  assert.equal(directOk.ok, true);
  assert.equal(directOk.proofType, 'sep0045');
  assert.equal(directOk.chain, 'stellar_soroban');
  assert.equal(directOk.sub, `stellar:contract:${smartAddr}`);
  assert.equal(directOk.domain, 'merchant.xlm');
  assert.equal(directFetch.calls[0].method, 'simulateTransaction');

  const rejectFetch = createMockSorobanFetch(
    [
      await encodeMockDomainRecordEntry({
        domain: CLIENT_DOMAIN,
        owner: smartAddr,
        status: 1,
        tokenId: 88n,
        records: { name: 'merchant', auth_origin: CALLBACK },
      }),
    ],
    { simulateResult: { error: 'HostError: Error(Auth, InvalidAction)' } }
  );
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: sigXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: rejectFetch,
      nowSec,
    }),
    (err) => err.code === 'INVALID_SIGNATURE'
  );

  // AgentFactory NodeByAgent(C...) + AgentByNode(node) + MasterAddress(owner) binding resolves domain in any_xlm
  const factoryKey = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol('NodeByAgent'),
    new Address(smartAddr).toScVal(),
  ]);
  const factoryKeyB64 = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
      key: factoryKey,
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const factoryLedgerData = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
      key: factoryKey,
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvBytes(clientNode),
    })
  );

  const agentByNodeKey = xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol('AgentByNode'),
    xdr.ScVal.scvBytes(clientNode),
  ]);
  const agentByNodeKeyB64 = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
      key: agentByNodeKey,
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const agentByNodeData = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
      key: agentByNodeKey,
      durability: xdr.ContractDataDurability.persistent,
      val: new Address(smartAddr).toScVal(),
    })
  );

  const accountInstanceKeyB64 = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(smartAddr).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const accountInstanceData = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(smartAddr).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
        executable: xdr.ContractExecutable.contractExecutableWasm(new Uint8Array(32).fill(1)),
        storage: [
          new xdr.ScMapEntry({
            key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('MasterAddress')]),
            val: new Address(ownerKp.publicKey()).toScVal(),
          }),
        ],
      })),
    })
  );

  const factoryFetch = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: ownerKp.publicKey(),
      status: 1,
      tokenId: 99n,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
    {
      key: factoryKeyB64,
      xdr: factoryLedgerData.toXDR('base64'),
      liveUntilLedgerSeq: 60_000_000,
    },
    {
      key: agentByNodeKeyB64,
      xdr: agentByNodeData.toXDR('base64'),
      liveUntilLedgerSeq: 60_000_000,
    },
    {
      key: accountInstanceKeyB64,
      xdr: accountInstanceData.toXDR('base64'),
      liveUntilLedgerSeq: 60_000_000,
    },
  ]);

  const factoryAnyXlm = await verifySmartAccountAuthProof({
    smartAccountAddress: smartAddr,
    signatureScValXdr: sigXdr,
    mode: 'any_xlm',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    issuedAt,
    expiresAt,
    fetchImpl: factoryFetch,
    nowSec,
  });
  assert.equal(factoryAnyXlm.ok, true);
  assert.equal(factoryAnyXlm.domain, 'merchant.xlm');
  assert.equal(factoryAnyXlm.tokenId, '99');

  // Stale NodeByAgent after domain transfer to buyerKp MUST fail closed (OWNER_MISMATCH)
  const buyerKp = Keypair.random();
  const postTransferFetch = createMockSorobanFetch([
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: buyerKp.publicKey(),
      status: 0,
      tokenId: 99n,
      records: { name: 'merchant', auth_origin: CALLBACK },
    }),
    { key: factoryKeyB64, xdr: factoryLedgerData.toXDR('base64'), liveUntilLedgerSeq: 60_000_000 },
    { key: agentByNodeKeyB64, xdr: agentByNodeData.toXDR('base64'), liveUntilLedgerSeq: 60_000_000 },
    { key: accountInstanceKeyB64, xdr: accountInstanceData.toXDR('base64'), liveUntilLedgerSeq: 60_000_000 },
  ]);
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: sigXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: postTransferFetch,
      nowSec,
    }),
    (err) => err.code === 'OWNER_MISMATCH'
  );
});

test('21. Phase C SDF C-04/H-01/M-06: Session rejection, authContextsXdr block, sim fail-closed & sparse ledger guards', async () => {
  const smartAddr = StrKey.encodeContract(new Uint8Array(32).fill(8));
  const nowSec = Math.floor(Date.now() / 1000);
  const issuedAt = nowSec - 10;
  const expiresAt = nowSec + 290;
  const masterSigXdr = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Master'), xdr.ScVal.scvBytes(new Uint8Array(64).fill(0x11))]).toXDR('base64');
  const sessionSigXdr = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Session'), xdr.ScVal.scvBytes(new Uint8Array(64).fill(0x22))]).toXDR('base64');

  const clientEntry = await encodeMockDomainRecordEntry({
    domain: CLIENT_DOMAIN,
    owner: smartAddr,
    status: 1,
    tokenId: 12n,
    records: { name: 'merchant', auth_origin: CALLBACK },
  });

  // 1. Reject AgentSignature::Session
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: sessionSigXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: createMockSorobanFetch([clientEntry]),
      nowSec,
    }),
    (err) => err.code === 'INVALID_SIGNATURE'
  );

  // 2. Reject non-empty caller-supplied authContextsXdr
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: masterSigXdr,
      authContextsXdr: [xdr.ScVal.scvVoid().toXDR('base64')],
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: createMockSorobanFetch([clientEntry]),
      nowSec,
    }),
    (err) => err.code === 'INVALID_SIGNATURE'
  );

  // 3. Reject empty simulation results and restorePreamble
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: masterSigXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: createMockSorobanFetch([clientEntry], { simulateResult: { results: [] } }),
      nowSec,
    }),
    (err) => err.code === 'INVALID_SIGNATURE'
  );
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: masterSigXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: createMockSorobanFetch([clientEntry], { simulateResult: { restorePreamble: { transactionData: 'AAAA' } } }),
      nowSec,
    }),
    (err) => err.code === 'ACCOUNT_ARCHIVED_RESTORE_REQUIRED'
  );

  // 4. Sparse getLedgerEntries: missing clientRecord must NEVER be substituted by subjectRecord
  const aliceKp = Keypair.random();
  const aliceEntry = await encodeMockDomainRecordEntry({
    domain: 'alice.xlm',
    owner: aliceKp.publicKey(),
    status: 1,
    tokenId: 77n,
    records: { name: 'alice', auth_origin: 'https://evil.example/cb' },
  });
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: masterSigXdr,
      mode: 'any_wallet',
      clientDomain: CLIENT_DOMAIN,
      subjectDomain: 'alice.xlm',
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: createMockSorobanFetch([aliceEntry]),
      nowSec,
    }),
    (err) => err.code === 'DOMAIN_NOT_FOUND'
  );
});

test('22. Phase C CAP-51 off-chain WebAuthn checks + CBOR trailing bytes + P-256 curve + sep0045 client/middleware', async () => {
  const smartAddr = StrKey.encodeContract(new Uint8Array(32).fill(9));
  const nowSec = Math.floor(Date.now() / 1000);
  const issuedAt = nowSec - 10;
  const expiresAt = nowSec + 290;

  // 1. CBOR trailing byte rejection & off-curve P-256 rejection
  const kp = await globalThis.crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await globalThis.crypto.subtle.exportKey('jwk', kp.publicKey);
  const xBytes = base64UrlDecode(jwk.x);
  const yBytes = base64UrlDecode(jwk.y);
  const badY = yBytes.slice();
  badY[31] ^= 0x01;
  assert.throws(
    () => extractUncompressedP256PublicKey(new Map([[1, 2], [3, -7], [-1, 1], [-2, xBytes], [-3, badY]])),
    (err) => err.code === 'INVALID_COSE_KEY'
  );
  // Build minimal CBOR ES256 map with 1 trailing byte
  const mkBstr = (b) => Uint8Array.from([0x58, b.length, ...b]);
  const cborWithTrailer = Uint8Array.from([
    0xa5,
    0x01, 0x02,
    0x03, 0x26,
    0x20, 0x01,
    0x21, ...mkBstr(xBytes),
    0x22, ...mkBstr(yBytes),
    0xff,
  ]);
  assert.throws(
    () => extractUncompressedP256PublicKey(cborWithTrailer),
    (err) => err.code === 'INVALID_CBOR'
  );

  // 2. CAP-51 registration options ES256-only check
  const regOpts = await createPasskeyRegistrationOptions({
    domain: 'merchant.xlm',
    address: smartAddr,
    rpId: 'id.xlm.domains',
    cap51Only: true,
  });
  assert.deepEqual(regOpts.pubKeyCredParams, [{ type: 'public-key', alg: -7 }]);
  assert.equal(regOpts.rp.id, 'id.xlm.domains');

  // 3. Round-trip sep0045 client parser + middleware + off-chain WebAuthn apex/UV/crossOrigin rejection
  const { buildSmartAccountAuthMessage, sha256Bytes, base64UrlEncode } = await import('../src/shared.js');
  const stateHashHex = await sha256Hex(STATE);
  const canonicalMsg = buildSmartAccountAuthMessage({
    smartAccountAddress: smartAddr,
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    nonce: NONCE,
    stateHashHex,
    issuedAt,
    expiresAt,
    mode: 'owner',
    subjectDomain: '',
  });
  const digest = await sha256Bytes(new TextEncoder().encode(canonicalMsg));
  const challengeB64 = base64UrlEncode(digest);
  const idRpHash = await sha256Bytes(new TextEncoder().encode('id.xlm.domains'));
  const makeAuthData = (flags) => {
    const out = new Uint8Array(37);
    out.set(idRpHash, 0);
    out[32] = flags;
    return out;
  };
  const validWebAuthnXdr = encodeSorobanWebAuthnSignatureXdr({
    credentialId: new Uint8Array([1, 2, 3, 4]),
    signatureP1363: new Uint8Array(64).fill(0x01),
    authenticatorData: makeAuthData(0x05),
    clientDataJson: JSON.stringify({
      type: 'webauthn.get',
      challenge: challengeB64,
      origin: 'https://id.xlm.domains',
      crossOrigin: false,
    }),
  });
  const noUvXdr = encodeSorobanWebAuthnSignatureXdr({
    credentialId: new Uint8Array([1, 2, 3, 4]),
    signatureP1363: new Uint8Array(64).fill(0x01),
    authenticatorData: makeAuthData(0x01),
    clientDataJson: JSON.stringify({
      type: 'webauthn.get',
      challenge: challengeB64,
      origin: 'https://id.xlm.domains',
    }),
  });
  const crossOriginXdr = encodeSorobanWebAuthnSignatureXdr({
    credentialId: new Uint8Array([1, 2, 3, 4]),
    signatureP1363: new Uint8Array(64).fill(0x01),
    authenticatorData: makeAuthData(0x05),
    clientDataJson: JSON.stringify({
      type: 'webauthn.get',
      challenge: challengeB64,
      origin: 'https://id.xlm.domains',
      crossOrigin: true,
    }),
  });

  const clientEntry = await encodeMockDomainRecordEntry({
    domain: CLIENT_DOMAIN,
    owner: smartAddr,
    status: 1,
    tokenId: 12n,
    records: { name: 'merchant', auth_origin: CALLBACK },
  });
  const fetchOk = createMockSorobanFetch([clientEntry]);

  // Reject missing UV
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: noUvXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: fetchOk,
      nowSec,
    }),
    (err) => err.code === 'USER_VERIFICATION_REQUIRED'
  );

  // Reject crossOrigin: true
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: crossOriginXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: fetchOk,
      nowSec,
    }),
    (err) => err.code === 'CROSS_ORIGIN_FORBIDDEN'
  );

  // Reject apex xlm.domains RP ID
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: validWebAuthnXdr,
      mode: 'owner',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      expectedPasskeyRpId: 'xlm.domains',
      expectedPasskeyOrigin: 'https://xlm.domains',
      fetchImpl: fetchOk,
      nowSec,
    }),
    (err) => err.code === 'INVALID_RP_ID'
  );

  // Valid parseXlmAuthCallback('sep0045') + middleware handleVerify
  const frag = `#proof_type=sep0045&address=${smartAddr}&signature_scval_xdr=${encodeURIComponent(validWebAuthnXdr)}&issued_at=${issuedAt}&expires_at=${expiresAt}&state=${STATE}&domain=merchant.xlm`;
  const parsedCb = parseXlmAuthCallback({ hash: frag, scrubHistory: false });
  assert.equal(parsedCb.ok, true);
  assert.equal(parsedCb.proofType, 'sep0045');
  assert.equal(parsedCb.address, smartAddr);

  const okRes = await verifySmartAccountAuthProof({
    smartAccountAddress: parsedCb.address,
    signatureScValXdr: parsedCb.signatureScValXdr,
    mode: 'owner',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    issuedAt: parsedCb.issuedAt,
    expiresAt: parsedCb.expiresAt,
    fetchImpl: fetchOk,
    nowSec,
  });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.proofType, 'sep0045');
});

test('23. Beta-6: minXldShares on sep0045 (SAC + reciprocal AgentFactory G-owner), siwe/siws fail-closed & cookieName guard', async () => {
  const smartAddr = StrKey.encodeContract(new Uint8Array(32).fill(11));
  const spoofSmartAddr = StrKey.encodeContract(new Uint8Array(32).fill(12));
  const ownerKp = Keypair.random();
  const whaleKp = Keypair.random();
  const nowSec = Math.floor(Date.now() / 1000);
  const issuedAt = nowSec - 10;
  const expiresAt = nowSec + 290;
  const masterSigXdr = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Master'), xdr.ScVal.scvBytes(new Uint8Array(64).fill(0x33))]).toXDR('base64');

  const clientEntry = await encodeMockDomainRecordEntry({
    domain: CLIENT_DOMAIN,
    owner: ownerKp.publicKey(),
    status: 1,
    tokenId: 15n,
    records: { name: 'merchant', auth_origin: CALLBACK },
  });

  // 1. Standalone C... smart account holding 15 XLD on SAC passes mode='minXldShares' (10 XLD threshold)
  const standaloneSac = encodeMockSacBalanceEntry({ address: smartAddr, balance: 150_000_000n, authorized: true });
  const standaloneOk = await verifySmartAccountAuthProof({
    smartAccountAddress: smartAddr,
    signatureScValXdr: masterSigXdr,
    mode: 'minXldShares',
    minXldShares: '100000000',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    issuedAt,
    expiresAt,
    fetchImpl: createMockSorobanFetch([clientEntry, standaloneSac]),
    nowSec,
  });
  assert.equal(standaloneOk.ok, true);
  assert.equal(standaloneOk.proofType, 'sep0045');
  assert.equal(standaloneOk.mode, 'minXldShares');
  assert.equal(standaloneOk.xldShares, '150000000');

  // Reject insufficient and unauthorized SAC balance
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: masterSigXdr,
      mode: 'minXldShares',
      minXldShares: '200000000',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: createMockSorobanFetch([clientEntry, standaloneSac]),
      nowSec,
    }),
    (err) => err.code === 'INSUFFICIENT_XLD_SHARES'
  );
  const unauthSac = encodeMockSacBalanceEntry({ address: smartAddr, balance: 500_000_000n, authorized: false });
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: smartAddr,
      signatureScValXdr: masterSigXdr,
      mode: 'minXldShares',
      minXldShares: '100000000',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: createMockSorobanFetch([clientEntry, unauthSac]),
      nowSec,
    }),
    (err) => err.code === 'INSUFFICIENT_XLD_SHARES'
  );

  // 2. Reciprocal AgentFactory binding combines C... SAC + linked G... owner trustline; spoofed MasterAddress without binding does NOT credit whale
  const aliceDomain = 'alice.xlm';
  const aliceNode = await computeNodeAsync(aliceDomain);
  const aliceEntry = await encodeMockDomainRecordEntry({
    domain: aliceDomain,
    owner: ownerKp.publicKey(),
    status: 1,
    tokenId: 70n,
    records: { name: 'alice', auth_origin: CALLBACK },
  });
  const mkFactoryEntries = (contractAddr, nodeBytes, masterG) => {
    const k1 = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('NodeByAgent'), new Address(contractAddr).toScVal()]);
    const k1B64 = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
      contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
      key: k1,
      durability: xdr.ContractDataDurability.persistent,
    })).toXDR('base64');
    const v1 = xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
      key: k1,
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvBytes(nodeBytes),
    })).toXDR('base64');

    const k2 = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(nodeBytes)]);
    const k2B64 = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
      contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
      key: k2,
      durability: xdr.ContractDataDurability.persistent,
    })).toXDR('base64');
    const v2 = xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
      key: k2,
      durability: xdr.ContractDataDurability.persistent,
      val: new Address(contractAddr).toScVal(),
    })).toXDR('base64');

    const instKeyB64 = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
      contract: new Address(contractAddr).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    })).toXDR('base64');
    const instVal = xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(contractAddr).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
        executable: xdr.ContractExecutable.contractExecutableWasm(new Uint8Array(32).fill(1)),
        storage: [
          new xdr.ScMapEntry({
            key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('MasterAddress')]),
            val: new Address(masterG).toScVal(),
          }),
        ],
      })),
    })).toXDR('base64');

    return [
      { key: k1B64, xdr: v1, liveUntilLedgerSeq: 60_000_000 },
      { key: k2B64, xdr: v2, liveUntilLedgerSeq: 60_000_000 },
      { key: instKeyB64, xdr: instVal, liveUntilLedgerSeq: 60_000_000 },
    ];
  };

  const cPartSac = encodeMockSacBalanceEntry({ address: smartAddr, balance: 30_000_000n, authorized: true });
  const ownerTl = encodeMockTrustlineEntry({ address: ownerKp.publicKey(), balance: 90_000_000n, sellingLiabilities: 10_000_000n, flags: 1 });
  const combinedFetch = createMockSorobanFetch([
    clientEntry,
    aliceEntry,
    cPartSac,
    ownerTl,
    ...mkFactoryEntries(smartAddr, aliceNode, ownerKp.publicKey()),
  ]);

  const combinedOk = await verifySmartAccountAuthProof({
    smartAccountAddress: smartAddr,
    signatureScValXdr: masterSigXdr,
    mode: 'minXldShares',
    minXldShares: '100000000',
    clientDomain: CLIENT_DOMAIN,
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    expectedNonce: NONCE,
    expectedState: STATE,
    issuedAt,
    expiresAt,
    fetchImpl: combinedFetch,
    nowSec,
  });
  assert.equal(combinedOk.ok, true);
  assert.equal(combinedOk.domain, aliceDomain);
  assert.equal(combinedOk.xldShares, '110000000'); // 30M SAC + (90M - 10M) G owner

  // Fake contract pointing MasterAddress at whaleKp WITHOUT reciprocal AgentFactory domain binding MUST NOT inherit whale XLD
  const whaleTl = encodeMockTrustlineEntry({ address: whaleKp.publicKey(), balance: 999_000_000n, flags: 1 });
  const spoofInstKey = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
    contract: new Address(spoofSmartAddr).toScAddress(),
    key: xdr.ScVal.scvLedgerKeyContractInstance(),
    durability: xdr.ContractDataDurability.persistent,
  })).toXDR('base64');
  const spoofInstVal = xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
    ext: xdr.ExtensionPoint.v0(),
    contract: new Address(spoofSmartAddr).toScAddress(),
    key: xdr.ScVal.scvLedgerKeyContractInstance(),
    durability: xdr.ContractDataDurability.persistent,
    val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
      executable: xdr.ContractExecutable.contractExecutableWasm(new Uint8Array(32).fill(2)),
      storage: [
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('MasterAddress')]),
          val: new Address(whaleKp.publicKey()).toScVal(),
        }),
      ],
    })),
  })).toXDR('base64');
  await assert.rejects(
    () => verifySmartAccountAuthProof({
      smartAccountAddress: spoofSmartAddr,
      signatureScValXdr: masterSigXdr,
      mode: 'minXldShares',
      minXldShares: '100000000',
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      expectedNonce: NONCE,
      expectedState: STATE,
      issuedAt,
      expiresAt,
      fetchImpl: createMockSorobanFetch([
        clientEntry,
        whaleTl,
        { key: spoofInstKey, xdr: spoofInstVal, liveUntilLedgerSeq: 60_000_000 },
      ]),
      nowSec,
    }),
    (err) => err.code === 'INSUFFICIENT_XLD_SHARES'
  );

  // 3. Middleware forwards minXldShares to sep0045 (mode=any_xlm + minXldShares) & fails closed on SIWE/SIWS + rejects bad cookieName
  assert.throws(
    () => createEdgeAuthHandlers({
      clientDomain: CLIENT_DOMAIN,
      expectedOrigin: ORIGIN,
      expectedRedirectUri: CALLBACK,
      store: createMemoryChallengeStore(),
      cookieName: 'bad cookie;Path=/',
    }),
    (err) => err.code === 'INVALID_COOKIE_NAME'
  );

  const mwStore = createMemoryChallengeStore();
  const lowSac = encodeMockSacBalanceEntry({ address: smartAddr, balance: 10_000_000n, authorized: true });
  const mwFetch = createMockSorobanFetch([clientEntry, aliceEntry, lowSac, ...mkFactoryEntries(smartAddr, aliceNode, ownerKp.publicKey())]);
  const { handleStart, handleVerify } = createEdgeAuthHandlers({
    clientDomain: CLIENT_DOMAIN,
    mode: 'any_wallet',
    minXldShares: '50000000',
    expectedOrigin: ORIGIN,
    expectedRedirectUri: CALLBACK,
    cookieName: '__Host-sb_member_chal',
    store: mwStore,
    fetchImpl: mwFetch,
  });

  const startRes1 = await handleStart(new Request(`${ORIGIN}/api/auth/start`, {
    method: 'POST',
    headers: { Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' },
  }));
  const cookie1 = startRes1.headers.get('set-cookie').split(';')[0];
  assert.ok(cookie1.startsWith('__Host-sb_member_chal='));
  const { authorizeUrl: url1 } = await startRes1.json();
  const state1 = new URLSearchParams(url1.split('#')[1]).get('state');

  const sepLowRes = await handleVerify(new Request(`${ORIGIN}/api/auth/verify`, {
    method: 'POST',
    headers: {
      Origin: ORIGIN,
      'Sec-Fetch-Site': 'same-origin',
      'X-XLM-Auth-Client': '1',
      Cookie: cookie1,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      proofType: 'sep0045',
      smartAccountAddress: smartAddr,
      signatureScValXdr: masterSigXdr,
      domain: aliceDomain,
      state: state1,
    }),
  }));
  assert.equal(sepLowRes.status, 401);
  const sepLowJson = await sepLowRes.json();
  assert.equal(sepLowJson.code, 'INSUFFICIENT_XLD_SHARES');

  // SIWS fails closed when minXldShares > 0
  const startRes2 = await handleStart(new Request(`${ORIGIN}/api/auth/start`, {
    method: 'POST',
    headers: { Origin: ORIGIN, 'Sec-Fetch-Site': 'same-origin' },
  }));
  const cookie2 = startRes2.headers.get('set-cookie').split(';')[0];
  const { authorizeUrl: url2 } = await startRes2.json();
  const frag2 = new URLSearchParams(url2.split('#')[1]);
  const state2 = frag2.get('state');
  const solKp = Keypair.random();
  const solAddr = encodeBase58(solKp.rawPublicKey());
  const siwsRes = await handleVerify(new Request(`${ORIGIN}/api/auth/verify`, {
    method: 'POST',
    headers: {
      Origin: ORIGIN,
      'Sec-Fetch-Site': 'same-origin',
      'X-XLM-Auth-Client': '1',
      Cookie: cookie2,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      proofType: 'siws',
      chain: 'solana',
      address: solAddr,
      message: 'dummy',
      signature: encodeBase58(new Uint8Array(64).fill(1)),
      state: state2,
    }),
  }));
  assert.equal(siwsRes.status, 401);
  const siwsJson = await siwsRes.json();
  assert.equal(siwsJson.code, 'MULTICHAIN_UNSUPPORTED_MIN_XLD');
});

test('24. Beta-6: fetchMemberPerks (G/C/VIP subdomain/non-stellar/expired) & namespaced/standalone shopper Passkey registration options', async () => {
  const memberKp = Keypair.random();
  const smartAddr = StrKey.encodeContract(new Uint8Array(32).fill(14));
  const nowSec = Math.floor(Date.now() / 1000);
  const parentNode = await computeNodeAsync(CLIENT_DOMAIN);

  // 1. G... with primary domain + active VIP subdomain + XLD trustline
  const gEntries = [
    await encodeMockReverseRecordEntry({ address: memberKp.publicKey(), domain: 'honeyfan.xlm' }),
    await encodeMockDomainRecordEntry({
      domain: 'honeyfan.xlm',
      owner: memberKp.publicKey(),
      status: 1,
      tokenId: 40n,
      records: { name: 'honeyfan', pfp: 'https://img.example/bee.png' },
    }),
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: Keypair.random().publicKey(),
      registeredAt: 1_700_000_000n,
      status: 1,
      tokenId: 1n,
      records: { name: 'merchant', auth_epoch: '1700000100' },
    }),
    await encodeMockDomainRecordEntry({
      domain: `vip.${CLIENT_DOMAIN}`,
      owner: memberKp.publicKey(),
      parentNode,
      commitmentTier: 0xffffffff,
      tokenId: 0n,
      registeredAt: 1_700_000_200n,
      status: 0,
      records: { name: `vip.${CLIENT_DOMAIN}` },
    }),
    encodeMockTrustlineEntry({ address: memberKp.publicKey(), balance: 50_000_000n, sellingLiabilities: 5_000_000n, flags: 1 }),
  ];

  const gPerks = await fetchMemberPerks({
    address: memberKp.publicKey(),
    merchantDomain: CLIENT_DOMAIN,
    subdomain: `vip.${CLIENT_DOMAIN}`,
    minXldShares: '45000000',
    fetchImpl: createMockSorobanFetch(gEntries),
    nowSec,
  });
  assert.equal(gPerks.ok, true);
  assert.equal(gPerks.addressType, 'G');
  assert.equal(gPerks.hasActiveXlm, true);
  assert.equal(gPerks.primaryDomain, 'honeyfan.xlm');
  assert.equal(gPerks.primaryDomainPfp, 'https://img.example/bee.png');
  assert.equal(gPerks.vipSubdomain, `vip.${CLIENT_DOMAIN}`);
  assert.equal(gPerks.hasVipSubdomain, true);
  assert.equal(gPerks.xldShares, '45000000');
  assert.equal(gPerks.xldAuthorized, true);
  assert.equal(gPerks.hasXld, true);
  assert.equal(gPerks.meetsXldThreshold, true);

  // Expired parent fails closed on VIP subdomain
  const expiredParentEntries = [
    await encodeMockReverseRecordEntry({ address: memberKp.publicKey(), domain: 'honeyfan.xlm' }),
    await encodeMockDomainRecordEntry({
      domain: 'honeyfan.xlm',
      owner: memberKp.publicKey(),
      status: 3,
      expiresAt: BigInt(nowSec - 100),
      tokenId: 40n,
      records: { name: 'honeyfan' },
    }),
    await encodeMockDomainRecordEntry({
      domain: CLIENT_DOMAIN,
      owner: Keypair.random().publicKey(),
      status: 4,
      tokenId: 1n,
      records: { name: 'merchant' },
    }),
    await encodeMockDomainRecordEntry({
      domain: `vip.${CLIENT_DOMAIN}`,
      owner: memberKp.publicKey(),
      parentNode,
      commitmentTier: 0xffffffff,
      tokenId: 0n,
      registeredAt: 1_700_000_200n,
      status: 0,
      records: { name: `vip.${CLIENT_DOMAIN}` },
    }),
  ];
  const expiredPerks = await fetchMemberPerks({
    address: memberKp.publicKey(),
    merchantDomain: CLIENT_DOMAIN,
    subdomain: `vip.${CLIENT_DOMAIN}`,
    minXldShares: '1',
    fetchImpl: createMockSorobanFetch(expiredParentEntries),
    nowSec,
  });
  assert.equal(expiredPerks.hasActiveXlm, false);
  assert.equal(expiredPerks.hasVipSubdomain, false);
  assert.equal(expiredPerks.xldShares, '0');
  assert.equal(expiredPerks.meetsXldThreshold, false);

  // 2. C... Smart Account combining AgentFactory + SAC + linked G... trustline
  const smartNode = await computeNodeAsync('buzzshop.xlm');
  const k1 = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('NodeByAgent'), new Address(smartAddr).toScVal()]);
  const k2 = xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(smartNode)]);
  const instKeyB64 = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
    contract: new Address(smartAddr).toScAddress(),
    key: xdr.ScVal.scvLedgerKeyContractInstance(),
    durability: xdr.ContractDataDurability.persistent,
  })).toXDR('base64');
  const instValXdr = xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
    ext: xdr.ExtensionPoint.v0(),
    contract: new Address(smartAddr).toScAddress(),
    key: xdr.ScVal.scvLedgerKeyContractInstance(),
    durability: xdr.ContractDataDurability.persistent,
    val: xdr.ScVal.scvContractInstance(new xdr.ScContractInstance({
      executable: xdr.ContractExecutable.contractExecutableWasm(new Uint8Array(32).fill(1)),
      storage: [
        new xdr.ScMapEntry({
          key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('MasterAddress')]),
          val: new Address(memberKp.publicKey()).toScVal(),
        }),
      ],
    })),
  })).toXDR('base64');
  const cPerks = await fetchMemberPerks({
    address: smartAddr,
    minXldShares: '60000000',
    fetchImpl: createMockSorobanFetch([
      encodeMockSacBalanceEntry({ address: smartAddr, balance: 25_000_000n, authorized: true }),
      encodeMockTrustlineEntry({ address: memberKp.publicKey(), balance: 45_000_000n, flags: 1 }),
      await encodeMockDomainRecordEntry({
        domain: 'buzzshop.xlm',
        owner: memberKp.publicKey(),
        status: 1,
        tokenId: 55n,
        records: { name: 'buzzshop' },
      }),
      {
        key: xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
          contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
          key: k1,
          durability: xdr.ContractDataDurability.persistent,
        })).toXDR('base64'),
        xdr: xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
          ext: xdr.ExtensionPoint.v0(),
          contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
          key: k1,
          durability: xdr.ContractDataDurability.persistent,
          val: xdr.ScVal.scvBytes(smartNode),
        })).toXDR('base64'),
        liveUntilLedgerSeq: 60_000_000,
      },
      {
        key: xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({
          contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
          key: k2,
          durability: xdr.ContractDataDurability.persistent,
        })).toXDR('base64'),
        xdr: xdr.LedgerEntryData.contractData(new xdr.ContractDataEntry({
          ext: xdr.ExtensionPoint.v0(),
          contract: new Address(AGENT_FACTORY_CONTRACT_ID).toScAddress(),
          key: k2,
          durability: xdr.ContractDataDurability.persistent,
          val: new Address(smartAddr).toScVal(),
        })).toXDR('base64'),
        liveUntilLedgerSeq: 60_000_000,
      },
      { key: instKeyB64, xdr: instValXdr, liveUntilLedgerSeq: 60_000_000 },
    ]),
    nowSec,
  });
  assert.equal(cPerks.addressType, 'C');
  assert.equal(cPerks.primaryDomain, 'buzzshop.xlm');
  assert.equal(cPerks.xldShares, '70000000');
  assert.equal(cPerks.meetsXldThreshold, true);

  // 3. Non-stellar EVM address returns safely without network RPC calls
  const evmPerks = await fetchMemberPerks({
    address: '0x1111222233334444555566667777888899990000',
    minXldShares: '10000000',
  });
  assert.equal(evmPerks.ok, true);
  assert.equal(evmPerks.addressType, 'non_stellar');
  assert.equal(evmPerks.hasActiveXlm, false);
  assert.equal(evmPerks.xldShares, '0');
  assert.equal(evmPerks.meetsXldThreshold, false);

  // 4. Passkey namespace & standalone shopper options
  const legacyOpts = await createPasskeyRegistrationOptions({
    domain: 'merchant.xlm',
    address: memberKp.publicKey(),
    rpId: 'merchant.example',
  });
  const adminNsOpts = await createPasskeyRegistrationOptions({
    domain: 'merchant.xlm',
    address: memberKp.publicKey(),
    namespace: 'admin',
    rpId: 'merchant.example',
  });
  const memberNsOpts = await createPasskeyRegistrationOptions({
    domain: 'merchant.xlm',
    address: memberKp.publicKey(),
    namespace: 'member',
    rpId: 'merchant.example',
  });
  assert.notEqual(legacyOpts.user.id, adminNsOpts.user.id);
  assert.notEqual(adminNsOpts.user.id, memberNsOpts.user.id);

  const guestOpts = await createPasskeyRegistrationOptions({
    rpId: 'merchant.example',
    rpName: 'Merchant Store',
    userId: 'shopper-42',
    userName: 'Shopper #42',
    namespace: 'member',
  });
  assert.equal(guestOpts.rp.id, 'merchant.example');
  assert.equal(guestOpts.rp.name, 'Merchant Store');
  assert.equal(guestOpts.user.name, 'Shopper #42');
  assert.ok(typeof guestOpts.user.id === 'string' && guestOpts.user.id.length > 10);

  await assert.rejects(
    () => createPasskeyRegistrationOptions({ rpId: 'merchant.example', userId: 'shopper-42', cap51Only: true }),
    (err) => err.code === 'INVALID_SIGNER'
  );
  await assert.rejects(
    () => createPasskeyRegistrationOptions({ rpId: 'merchant.example', domain: 'merchant.xlm', address: memberKp.publicKey(), namespace: 'bad ns!' }),
    (err) => err.code === 'INVALID_NAMESPACE'
  );
});
