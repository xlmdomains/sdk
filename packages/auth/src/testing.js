/**
 * Offline testing helpers & Soroban LedgerEntry XDR encoders (`@xlmdomains/auth/testing`).
 */
import {
  Address,
  Asset,
  Keypair,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  xdr,
} from '@stellar/stellar-sdk/base';
import {
  MAINNET_PASSPHRASE,
  REGISTRY_CONTRACT_ID,
  XLD_ISSUER,
  XLD_SAC_ID,
  computeCanonicalChallengeDigest,
  computeNodeAsync,
  sha256Hex,
} from './shared.js';
import {
  buildAccountLedgerKeyB64,
  buildAuthChallengeXdr,
  buildDomainRecordKeyB64,
  buildReverseRecordKeyB64,
  buildSacBalanceLedgerKeyB64,
  buildTrustlineLedgerKeyB64,
} from './server.js';

/**
 * Create and sign a canonical Sign in with .xlm proof XDR using a test Keypair.
 */
export async function createTestSignedXdr({
  keypair,
  signers = undefined,
  mode = 'owner',
  clientDomain,
  expectedOrigin,
  expectedRedirectUri,
  subjectDomain = '',
  nonce,
  state,
  issuedAt = Math.floor(Date.now() / 1000) - 5,
  expiresAt = Math.floor(Date.now() / 1000) + 295,
  networkPassphrase = MAINNET_PASSPHRASE,
}) {
  const signerG = keypair.publicKey();
  const stateHashHex = await sha256Hex(state);
  const digestHex64 = await computeCanonicalChallengeDigest({
    networkPassphrase,
    mode,
    clientDomain,
    expectedOrigin,
    expectedRedirectUri,
    subjectDomain,
    signerG,
    nonce,
    stateHashHex,
    issuedAt,
    expiresAt,
  });

  const unsigned = buildAuthChallengeXdr({
    signerG,
    expectedOrigin,
    digestHex64,
    issuedAt,
    expiresAt,
    networkPassphrase,
  });

  const tx = TransactionBuilder.fromXDR(unsigned, networkPassphrase);
  const signingKeys = Array.isArray(signers) && signers.length > 0 ? signers : [keypair];
  for (const kp of signingKeys) {
    tx.sign(kp);
  }
  return {
    signedXdr: tx.toXDR(),
    digestHex64,
    stateHashHex,
    issuedAt,
    expiresAt,
  };
}

/**
 * Encode a mock `DomainRecord` LedgerEntry XDR + key pair matching Soroban `getLedgerEntries`.
 */
export async function encodeMockDomainRecordEntry({
  domain,
  owner,
  records = {},
  registeredAt = 1_700_000_000n,
  expiresAt = BigInt(Math.floor(Date.now() / 1000) + 86400 * 180),
  node = undefined,
  commitmentTier = 1,
  parentNode = new Uint8Array(32),
  status = 0,
  tokenId = 1n,
  liveUntilLedgerSeq = 60_000_000,
  registryId = REGISTRY_CONTRACT_ID,
}) {
  const nodeBytes = node || await computeNodeAsync(domain);
  const keyB64 = buildDomainRecordKeyB64(nodeBytes, registryId);

  const mapEntries = Object.entries(records)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol(k),
      val: nativeToScVal(String(v), { type: 'string' }),
    }));

  const structEntries = [
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('commitment_tier'), val: nativeToScVal(commitmentTier, { type: 'u32' }) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('expires_at'), val: nativeToScVal(BigInt(expiresAt), { type: 'u64' }) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('node'), val: xdr.ScVal.scvBytes(nodeBytes) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('owner'), val: new Address(owner).toScVal() }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('parent_node'), val: xdr.ScVal.scvBytes(parentNode) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('records'), val: xdr.ScVal.scvMap(mapEntries) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('registered_at'), val: nativeToScVal(BigInt(registeredAt), { type: 'u64' }) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('status'), val: nativeToScVal(status, { type: 'u32' }) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('token_id'), val: nativeToScVal(BigInt(tokenId), { type: 'u128' }) }),
  ];

  const ledgerData = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(registryId).toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]),
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvMap(structEntries),
    })
  );

  return {
    key: keyB64,
    xdr: ledgerData.toXDR('base64'),
    liveUntilLedgerSeq,
  };
}

/**
 * Encode a mock `AccountEntry` LedgerEntry matching Soroban `getLedgerEntries`.
 */
export function encodeMockAccountEntry({
  address,
  thresholds = [1, 0, 0, 0],
  signers = [],
}) {
  const keyB64 = buildAccountLedgerKeyB64(address);
  const kp = Keypair.fromPublicKey(address);
  const xdrSigners = signers.map((s) => new xdr.Signer({
    key: xdr.SignerKey.signerKeyTypeEd25519(StrKey.decodeEd25519PublicKey(s.address)),
    weight: Number(s.weight),
  }));

  const ledgerData = xdr.LedgerEntryData.account(
    new xdr.AccountEntry({
      accountId: kp.xdrPublicKey(),
      balance: 100_000_000n,
      seqNum: 123456n,
      numSubEntries: xdrSigners.length,
      inflationDest: null,
      flags: 0,
      homeDomain: '',
      thresholds: Uint8Array.from(thresholds),
      signers: xdrSigners,
      ext: xdr.AccountEntryExt.v0(),
    })
  );

  return {
    key: keyB64,
    xdr: ledgerData.toXDR('base64'),
    liveUntilLedgerSeq: 0,
  };
}

/**
 * Encode a mock XLD `TrustLineEntry` LedgerEntry matching Soroban `getLedgerEntries`.
 */
export function encodeMockTrustlineEntry({
  address,
  balance = 0n,
  sellingLiabilities = 0n,
  flags = 1,
  assetCode = 'XLD',
  assetIssuer = XLD_ISSUER,
}) {
  const keyB64 = buildTrustlineLedgerKeyB64(address, assetCode, assetIssuer);
  const kp = Keypair.fromPublicKey(address);
  const ext = sellingLiabilities > 0n
    ? xdr.TrustLineEntryExt.v1(
        new xdr.TrustLineEntryV1({
          liabilities: new xdr.Liabilities({ buying: 0n, selling: BigInt(sellingLiabilities) }),
          ext: xdr.TrustLineEntryV1Ext.v0(),
        })
      )
    : xdr.TrustLineEntryExt.v0();

  const ledgerData = xdr.LedgerEntryData.trustline(
    new xdr.TrustLineEntry({
      accountId: kp.xdrPublicKey(),
      asset: new Asset(assetCode, assetIssuer).toTrustLineXDRObject(),
      balance: BigInt(balance),
      limit: 9_223_372_036_854_775_807n,
      flags,
      ext,
    })
  );

  return {
    key: keyB64,
    xdr: ledgerData.toXDR('base64'),
    liveUntilLedgerSeq: 0,
  };
}

/**
 * Encode a mock `ReverseRecord` LedgerEntry matching Soroban `getLedgerEntries`.
 */
export async function encodeMockReverseRecordEntry({
  address,
  domain,
  registryId = REGISTRY_CONTRACT_ID,
}) {
  const keyB64 = buildReverseRecordKeyB64(address, registryId);
  const nodeBytes = await computeNodeAsync(domain);

  const ledgerData = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(registryId).toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('ReverseRecord'), new Address(address).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
      val: xdr.ScVal.scvBytes(nodeBytes),
    })
  );

  return {
    key: keyB64,
    xdr: ledgerData.toXDR('base64'),
    liveUntilLedgerSeq: 60_000_000,
  };
}

/**
 * Encode a mock Soroban SAC `Balance` LedgerEntry matching Soroban `getLedgerEntries`.
 */
export function encodeMockSacBalanceEntry({
  address,
  balance = 0n,
  authorized = true,
  sacId = XLD_SAC_ID,
}) {
  const keyB64 = buildSacBalanceLedgerKeyB64(address, sacId);
  const valMap = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('amount'), val: nativeToScVal(BigInt(balance), { type: 'i128' }) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('authorized'), val: xdr.ScVal.scvBool(Boolean(authorized)) }),
    new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol('clawback'), val: xdr.ScVal.scvBool(false) }),
  ]);

  const ledgerData = xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(sacId).toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Balance'), new Address(address).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
      val: valMap,
    })
  );

  return {
    key: keyB64,
    xdr: ledgerData.toXDR('base64'),
    liveUntilLedgerSeq: 60_000_000,
  };
}

/**
 * Create a mock `fetch()` implementation serving Soroban `getLedgerEntries` and `simulateTransaction`.
 */
export function createMockSorobanFetch(entries = [], { latestLedger = 55_000_000, simulateResult = {} } = {}) {
  const map = new Map(entries.map((e) => [e.key, e]));
  const calls = [];
  const fetchImpl = async (url, init) => {
    const body = JSON.parse(init?.body || '{}');
    calls.push({ url, method: body.method, params: body.params });
    if (body.method === 'getLedgerEntries') {
      const requested = Array.isArray(body.params?.keys) ? body.params.keys : [];
      const found = [];
      for (const k of requested) {
        if (map.has(k)) found.push(map.get(k));
      }
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: { entries: found, latestLedger },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (body.method === 'simulateTransaction') {
      const hasExplicitResults = simulateResult && Object.prototype.hasOwnProperty.call(simulateResult, 'results');
      const defaultResults = (!simulateResult?.error && !simulateResult?.restorePreamble && !hasExplicitResults)
        ? { results: [{ xdr: 'AAAAAA==' }] }
        : {};
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: body.id,
          result: { latestLedger, ...defaultResults, ...simulateResult },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, error: { code: -32601, message: 'Unsupported' } }), { status: 200 });
  };
  fetchImpl.calls = calls;
  return fetchImpl;
}
