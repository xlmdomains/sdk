/**
 * Deterministic CAP-0067 / FeeBump / 2D contractEventsXdr / Clawback / SODAX test fixtures
 * for `@xlmdomains/checkout`. Uses synthetic ephemeral Keypair instances (zero real secrets).
 */
import {
  Account,
  Address,
  Asset,
  Keypair,
  Memo,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  xdr,
} from '@stellar/stellar-sdk/base';
import { MAINNET_PASSPHRASE, REGISTRY_CONTRACT_ID, USDC_ISSUER, USDC_SAC_ID } from './shared.js';

export function buildSyntheticSacTransferEventB64({
  sacId = USDC_SAC_ID,
  fromAddress,
  toAddress,
  amountStroops,
  toMuxedId = null,
  wrapDiagnostic = false,
}) {
  const dataScVal = toMuxedId !== null && toMuxedId !== undefined
    ? xdr.ScVal.scvMap([
        new xdr.ScMapEntry({
          key: nativeToScVal('amount', { type: 'symbol' }),
          val: nativeToScVal(BigInt(amountStroops), { type: 'i128' }),
        }),
        new xdr.ScMapEntry({
          key: nativeToScVal('to_muxed_id', { type: 'symbol' }),
          val: nativeToScVal(BigInt(toMuxedId), { type: 'u64' }),
        }),
      ])
    : nativeToScVal(BigInt(amountStroops), { type: 'i128' });

  const ev = new xdr.ContractEvent({
    ext: xdr.ExtensionPoint.v0(),
    contractId: new xdr.ContractId(StrKey.decodeContract(sacId)),
    type: xdr.ContractEventType.contract,
    body: xdr.ContractEventBody.v0(
      new xdr.ContractEventV0({
        topics: [
          nativeToScVal('transfer', { type: 'symbol' }),
          Address.fromString(fromAddress).toScVal(),
          Address.fromString(toAddress).toScVal(),
          nativeToScVal('USDC', { type: 'string' }),
        ],
        data: dataScVal,
      })
    ),
  });

  if (wrapDiagnostic) {
    return new xdr.DiagnosticEvent({ inSuccessfulContractCall: true, event: ev }).toXDR('base64');
  }
  return ev.toXDR('base64');
}

export function buildSyntheticPaymentEnvelopeB64({
  payerAddress,
  merchantAddress,
  feePayerAddress = null,
  amount = '10.0000000',
  assetCode = 'USDC',
  assetIssuer = USDC_ISSUER,
  memo = '',
  feeBump = false,
  clawbackInSameTx = false,
  networkPassphrase = MAINNET_PASSPHRASE,
}) {
  const acc = new Account(payerAddress, '100');
  const asset = assetIssuer ? new Asset(assetCode, assetIssuer) : Asset.native();
  const builder = new TransactionBuilder(acc, { fee: '100', networkPassphrase }).addOperation(
    Operation.payment({
      destination: merchantAddress,
      asset,
      amount,
    })
  );
  if (clawbackInSameTx) {
    builder.addOperation(
      Operation.payment({
        source: merchantAddress,
        destination: payerAddress,
        asset,
        amount,
      })
    );
  }
  if (memo) {
    builder.addMemo(Memo.text(memo));
  }
  const inner = builder.setTimeout(30).build();
  if (!feeBump) return inner.toXDR();
  const fbSource = feePayerAddress || payerAddress || Keypair.random().publicKey();
  const fb = TransactionBuilder.buildFeeBumpTransaction(fbSource, '200', inner, networkPassphrase);
  return fb.toXDR();
}

export function encodeSyntheticDomainRecordEntryXdr({
  owner,
  records = {},
  expiresAt = 4_102_444_800n,
  status = 0,
  nodeBytes = new Uint8Array(32).fill(1),
  parentNode = new Uint8Array(32),
  commitmentTier = 0,
  registeredAt = 1_700_000_000n,
  tokenId = 1n,
}) {
  const recEntries = Object.entries(records).map(
    ([k, v]) =>
      new xdr.ScMapEntry({
        key: nativeToScVal(k, { type: 'symbol' }),
        val: nativeToScVal(String(v), { type: 'string' }),
      })
  );
  const structMap = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({ key: nativeToScVal('commitment_tier', { type: 'symbol' }), val: nativeToScVal(commitmentTier, { type: 'u32' }) }),
    new xdr.ScMapEntry({ key: nativeToScVal('expires_at', { type: 'symbol' }), val: nativeToScVal(BigInt(expiresAt), { type: 'u64' }) }),
    new xdr.ScMapEntry({ key: nativeToScVal('node', { type: 'symbol' }), val: xdr.ScVal.scvBytes(nodeBytes) }),
    new xdr.ScMapEntry({ key: nativeToScVal('owner', { type: 'symbol' }), val: new Address(owner).toScVal() }),
    new xdr.ScMapEntry({ key: nativeToScVal('parent_node', { type: 'symbol' }), val: xdr.ScVal.scvBytes(parentNode) }),
    new xdr.ScMapEntry({ key: nativeToScVal('records', { type: 'symbol' }), val: xdr.ScVal.scvMap(recEntries) }),
    new xdr.ScMapEntry({ key: nativeToScVal('registered_at', { type: 'symbol' }), val: nativeToScVal(BigInt(registeredAt), { type: 'u64' }) }),
    new xdr.ScMapEntry({ key: nativeToScVal('status', { type: 'symbol' }), val: nativeToScVal(status, { type: 'u32' }) }),
    new xdr.ScMapEntry({ key: nativeToScVal('token_id', { type: 'symbol' }), val: nativeToScVal(BigInt(tokenId), { type: 'u128' }) }),
  ]);

  return xdr.LedgerEntryData.contractData(
    new xdr.ContractDataEntry({
      ext: xdr.ExtensionPoint.v0(),
      contract: new Address(REGISTRY_CONTRACT_ID).toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]),
      durability: xdr.ContractDataDurability.persistent,
      val: structMap,
    })
  ).toXDR('base64');
}

export function encodeSyntheticAccountEntryXdr({ address, balanceStroops = 20_000_000n, seqNum = 100n }) {
  return xdr.LedgerEntryData.account(
    new xdr.AccountEntry({
      accountId: Keypair.fromPublicKey(address).xdrPublicKey(),
      balance: BigInt(balanceStroops),
      seqNum: BigInt(seqNum),
      numSubEntries: 0,
      inflationDest: null,
      flags: 0,
      homeDomain: '',
      thresholds: new Uint8Array([1, 0, 0, 0]),
      signers: [],
      ext: xdr.AccountEntryExt.v0(),
    })
  ).toXDR('base64');
}

export function createMockCheckoutFetch({
  txByHash = {},
  ledgerEntries = {},
  intentByHash = {},
  relayPackets = {},
  latestLedger = 58_000_000,
  simulateResponse = null,
} = {}) {
  return async (url, init = {}) => {
    const urlStr = String(url);
    if (urlStr.includes('/intent/')) {
      const intentHash = decodeURIComponent(urlStr.split('/intent/').pop() || '');
      const hit = intentByHash[intentHash] || intentByHash[intentHash.toLowerCase()];
      if (!hit) return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 });
      return new Response(JSON.stringify(hit), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (urlStr.endsWith('/relay') || urlStr.includes('/relay/packets/')) {
      let bodyJson = null;
      if (urlStr.endsWith('/relay') && init?.body) {
        try { bodyJson = JSON.parse(String(init.body)); } catch {}
      }
      const lookupSuffix = bodyJson?.params?.tx_hash
        ? `/${bodyJson.params.chain_id || '146'}/${bodyJson.params.tx_hash}`
        : '';
      const hit = Object.entries(relayPackets).find(([k]) =>
        lookupSuffix ? k.toLowerCase() === lookupSuffix.toLowerCase() : urlStr.toLowerCase().endsWith(k.toLowerCase())
      )?.[1] || null;
      if (hit instanceof Error) throw hit;
      if (hit && typeof hit.status === 'number' && hit.body !== undefined) {
        return new Response(typeof hit.body === 'string' ? hit.body : JSON.stringify(hit.body), {
          status: hit.status,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify(hit || { reverted: false }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }

    const body = JSON.parse(init?.body || '{}');
    if (body.method === 'getTransaction') {
      const tx = txByHash[body.params?.hash] || { status: 'NOT_FOUND' };
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: tx }), { status: 200 });
    }
    if (body.method === 'getLedgerEntries') {
      const entries = (body.params?.keys || []).map((k) => {
        const hit = ledgerEntries[k];
        return hit ? { key: k, xdr: hit } : null;
      }).filter(Boolean);
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { entries } }), { status: 200 });
    }
    if (body.method === 'getLatestLedger') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { sequence: latestLedger } }), { status: 200 });
    }
    if (body.method === 'simulateTransaction') {
      const simRes = typeof simulateResponse === 'function'
        ? simulateResponse(body.params)
        : (simulateResponse || {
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
          });
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: simRes }), { status: 200 });
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result: {} }), { status: 200 });
  };
}
