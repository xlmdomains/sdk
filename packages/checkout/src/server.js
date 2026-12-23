/**
 * Edge-native server SDK for Pay with .xlm (`@xlmdomains/checkout/server`).
 * Runs natively on Node 22+, Deno Deploy, Cloudflare Workers, and Netlify Edge.
 * Soroban-RPC-first CAP-0067 verifier with FeeBumpTransaction unwrapping,
 * 2D contractEventsXdr flattening, net BigInt accounting, 3-hop SODAX proof,
 * and x402 v2 CAP-0088 challenge helpers.
 */
import {
  Account,
  Address,
  Asset,
  Contract,
  FeeBumpTransaction,
  Keypair,
  Memo,
  MuxedAccount,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk/base';
import { Api as SorobanRpcApi, assembleTransaction, parseRawSimulation } from '@stellar/stellar-sdk/rpc';
import {
  AGENT_FACTORY_CONTRACT_ID,
  BITCOIN_DEADLINE_SEC,
  CROSS_CHAIN_ACTION_ROUTER_ID,
  DEFAULT_PAY_AIRLOCK_URL,
  DEFAULT_RPC_URLS,
  DEFAULT_SODAX_API_URL,
  DEFAULT_SONIC_RPC_URL,
  DEPOSIT_ROUTER_CONTRACT_ID,
  DOMAIN_STATUS_EXPIRED,
  DOMAIN_STATUS_LOCKED,
  GRACE_PERIOD_SEC,
  MAINNET_PASSPHRASE,
  MIN_MERCHANT_XLM_RESERVE_STROOPS,
  REGISTRY_CONTRACT_ID,
  SETTLEMENT_ASSETS,
  SONIC_HUB_CHAIN_ID,
  USDC_SAC_ID,
  VAULT_CONTRACT_ID,
  X402_MIN_LEDGER_BUFFER,
  X402_NETWORK_ASSETS,
  XLD_ISSUER,
  XLD_SAC_ID,
  XlmCheckoutError,
  assertNoPiiFields,
  assertSodaxSafeDestination,
  base64UrlDecode,
  base64UrlEncode,
  classifyStellarDestination,
  computeNodeAsync,
  constantTimeEqual,
  decodePayConfig,
  decodeSodaxStellarAddress,
  deriveOrderMuxedId,
  encodeMuxedContractAddress,
  encodePayConfig,
  formatOrderMemo,
  formatStroopsToDecimal,
  formatUnitsToDecimal,
  normalizeDomainInput,
  parseAndValidatePayOrigins,
  parseAmountToStroops,
  parseAmountToUnits,
  parseCanonicalPayUrl,
  resolveMerchantSettlementAddress,
  resolveMerchantSettlementRails,
  scaleUnitsCeiling,
  sha256Bytes,
  signCheckoutSessionToken,
  validateAndEncodeLineItems,
  verifyCheckoutSessionToken,
} from './shared.js';

export {
  AGENT_FACTORY_CONTRACT_ID,
  XlmCheckoutError,
  SETTLEMENT_ASSETS,
  REGISTRY_CONTRACT_ID,
  VAULT_CONTRACT_ID,
  DEPOSIT_ROUTER_CONTRACT_ID,
  decodeSodaxStellarAddress,
  resolveMerchantSettlementAddress,
  resolveMerchantSettlementRails,
};

const DUMMY_SIM_SOURCE = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';
const AUTHORIZED_FLAG = 1;
const SUBDOMAIN_COMMITMENT_TIER = 0xffffffff;
const ZERO_NODE_32 = new Uint8Array(32);
const COOLDOWN_MS = 60_000;
const asciiDecoder = new TextDecoder('ascii', { fatal: true });
const textEncoder = new TextEncoder();

export function createSorobanRpcClient({ rpcUrls = DEFAULT_RPC_URLS, fetchImpl = globalThis.fetch } = {}) {
  const urls = Array.isArray(rpcUrls) && rpcUrls.length > 0 ? rpcUrls : [...DEFAULT_RPC_URLS];
  const cooldowns = new Map();
  let reqId = 1;

  async function call(method, params) {
    const now = Date.now();
    const healthy = urls.filter((u) => (cooldowns.get(u) || 0) <= now);
    const candidates = healthy.length > 0 ? healthy : urls;

    let lastErr = null;
    for (const url of candidates) {
      for (let attempt = 0; attempt < 2; attempt++) {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 8000);
        try {
          const res = await fetchImpl(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ jsonrpc: '2.0', id: reqId++, method, params }),
            signal: ctrl.signal,
          });
          clearTimeout(timer);
          if (res.status === 429 || res.status >= 500) {
            cooldowns.set(url, Date.now() + COOLDOWN_MS);
            lastErr = new Error(`Soroban RPC ${url} HTTP ${res.status}`);
            continue;
          }
          if (!res.ok) {
            lastErr = new Error(`Soroban RPC ${url} HTTP ${res.status}`);
            break;
          }
          const json = await res.json();
          if (json?.error) {
            lastErr = new Error(json.error.message || 'Soroban RPC JSON error');
            break;
          }
          return json.result;
        } catch (err) {
          clearTimeout(timer);
          cooldowns.set(url, Date.now() + COOLDOWN_MS);
          lastErr = err;
        }
      }
    }
    throw new XlmCheckoutError(
      'RPC_UNREACHABLE',
      `Soroban RPC unreachable: ${lastErr?.message || 'network failure'}`
    );
  }

  return {
    call,
    getLedgerEntries: (keys) => call('getLedgerEntries', { keys }),
    getTransaction: (hash) => call('getTransaction', { hash }),
    getLatestLedger: () => call('getLatestLedger', {}),
    simulateTransaction: (transaction) => call('simulateTransaction', { transaction }),
  };
}

function makeRegistryKeyB64(scValKey, registryId = REGISTRY_CONTRACT_ID) {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(registryId).toScAddress(),
      key: scValKey,
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
}

function decodeDomainRecordEntry(entry) {
  if (!entry?.xdr) return null;
  const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
  if (decoded.type !== 'contractData') return null;
  const native = scValToNative(decoded.contractData.val);
  if (!native || typeof native !== 'object') return null;
  const records = native.records instanceof Map
    ? Object.fromEntries(native.records)
    : (native.records || {});
  return {
    owner: String(native.owner || ''),
    records,
    registeredAt: BigInt(native.registered_at ?? 0),
    expiresAt: BigInt(native.expires_at ?? 0),
    node: native.node instanceof Uint8Array ? native.node : new Uint8Array(native.node || []),
    commitmentTier: Number(native.commitment_tier ?? 0),
    parentNode: native.parent_node instanceof Uint8Array ? native.parent_node : new Uint8Array(native.parent_node || []),
    status: Number(native.status ?? 0),
    tokenId: BigInt(native.token_id ?? 0),
  };
}

function decodeNativeXlmBalance(entry) {
  if (!entry?.xdr) return { exists: false, balanceStroops: 0n };
  const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
  if (decoded.type !== 'account') return { exists: false, balanceStroops: 0n };
  return {
    exists: true,
    balanceStroops: BigInt(decoded.account.balance ?? 0),
  };
}

function decodeTrustlineEntry(entry) {
  if (!entry?.xdr) return { exists: false, authorized: false, balanceStroops: 0n, sellingLiabilities: 0n, availableStroops: 0n };
  const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
  if (decoded.type !== 'trustline') return { exists: false, authorized: false, balanceStroops: 0n, sellingLiabilities: 0n, availableStroops: 0n };
  const tl = decoded.trustLine;
  const balanceStroops = BigInt(tl.balance ?? 0);
  let sellingLiabilities = 0n;
  if ((tl.ext?.type === 'v1' || tl.ext?.type === 1) && tl.ext.v1?.liabilities) {
    sellingLiabilities = BigInt(tl.ext.v1.liabilities.selling ?? 0);
  }
  const availableStroops = balanceStroops > sellingLiabilities ? balanceStroops - sellingLiabilities : 0n;
  return {
    exists: true,
    authorized: (Number(tl.flags ?? 0) & AUTHORIZED_FLAG) !== 0,
    balanceStroops,
    sellingLiabilities,
    availableStroops,
  };
}

function buildSacBalanceLedgerKeyB64(address, sacId = XLD_SAC_ID) {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(sacId).toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Balance'), new Address(address).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
}

function decodeSacBalanceEntry(entry) {
  if (!entry?.xdr) {
    return { exists: false, authorized: false, balance: 0n };
  }
  try {
    const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
    if (decoded.type !== 'contractData') {
      return { exists: false, authorized: false, balance: 0n };
    }
    const nativeVal = scValToNative(decoded.contractData.val);
    if (nativeVal && typeof nativeVal === 'object' && nativeVal.amount !== undefined) {
      return {
        exists: true,
        authorized: nativeVal.authorized !== false,
        balance: BigInt(nativeVal.amount ?? 0),
      };
    }
    if (typeof nativeVal === 'bigint' || typeof nativeVal === 'number' || typeof nativeVal === 'string') {
      return {
        exists: true,
        authorized: true,
        balance: BigInt(nativeVal),
      };
    }
  } catch {
    // Fall through cleanly
  }
  return { exists: false, authorized: false, balance: 0n };
}

function decodeFactoryAddressEntry(entry) {
  if (!entry?.xdr) return null;
  try {
    const dec = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
    if (dec?.type !== 'contractData') return null;
    const raw = scValToNative(dec.contractData.val);
    return typeof raw === 'string' && (StrKey.isValidContract(raw) || StrKey.isValidEd25519PublicKey(raw)) ? raw : null;
  } catch {
    return null;
  }
}

function decodeBytes32ContractEntry(entry) {
  if (!entry?.xdr) return null;
  try {
    const dec = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
    if (dec?.type !== 'contractData') return null;
    const raw = scValToNative(dec.contractData.val);
    return raw instanceof Uint8Array && raw.length === 32 ? raw : null;
  } catch {
    return null;
  }
}

function decodeSmartAccountMasterAddress(instanceEntry) {
  if (!instanceEntry?.xdr) return null;
  try {
    const dec = xdr.LedgerEntryData.fromXDR(instanceEntry.xdr, 'base64');
    if (dec?.type !== 'contractData') return null;
    const val = dec.contractData?.val;
    if (val?.type !== 'scvContractInstance') return null;
    const storage = val.value?.storage || [];
    for (const pair of storage) {
      const k = pair?.key;
      if (k?.type !== 'scvVec') continue;
      const kNative = scValToNative(k);
      if (Array.isArray(kNative) && kNative.length === 1 && kNative[0] === 'MasterAddress') {
        const masterAddr = scValToNative(pair.val);
        return typeof masterAddr === 'string' && (StrKey.isValidEd25519PublicKey(masterAddr) || StrKey.isValidContract(masterAddr))
          ? masterAddr
          : null;
      }
    }
  } catch {
    return null;
  }
  return null;
}

async function fetchAccountSequenceFromRpc(rpc, accountAddress) {
  const pubKey = Keypair.fromPublicKey(accountAddress).xdrPublicKey();
  const accKeyB64 = xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: pubKey })).toXDR('base64');
  const res = await rpc.getLedgerEntries([accKeyB64]);
  const entry = res?.entries?.[0];
  if (!entry?.xdr) {
    throw new XlmCheckoutError(
      'ACCOUNT_NOT_FOUND',
      `Account ${accountAddress} was not found on Stellar ledger`
    );
  }
  const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
  if (decoded.type !== 'account' || decoded.account?.seqNum === undefined || decoded.account?.seqNum === null) {
    throw new XlmCheckoutError(
      'ACCOUNT_NOT_FOUND',
      `Failed to decode account sequence for ${accountAddress}`
    );
  }
  return decoded.account.seqNum.toString();
}

/**
 * Create an HMAC-signed checkout session + `pay.xlm.domains` redirect URL.
 * Rejects any PII fields (Zero-PII mandate).
 */
export async function createCheckoutSession({
  merchantDomain,
  orderId,
  amount,
  asset = 'USDC',
  redirectUri,
  sessionSecret,
  ttlSeconds = 1800,
  vaultSweep = false,
  allowCrossChain = true,
  items = null,
  airlockUrl = DEFAULT_PAY_AIRLOCK_URL,
  allowLocalhost = false,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  assertNoPiiFields(arguments[0]);
  const norm = normalizeDomainInput(merchantDomain);
  if (!norm.isRoot) {
    throw new XlmCheckoutError('INVALID_MERCHANT_DOMAIN', 'merchantDomain must be a root .xlm domain');
  }
  const cleanOrder = String(orderId || '').trim();
  if (!cleanOrder || cleanOrder.length > 64) {
    throw new XlmCheckoutError('INVALID_ORDER_ID', 'orderId is required (<= 64 chars)');
  }
  const cleanAsset = String(asset || 'USDC').trim().toUpperCase();
  const cfg = SETTLEMENT_ASSETS[cleanAsset];
  if (!cfg) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported asset '${cleanAsset}'`);
  }
  const parsedRedirect = parseCanonicalPayUrl(redirectUri, { allowLocalhost, allowQuery: true });
  const stroops = parseAmountToStroops(amount, cfg.decimals);
  const amountStr = formatStroopsToDecimal(stroops, cfg.decimals);
  const stateBytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(stateBytes);
  const state = base64UrlEncode(stateBytes);
  const exp = Number(nowSec) + Math.max(60, Math.min(86400, Number(ttlSeconds) || 1800));

  const encodedItems = Array.isArray(items) && items.length > 0
    ? validateAndEncodeLineItems(items)
    : '';

  const payload = {
    merchantDomain: norm.rootDomain,
    orderId: cleanOrder,
    amount: amountStr,
    amountStroops: stroops.toString(),
    asset: cleanAsset,
    state,
    vaultSweep: Boolean(vaultSweep),
    iat: Number(nowSec),
    exp,
  };
  const sessionToken = await signCheckoutSessionToken(payload, sessionSecret);

  const memo = formatOrderMemo(cleanOrder);
  const params = new URLSearchParams({
    merchant: norm.rootDomain,
    order_id: cleanOrder,
    amount: amountStr,
    asset: cleanAsset,
    redirect_uri: parsedRedirect.normalized,
    state,
    memo,
    cross_chain: allowCrossChain ? '1' : '0',
    vault_sweep: vaultSweep ? '1' : '0',
  });
  if (encodedItems) {
    params.set('items', encodedItems);
  }
  const parsedAirlock = new URL(String(airlockUrl).trim());
  const cleanAirlockPath = (parsedAirlock.pathname || '').replace(/\/+$/, '');
  const airlockBase = cleanAirlockPath ? `${parsedAirlock.origin}${cleanAirlockPath}` : `${parsedAirlock.origin}/`;
  const authorizeUrl = `${airlockBase}#${params.toString()}`;
  return {
    sessionToken,
    state,
    orderId: cleanOrder,
    authorizeUrl,
    memo,
    amount: amountStr,
    amountStroops: stroops.toString(),
    asset: cleanAsset,
    merchantDomain: norm.rootDomain,
    expiresAt: exp,
    allowLocalhost,
  };
}

/**
 * Inspect live merchant `.xlm` checkout configuration (`pay_origin`, compact `pay_config`,
 * CAP-0073 `>= 1.5 XLM` reserve, and `USDC` / `EURC` / `XLD` trustline readiness) via Soroban RPC.
 */
export async function inspectPayConfig(
  domain,
  {
    tld = 'xlm',
    registryId = REGISTRY_CONTRACT_ID,
    rpcUrls = DEFAULT_RPC_URLS,
    allowLocalhost = false,
    allowGracePeriod = false,
    nowSec = Math.floor(Date.now() / 1000),
    fetchImpl = globalThis.fetch,
  } = {}
) {
  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  const norm = normalizeDomainInput(domain, tld);
  const nodeBytes = await computeNodeAsync(norm.fullDomain, tld);

  const domainKey = makeRegistryKeyB64(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]),
    registryId
  );
  const domRes = await rpc.getLedgerEntries([domainKey]);
  const record = decodeDomainRecordEntry(domRes?.entries?.[0]);
  if (!record) {
    throw new XlmCheckoutError('DOMAIN_NOT_FOUND', `Domain '${norm.fullDomain}' was not found in Registry`);
  }
  if (record.status === DOMAIN_STATUS_LOCKED) {
    throw new XlmCheckoutError('DOMAIN_LOCKED', `Domain '${norm.fullDomain}' is suspended`);
  }
  const nowBig = BigInt(nowSec);
  if (record.expiresAt > 0n && nowBig > record.expiresAt) {
    if (!allowGracePeriod || nowBig > record.expiresAt + BigInt(GRACE_PERIOD_SEC)) {
      throw new XlmCheckoutError('DOMAIN_EXPIRED', `Domain '${norm.fullDomain}' has expired`);
    }
  }

  const rawPayOrigin = String(record.records?.pay_origin || '');
  const payOrigins = parseAndValidatePayOrigins(rawPayOrigin, { allowLocalhost });
  const payConfig = decodePayConfig(String(record.records?.pay_config || ''));

  const rails = resolveMerchantSettlementRails(record);
  const settlementAddress = rails.settlementAddress;
  const settlementClass = classifyStellarDestination(settlementAddress);
  const classicClass = rails.classicSettlementAddress
    ? classifyStellarDestination(rails.classicSettlementAddress)
    : null;
  const vaultClass = rails.vaultSettlementAddress
    ? classifyStellarDestination(rails.vaultSettlementAddress)
    : null;
  const isContractSettlement = settlementClass.kind === 'C' || settlementClass.kind === 'W';

  const ledgerKeys = [];
  const keySlotMap = {};
  const orderedSlots = [];
  const hasClassicAccountKey = Boolean(classicClass && (classicClass.kind === 'G' || classicClass.kind === 'M'));
  const hasVaultContractKey = Boolean(vaultClass && (vaultClass.kind === 'C' || vaultClass.kind === 'W'));

  if (hasClassicAccountKey) {
    const pubKey = Keypair.fromPublicKey(classicClass.baseAddress).xdrPublicKey();
    const accKey = xdr.LedgerKey.account(new xdr.LedgerKeyAccount({ accountId: pubKey })).toXDR('base64');
    keySlotMap.account = accKey;
    ledgerKeys.push(accKey);
    orderedSlots.push('account');
    for (const sym of ['USDC', 'EURC', 'XLD']) {
      const cfg = SETTLEMENT_ASSETS[sym];
      const tlKey = xdr.LedgerKey.trustline(
        new xdr.LedgerKeyTrustLine({
          accountId: pubKey,
          asset: new Asset(cfg.code, cfg.issuer).toTrustLineXDRObject(),
        })
      ).toXDR('base64');
      keySlotMap[sym] = tlKey;
      ledgerKeys.push(tlKey);
      orderedSlots.push(sym);
    }
  }
  if (hasVaultContractKey) {
    const instKey = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(vaultClass.baseAddress).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
      })
    ).toXDR('base64');
    keySlotMap.contractInstance = instKey;
    ledgerKeys.push(instKey);
    orderedSlots.push('contractInstance');
  }

  let accountInfo = { exists: false, balanceStroops: 0n };
  let vaultExists = false;
  const trustlines = {
    USDC: { exists: false, authorized: false, balanceStroops: 0n },
    EURC: { exists: false, authorized: false, balanceStroops: 0n },
    XLD: { exists: false, authorized: false, balanceStroops: 0n },
  };
  if (ledgerKeys.length > 0) {
    const batchRes = await rpc.getLedgerEntries(ledgerKeys);
    const entries = batchRes?.entries || [];
    const hasKeyProps = entries.some((e) => typeof e?.key === 'string');
    if (hasKeyProps) {
      const byKey = new Map(entries.filter((e) => e?.key).map((e) => [e.key, e]));
      if (hasClassicAccountKey) {
        accountInfo = decodeNativeXlmBalance(byKey.get(keySlotMap.account));
        trustlines.USDC = decodeTrustlineEntry(byKey.get(keySlotMap.USDC));
        trustlines.EURC = decodeTrustlineEntry(byKey.get(keySlotMap.EURC));
        trustlines.XLD = decodeTrustlineEntry(byKey.get(keySlotMap.XLD));
      }
      if (hasVaultContractKey) {
        vaultExists = Boolean(byKey.get(keySlotMap.contractInstance));
      }
    } else {
      orderedSlots.forEach((slot, idx) => {
        const entry = entries[idx];
        if (slot === 'account') accountInfo = decodeNativeXlmBalance(entry);
        else if (slot === 'USDC' || slot === 'EURC' || slot === 'XLD') trustlines[slot] = decodeTrustlineEntry(entry);
        else if (slot === 'contractInstance') vaultExists = Boolean(entry);
      });
    }
  }
  if (!hasClassicAccountKey && hasVaultContractKey) {
    accountInfo = { exists: vaultExists, balanceStroops: 0n };
  }

  const xlmReserveOk = hasClassicAccountKey
    ? accountInfo.balanceStroops >= MIN_MERCHANT_XLM_RESERVE_STROOPS
    : vaultExists;
  const readyForClassicCheckout =
    payOrigins.length > 0 &&
    hasClassicAccountKey &&
    accountInfo.exists &&
    accountInfo.balanceStroops >= MIN_MERCHANT_XLM_RESERVE_STROOPS &&
    (payConfig.vaultSweep ? trustlines.XLD.exists && trustlines.XLD.authorized : true);
  const readyForVaultCheckout = payOrigins.length > 0 && hasVaultContractKey && vaultExists;

  return {
    domain: norm.fullDomain,
    owner: record.owner,
    settlementAddress,
    settlementKind: settlementClass.kind,
    classicSettlementAddress: rails.classicSettlementAddress,
    vaultSettlementAddress: rails.vaultSettlementAddress,
    sodaxSettlementAddress: rails.sodaxSettlementAddress,
    dualRail: rails.dualRail,
    vaultExists: hasVaultContractKey ? vaultExists : undefined,
    contractExists: hasVaultContractKey ? vaultExists : (isContractSettlement ? vaultExists : undefined),
    status: record.status,
    expiresAt: record.expiresAt,
    payOrigins: payOrigins.map((p) => p.normalized),
    rawPayOrigin,
    payConfig,
    accountExists: accountInfo.exists,
    xlmBalanceStroops: accountInfo.balanceStroops,
    xlmReserveOk,
    trustlines,
    readyForClassicCheckout,
    readyForVaultCheckout,
    readyForCheckout: readyForClassicCheckout || readyForVaultCheckout,
  };
}

/**
 * Prepare Soroban Registry `set_records` call parameters to anchor `pay_origin`
 * (and optional single-slot compact `pay_config`).
 */
export async function buildSetPayOriginParams({
  domain,
  origins,
  callerAddress,
  payConfig = null,
  registryId = REGISTRY_CONTRACT_ID,
  allowLocalhost = false,
} = {}) {
  const norm = normalizeDomainInput(domain);
  if (!norm.isRoot) {
    throw new XlmCheckoutError('INVALID_DOMAIN', 'pay_origin must be set on the root .xlm domain');
  }
  const csv = Array.isArray(origins) ? origins.join(',') : String(origins || '');
  const parsed = parseAndValidatePayOrigins(csv, { allowLocalhost });
  if (parsed.length === 0) {
    throw new XlmCheckoutError('INVALID_PAY_ORIGIN_RECORD', 'At least one canonical https:// origin is required');
  }
  const canonicalCsv = parsed.map((p) => p.normalized).join(',');
  const nodeBytes = await computeNodeAsync(norm.rootDomain);
  const nodeHex = Array.from(nodeBytes, (b) => b.toString(16).padStart(2, '0')).join('');

  const records = [{ key: 'pay_origin', value: canonicalCsv }];
  if (payConfig) {
    records.push({ key: 'pay_config', value: encodePayConfig(payConfig) });
  }

  return {
    domain: norm.rootDomain,
    nodeHex,
    contractId: registryId,
    method: 'set_records',
    caller: callerAddress || '',
    origins: parsed.map((p) => p.normalized),
    records,
  };
}

function tryDecodeScAddressString(scVal) {
  try {
    return Address.fromScVal(scVal).toString();
  } catch {
    return null;
  }
}

function extractContractEventTransfer(rawEventB64) {
  let ev = null;
  try {
    ev = xdr.ContractEvent.fromXDR(rawEventB64, 'base64');
  } catch {
    try {
      const diag = xdr.DiagnosticEvent.fromXDR(rawEventB64, 'base64');
      if (!diag?.inSuccessfulContractCall) return null;
      ev = diag.event;
    } catch {
      return null;
    }
  }
  if (!ev || !ev.contractId?.value || !ev.body?.value) return null;
  const contractId = StrKey.encodeContract(ev.contractId.value);
  const v0 = ev.body.value;
  const topics = v0.topics || [];
  if (topics.length < 3) return null;
  let fnName = null;
  try {
    fnName = scValToNative(topics[0]);
  } catch {
    return null;
  }
  if (fnName !== 'transfer') return null;

  const fromAddr = tryDecodeScAddressString(topics[1]);
  const toAddr = tryDecodeScAddressString(topics[2]);
  if (!fromAddr || !toAddr) return null;

  let dataNative = null;
  try {
    dataNative = scValToNative(v0.data);
  } catch {
    return null;
  }

  let amountStroops = 0n;
  let toMuxedId = null;
  if (typeof dataNative === 'bigint' || typeof dataNative === 'number') {
    amountStroops = BigInt(dataNative);
  } else if (dataNative && typeof dataNative === 'object') {
    const map = dataNative instanceof Map ? Object.fromEntries(dataNative) : dataNative;
    if (map.amount !== undefined) amountStroops = BigInt(map.amount);
    if (map.to_muxed_id !== undefined && map.to_muxed_id !== null) {
      toMuxedId = BigInt(map.to_muxed_id);
    }
  }
  if (amountStroops <= 0n) return null;

  return {
    contractId,
    fromAddr,
    toAddr,
    amountStroops,
    toMuxedId,
  };
}

async function resolveReverseDomain(rpc, address, registryId = REGISTRY_CONTRACT_ID, nowSec = Math.floor(Date.now() / 1000)) {
  if (!address || !StrKey.isValidEd25519PublicKey(address)) return null;
  try {
    const revKey = makeRegistryKeyB64(
      xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('ReverseRecord'), new Address(address).toScVal()]),
      registryId
    );
    const revRes = await rpc.getLedgerEntries([revKey]);
    const entry = revRes?.entries?.[0];
    if (!entry?.xdr) return null;
    const d = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
    if (d.type !== 'contractData') return null;
    const nodeBytes = scValToNative(d.contractData.val);
    if (!(nodeBytes instanceof Uint8Array) || nodeBytes.length !== 32) return null;

    const domKey = makeRegistryKeyB64(
      xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]),
      registryId
    );
    const domRes = await rpc.getLedgerEntries([domKey]);
    const domRec = decodeDomainRecordEntry(domRes?.entries?.[0]);
    if (
      !domRec ||
      domRec.owner !== address ||
      domRec.status === DOMAIN_STATUS_LOCKED ||
      domRec.expiresAt <= 0n ||
      BigInt(nowSec) > domRec.expiresAt ||
      domRec.tokenId <= 0n
    ) {
      return null;
    }
    const nameCandidate = domRec.records?.domain || domRec.records?.name || domRec.records?.xlm || null;
    if (!nameCandidate) return null;
    const normRev = normalizeDomainInput(String(nameCandidate));
    if (!normRev.isRoot) return null;
    const expectedRevNode = await computeNodeAsync(normRev.rootDomain);
    if (!constantTimeEqual(expectedRevNode, nodeBytes)) return null;
    if (domRec.node?.length === 32 && !constantTimeEqual(expectedRevNode, domRec.node)) return null;
    return normRev.rootDomain;
  } catch {
    return null;
  }
}

/**
 * Soroban-RPC-first CAP-0067 checkout settlement verifier:
 *  - Multi-RPC failover (`getTransaction`)
 *  - Unwraps `FeeBumpTransaction`
 *  - Excludes classic `Operation.payment` accumulation when Protocol 23+ CAP-0067 `contractEventsXdr` is present (prevents 2x double-counting)
 *  - Computes net `BigInt` received by merchant (blocks atomic send-then-clawback)
 *  - Supports `MEMO_TEXT`, `M...`, and `W...` muxed correlation
 *  - Enforces atomic replay nullifier (`tx:<hash>`) and bidirectional `ReverseRecord` verification
 */
export async function verifyCheckoutSettlement({
  txHash,
  merchantDomain = '',
  merchantAddress = '',
  expectedAmount,
  expectedAsset = 'USDC',
  expectedOrderId = '',
  expectedMemo = '',
  expectedMuxedId = null,
  requireVaultSettlement = false,
  maxAgeSeconds = 3600,
  minCreatedAtSec = 0,
  sessionToken = '',
  sessionSecret = '',
  nullifierStore = null,
  networkPassphrase = MAINNET_PASSPHRASE,
  registryId = REGISTRY_CONTRACT_ID,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const cleanTxHash = String(txHash || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanTxHash)) {
    throw new XlmCheckoutError('INVALID_TX_HASH', 'txHash must be a 64-character hex string');
  }
  const cleanAsset = String(expectedAsset || 'USDC').trim().toUpperCase();
  const assetCfg = SETTLEMENT_ASSETS[cleanAsset];
  if (!assetCfg) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported settlement asset '${cleanAsset}'`);
  }
  const expectedStroops = parseAmountToStroops(expectedAmount, assetCfg.decimals);

  let effectiveMinCreatedAt = Number(minCreatedAtSec || 0);
  let sessionOrderId = '';
  if (sessionToken) {
    if (!sessionSecret) {
      throw new XlmCheckoutError('MISSING_SESSION_SECRET', 'sessionSecret is required when sessionToken is provided');
    }
    const session = await verifyCheckoutSessionToken(sessionToken, sessionSecret, { nowSec });
    sessionOrderId = String(session.orderId || '');
    if (expectedOrderId && session.orderId !== expectedOrderId) {
      throw new XlmCheckoutError('SESSION_ORDER_MISMATCH', 'Session token orderId does not match expectedOrderId');
    }
    if (session.asset && String(session.asset).toUpperCase() !== cleanAsset) {
      throw new XlmCheckoutError('SESSION_ASSET_MISMATCH', 'Session token asset does not match expectedAsset');
    }
    if (session.amountStroops && BigInt(session.amountStroops) !== expectedStroops) {
      throw new XlmCheckoutError('SESSION_AMOUNT_MISMATCH', 'Session token amount does not match expectedAmount');
    }
    if (session.iat) {
      effectiveMinCreatedAt = Math.max(effectiveMinCreatedAt, Number(session.iat) - 60);
    }
  }

  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });

  const explicitMerchantAddr = String(merchantAddress || '').trim();
  const resolvedDomain = merchantDomain ? normalizeDomainInput(merchantDomain).fullDomain : '';
  const candidateAddresses = [];
  if (explicitMerchantAddr) {
    if (requireVaultSettlement) {
      const explicitCls = classifyStellarDestination(explicitMerchantAddr);
      if (explicitCls.kind !== 'C' && explicitCls.kind !== 'W') {
        throw new XlmCheckoutError(
          'VAULT_NOT_CONFIGURED',
          `requireVaultSettlement=true requires a C... or W... vault merchantAddress (got '${explicitCls.kind}')`
        );
      }
    }
    candidateAddresses.push(explicitMerchantAddr);
  } else {
    if (!resolvedDomain) {
      throw new XlmCheckoutError('MERCHANT_REQUIRED', 'Either merchantAddress or merchantDomain must be provided');
    }
    const cfg = await inspectPayConfig(resolvedDomain, { registryId, rpcUrls, fetchImpl, nowSec });
    if (requireVaultSettlement) {
      if (!cfg.vaultSettlementAddress) {
        throw new XlmCheckoutError(
          'VAULT_NOT_CONFIGURED',
          `Domain '${resolvedDomain}' has no valid pay_vault_address (or C.../W... pay_address) configured`
        );
      }
      candidateAddresses.push(cfg.vaultSettlementAddress);
    } else {
      for (const addr of [cfg.vaultSettlementAddress, cfg.classicSettlementAddress]) {
        if (addr && !candidateAddresses.includes(addr)) candidateAddresses.push(addr);
      }
      if (candidateAddresses.length === 0 && (cfg.settlementAddress || cfg.owner)) {
        candidateAddresses.push(cfg.settlementAddress || cfg.owner);
      }
    }
  }
  const candidates = [];
  const seenBase = new Set();
  for (const addr of candidateAddresses) {
    const cls = classifyStellarDestination(addr);
    if (seenBase.has(cls.baseAddress)) continue;
    seenBase.add(cls.baseAddress);
    candidates.push({
      cls,
      baseAddress: cls.baseAddress,
      isContract: cls.kind === 'C' || cls.kind === 'W',
      netReceivedStroops: 0n,
      observedMuxedIds: [],
      receivedByMuxedId: new Map(),
      payerAddress: '',
    });
  }
  const candidateByBase = new Map(candidates.map((c) => [c.baseAddress, c]));

  const txRes = await rpc.getTransaction(cleanTxHash);
  if (!txRes || txRes.status !== 'SUCCESS') {
    throw new XlmCheckoutError(
      'TX_NOT_CONFIRMED',
      `Transaction ${cleanTxHash} is not in SUCCESS state (status: ${txRes?.status || 'NOT_FOUND'})`
    );
  }
  const createdAtSec = Number(txRes.createdAt || 0);
  if ((maxAgeSeconds > 0 || effectiveMinCreatedAt > 0) && (!Number.isFinite(createdAtSec) || createdAtSec <= 0)) {
    throw new XlmCheckoutError('TX_TIMESTAMP_MISSING', 'Transaction timestamp is missing or invalid for age/session verification');
  }
  if (maxAgeSeconds > 0 && Number(nowSec) - createdAtSec > Number(maxAgeSeconds)) {
    throw new XlmCheckoutError('TX_TOO_OLD', 'Transaction timestamp exceeds maximum allowed settlement age');
  }
  if (effectiveMinCreatedAt > 0 && createdAtSec < effectiveMinCreatedAt) {
    throw new XlmCheckoutError('TX_PREDATES_SESSION', 'Transaction timestamp predates checkout session creation');
  }

  // Flatten 2D contractEventsXdr (`string[][]` in @stellar/stellar-sdk@17.4.0) first.
  // Protocol 23+ CAP-0067 emits SEP-41 SAC transfer events for classic Operation.payment too;
  // check parsed events matching `assetCfg.sacId` so unrelated contract events never suppress classic ops.
  const raw2d = txRes.events?.contractEventsXdr || [];
  const flatEvents = (Array.isArray(raw2d) ? raw2d.flat() : []).filter((b64) => typeof b64 === 'string' && b64.length > 0);
  const parsedSacEvents = flatEvents
    .map((b64) => extractContractEventTransfer(b64))
    .filter((ev) => ev && ev.contractId === assetCfg.sacId);
  const hasMatchingSacEvents = parsedSacEvents.length > 0;

  let memoText = '';
  let feePayerAddress = '';

  if (txRes.envelopeXdr) {
    const parsed = TransactionBuilder.fromXDR(txRes.envelopeXdr, networkPassphrase);
    const innerTx = parsed instanceof FeeBumpTransaction ? parsed.innerTransaction : parsed;
    feePayerAddress = parsed instanceof FeeBumpTransaction
      ? String(parsed.feeSource || innerTx.source || '')
      : String(innerTx.source || '');

    if (innerTx.memo?.type === 'text' && innerTx.memo.value) {
      try {
        memoText = asciiDecoder.decode(
          innerTx.memo.value instanceof Uint8Array
            ? innerTx.memo.value
            : Uint8Array.from(innerTx.memo.value)
        );
      } catch {
        memoText = '';
      }
    }

    for (const op of innerTx.operations || []) {
      const isDirectPayment = op.type === 'payment';
      const isStrictReceivePath = op.type === 'pathPaymentStrictReceive';
      if (!isDirectPayment && !isStrictReceivePath) continue;
      const opAsset = isStrictReceivePath ? op.destAsset : op.asset;
      const opAmount = isStrictReceivePath ? op.destAmount : op.amount;
      const assetMatches = assetCfg.issuer === null
        ? opAsset?.isNative?.()
        : opAsset?.code === assetCfg.code && opAsset?.issuer === assetCfg.issuer;
      if (!assetMatches) continue;

      const opSource = String(op.source || innerTx.source || '');
      const destInfo = classifyStellarDestination(op.destination);
      const sourceInfo = opSource ? classifyStellarDestination(opSource) : null;
      const amtStroops = parseAmountToStroops(opAmount, assetCfg.decimals);

      const destCand = candidateByBase.get(destInfo.baseAddress);
      if (destCand && destInfo.isMuxed && destInfo.muxedId !== null) {
        if (!destCand.observedMuxedIds.includes(destInfo.muxedId)) {
          destCand.observedMuxedIds.push(destInfo.muxedId);
        }
        if (!hasMatchingSacEvents && (!sourceInfo || sourceInfo.baseAddress !== destCand.baseAddress)) {
          destCand.receivedByMuxedId.set(
            destInfo.muxedId,
            (destCand.receivedByMuxedId.get(destInfo.muxedId) || 0n) + amtStroops
          );
        }
      }
      if (destCand && !destCand.payerAddress && sourceInfo) {
        destCand.payerAddress = sourceInfo.baseAddress;
      }

      if (!hasMatchingSacEvents) {
        if (destCand && (!sourceInfo || sourceInfo.baseAddress !== destCand.baseAddress)) {
          destCand.netReceivedStroops += amtStroops;
        }
        const srcCand = sourceInfo ? candidateByBase.get(sourceInfo.baseAddress) : null;
        if (srcCand && destInfo.baseAddress !== srcCand.baseAddress) {
          srcCand.netReceivedStroops -= amtStroops;
        }
      }
    }
  }

  for (const ev of parsedSacEvents) {
    const fromInfo = classifyStellarDestination(ev.fromAddr);
    const toInfo = classifyStellarDestination(ev.toAddr);

    const toCand = candidateByBase.get(toInfo.baseAddress);
    if (toCand && fromInfo.baseAddress !== toCand.baseAddress) {
      toCand.netReceivedStroops += ev.amountStroops;
      const muxId = toInfo.isMuxed ? toInfo.muxedId : ev.toMuxedId;
      if (muxId !== null && muxId !== undefined) {
        if (!toCand.observedMuxedIds.includes(muxId)) toCand.observedMuxedIds.push(muxId);
        toCand.receivedByMuxedId.set(
          muxId,
          (toCand.receivedByMuxedId.get(muxId) || 0n) + ev.amountStroops
        );
      }
      if (!toCand.payerAddress || toCand.payerAddress === feePayerAddress) toCand.payerAddress = fromInfo.baseAddress;
    }
    const fromCand = candidateByBase.get(fromInfo.baseAddress);
    if (fromCand && toInfo.baseAddress !== fromCand.baseAddress) {
      fromCand.netReceivedStroops -= ev.amountStroops;
    }
  }

  // Evaluate each candidate independently (NEVER sum across C... and G...!).
  // Rail-lock correlation: C.../W... vaults MUST match CAP-0067 `to_muxed_id === wantMuxed`
  // (outer MEMO_TEXT alone is rejected for contracts). Classic G.../M... accepts MEMO_TEXT or M... muxedId.
  const targetMemo = expectedMemo ? formatOrderMemo(expectedMemo) : (expectedOrderId ? formatOrderMemo(expectedOrderId) : '');
  const railCandidates = requireVaultSettlement ? candidates.filter((c) => c.isContract) : candidates;
  const amountQualified = railCandidates.filter((c) => c.netReceivedStroops >= expectedStroops);
  if (amountQualified.length === 0) {
    const bestNet = railCandidates.reduce((max, c) => (c.netReceivedStroops > max ? c.netReceivedStroops : max), 0n);
    throw new XlmCheckoutError(
      'INSUFFICIENT_SETTLEMENT',
      `Net received ${formatStroopsToDecimal(bestNet, assetCfg.decimals)} ${cleanAsset} is less than required ${formatStroopsToDecimal(expectedStroops, assetCfg.decimals)} ${cleanAsset}`
    );
  }

  const matched = amountQualified.find((c) => {
    let wantMuxed = expectedMuxedId !== null && expectedMuxedId !== undefined ? BigInt(expectedMuxedId) : null;
    if (wantMuxed === null) {
      if (c.cls.kind === 'W' && c.cls.muxedId !== null) {
        wantMuxed = c.cls.muxedId;
      } else if (targetMemo) {
        wantMuxed = BigInt(deriveOrderMuxedId(targetMemo));
      }
    }
    if (!targetMemo && wantMuxed === null) return true;
    // Block same-tx 1-stroop muxed-ID spoofing on omnibus contracts: require the full
    // expectedStroops to be received specifically with `to_muxed_id === wantMuxed`
    // in addition to the vault's netReceivedStroops >= expectedStroops solvency check.
    const muxMatches = wantMuxed !== null
      ? (c.isContract
        ? (c.receivedByMuxedId.get(wantMuxed) || 0n) >= expectedStroops
        : c.observedMuxedIds.includes(wantMuxed))
      : false;
    if (c.isContract) {
      return muxMatches;
    }
    const memoMatches = targetMemo ? memoText === targetMemo : false;
    return memoMatches || muxMatches;
  });

  if (!matched) {
    const firstCand = amountQualified[0];
    const wantMuxed = expectedMuxedId !== null && expectedMuxedId !== undefined
      ? BigInt(expectedMuxedId)
      : (firstCand.cls.kind === 'W' && firstCand.cls.muxedId !== null
        ? firstCand.cls.muxedId
        : (targetMemo ? BigInt(deriveOrderMuxedId(targetMemo)) : null));
    throw new XlmCheckoutError(
      'ORDER_CORRELATION_MISMATCH',
      `Settlement correlation failed: expected ${firstCand.isContract ? `CAP-0067 muxed ID '${wantMuxed}' with >= ${formatStroopsToDecimal(expectedStroops, assetCfg.decimals)} ${cleanAsset}` : `memo '${targetMemo}' or muxed ID '${wantMuxed}'`}, got memo='${memoText}'`
    );
  }

  const merchantBaseAddress = matched.baseAddress;
  const payerAddress = matched.payerAddress || feePayerAddress;
  const netReceivedStroops = matched.netReceivedStroops;
  const observedMuxedIds = matched.observedMuxedIds;
  const settledRail = matched.isContract ? 'vault' : 'classic';

  if (nullifierStore && typeof nullifierStore.claim === 'function') {
    const claimed = await nullifierStore.claim(`tx:${cleanTxHash}`, {
      orderId: expectedOrderId,
      amountStroops: netReceivedStroops.toString(),
      asset: cleanAsset,
      claimedAt: Number(nowSec),
    });
    if (!claimed) {
      throw new XlmCheckoutError('REPLAY_DETECTED', `Transaction ${cleanTxHash} has already been settled for an order`);
    }
  }

  const payerXlmDomain = await resolveReverseDomain(rpc, payerAddress, registryId, nowSec);

  const result = {
    verified: true,
    orderId: expectedOrderId || sessionOrderId || null,
    txHash: cleanTxHash,
    merchantDomain: resolvedDomain || null,
    merchantAddress: merchantBaseAddress,
    settledRail,
    payerAddress,
    feePayerAddress: feePayerAddress || payerAddress,
    payerXlmDomain,
    asset: cleanAsset,
    netReceivedStroops,
    netReceivedAmount: formatStroopsToDecimal(netReceivedStroops, assetCfg.decimals),
    memo: memoText,
    observedMuxedIds,
    ledger: Number(txRes.ledger || 0),
    createdAt: createdAtSec,
  };
  Object.defineProperty(result, 'toJSON', {
    enumerable: false,
    value() {
      return {
        ...this,
        netReceivedStroops:
          typeof this.netReceivedStroops === 'bigint' ? this.netReceivedStroops.toString() : this.netReceivedStroops,
        observedMuxedIds: Array.isArray(this.observedMuxedIds)
          ? this.observedMuxedIds.map((v) => (typeof v === 'bigint' ? v.toString() : v))
          : this.observedMuxedIds,
      };
    },
  });
  return result;
}

/**
 * 3-Hop Zero-Escrow Proof for Cross-Network SODAX Settlements:
 *   1. Verify HMAC-signed merchant checkout session token (mandatory unless allowStatelessInspection)
 *   2. Verify SODAX intent filled, matching merchant G... recipient, output SAC asset, dstChain, & fail-closed Sonic Hub (146) relay packet
 *   3. Verify actual Stellar finality on Soroban RPC (`verifyCheckoutSettlement`, without MEMO_TEXT requirement)
 *   4. Atomically claim both `intent:<intentHash>` and `tx:<authoritativeDstTxHash>` nullifiers
 */
export async function verifyCrossChainSodaxSettlement({
  sessionToken,
  sessionSecret,
  allowStatelessInspection = false,
  allowExpiredSessionForPending = false,
  pendingDeadlineSec = null,
  intentHash,
  dstTxHash,
  nullifierStore = null,
  merchantDomain = '',
  merchantAddress = '',
  expectedAmount,
  expectedAsset = 'USDC',
  expectedOrderId = '',
  sodaxApiUrl = DEFAULT_SODAX_API_URL,
  sonicRpcUrl = DEFAULT_SONIC_RPC_URL,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const cleanIntent = String(intentHash || '').trim().toLowerCase();
  if (!cleanIntent || !/^0x[0-9a-f]{64}$/.test(cleanIntent)) {
    throw new XlmCheckoutError('INVALID_INTENT_HASH', 'intentHash must be a 32-byte 0x-prefixed hex hash');
  }

  let session = null;
  if (sessionToken || !allowStatelessInspection) {
    if (!sessionToken) {
      throw new XlmCheckoutError('MISSING_SESSION_TOKEN', 'sessionToken is required unless allowStatelessInspection is enabled');
    }
    if (!sessionSecret) {
      throw new XlmCheckoutError('MISSING_SESSION_SECRET', 'sessionSecret is required to verify sessionToken');
    }
    session = await verifyCheckoutSessionToken(sessionToken, sessionSecret, {
      nowSec,
      ignoreExpiry: Boolean(allowExpiredSessionForPending),
    });
    if (allowExpiredSessionForPending) {
      const hardCap = Number(session.iat || 0) + BITCOIN_DEADLINE_SEC;
      const effectiveDeadline = pendingDeadlineSec
        ? Math.min(Number(pendingDeadlineSec), hardCap)
        : hardCap;
      if (Number(nowSec) > effectiveDeadline) {
        throw new XlmCheckoutError('SESSION_EXPIRED', 'Pending checkout reconciliation deadline has expired');
      }
    }
    if (expectedOrderId && session.orderId !== expectedOrderId) {
      throw new XlmCheckoutError('SESSION_ORDER_MISMATCH', 'Session token orderId does not match expectedOrderId');
    }
    if (expectedAsset && session.asset && String(expectedAsset).trim().toUpperCase() !== String(session.asset).toUpperCase()) {
      throw new XlmCheckoutError('SESSION_ASSET_MISMATCH', 'Session token asset does not match expectedAsset');
    }
    if (merchantDomain && session.merchantDomain) {
      const normCallerDomain = normalizeDomainInput(merchantDomain).rootDomain;
      if (normCallerDomain !== String(session.merchantDomain).toLowerCase()) {
        throw new XlmCheckoutError('SESSION_DOMAIN_MISMATCH', 'Session token merchantDomain does not match caller domain');
      }
    }
  }

  const effectiveAmount = session?.amount ?? expectedAmount;
  const effectiveAsset = String(session?.asset || expectedAsset || 'USDC').trim().toUpperCase();
  const effectiveDomain = merchantDomain || session?.merchantDomain || '';
  const effectiveOrderId = session?.orderId || expectedOrderId || '';
  const minCreatedAtSec = session?.iat ? Number(session.iat) - 60 : 0;

  const assetCfg = SETTLEMENT_ASSETS[effectiveAsset];
  if (!assetCfg) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported settlement asset '${effectiveAsset}'`);
  }
  if (session && expectedAmount !== undefined && expectedAmount !== null && String(expectedAmount).trim() !== '') {
    const callerExpectedStroops = parseAmountToStroops(expectedAmount, assetCfg.decimals);
    if (session.amountStroops && BigInt(session.amountStroops) !== callerExpectedStroops) {
      throw new XlmCheckoutError('SESSION_AMOUNT_MISMATCH', 'Session token amount does not match expectedAmount');
    }
  }

  let resolvedMerchantAddr = String(merchantAddress || '').trim();
  if (!resolvedMerchantAddr) {
    if (!effectiveDomain) {
      throw new XlmCheckoutError('MERCHANT_REQUIRED', 'Either merchantAddress or merchantDomain must be provided');
    }
    const cfg = await inspectPayConfig(effectiveDomain, { rpcUrls, fetchImpl, nowSec });
    resolvedMerchantAddr = cfg.sodaxSettlementAddress || '';
    if (!resolvedMerchantAddr) {
      throw new XlmCheckoutError(
        'INVALID_SODAX_DESTINATION',
        `Domain '${effectiveDomain}' has no classic un-muxed G... address for SODAX cross-chain settlement`
      );
    }
  }
  const merchantBaseAddress = assertSodaxSafeDestination(resolvedMerchantAddr);

  // Hop 2: Verify SODAX solver intent (`/v1/be/intent/:hash`, falling back to legacy `/intent/:hash` mocks)
  const baseSodax = String(sodaxApiUrl || DEFAULT_SODAX_API_URL).replace(/\/+$/, '');
  const beIntentUrl = `${baseSodax}/be/intent/${encodeURIComponent(cleanIntent)}`;
  let statusRes = await fetchImpl(beIntentUrl, { headers: { Accept: 'application/json' } });
  if (statusRes.status === 404 || statusRes.status === 405) {
    statusRes = await fetchImpl(`${baseSodax}/intent/${encodeURIComponent(cleanIntent)}`, {
      headers: { Accept: 'application/json' },
    });
  }
  if (!statusRes.ok) {
    throw new XlmCheckoutError('SODAX_INTENT_LOOKUP_FAILED', `SODAX intent lookup returned HTTP ${statusRes.status}`);
  }
  const intentData = await statusRes.json();
  const intentEvents = Array.isArray(intentData?.events) ? intentData.events : [];
  const filledEvent = intentEvents.find(
    (ev) => String(ev?.eventType || '').toLowerCase() === 'intent-filled'
  );
  const intentState = String(intentData?.status || intentData?.state || '').toLowerCase();
  const filledOk =
    ['filled', 'solved', 'completed', 'settled', 'executed'].includes(intentState) ||
    intentData?.filled === true ||
    (intentData?.open === false && Boolean(filledEvent));
  if (!filledOk) {
    throw new XlmCheckoutError('INTENT_NOT_FILLED', `SODAX intent ${cleanIntent} is not yet filled (status: ${intentState || 'unknown'})`);
  }

  const intentRecipient = decodeSodaxStellarAddress(
    intentData?.dstAddress || intentData?.recipient || intentData?.intent?.dstAddress || ''
  );
  let intentRecipientBase = '';
  try {
    if (intentRecipient) intentRecipientBase = classifyStellarDestination(intentRecipient).baseAddress;
  } catch {
    intentRecipientBase = '';
  }
  if (!intentRecipientBase || intentRecipientBase !== merchantBaseAddress) {
    throw new XlmCheckoutError('INTENT_RECIPIENT_MISMATCH', 'SODAX intent recipient does not match merchant address');
  }

  const intentOutputToken = String(
    intentData?.outputToken || intentData?.dstToken || intentData?.intent?.outputToken || ''
  ).trim();
  const allowedOutputTokens = [assetCfg.sacId.toLowerCase(), assetCfg.code.toLowerCase()];
  if (assetCfg.hubAsset) {
    allowedOutputTokens.push(assetCfg.hubAsset.toLowerCase());
  }
  if (assetCfg.issuer) {
    allowedOutputTokens.push(`${assetCfg.code}:${assetCfg.issuer}`.toLowerCase());
  }
  if (!intentOutputToken || !allowedOutputTokens.includes(intentOutputToken.toLowerCase())) {
    throw new XlmCheckoutError(
      'INTENT_ASSET_MISMATCH',
      `SODAX intent output token '${intentOutputToken || '(missing)'}' does not match ${effectiveAsset}`
    );
  }

  const intentDstChain = intentData?.dstChain ?? intentData?.dstChainId ?? intentData?.intent?.dstChain;
  if (intentDstChain !== undefined && intentDstChain !== null && String(intentDstChain).trim() !== '') {
    const normDstChain = String(intentDstChain).trim().toLowerCase();
    if (normDstChain !== '27' && normDstChain !== 'stellar') {
      throw new XlmCheckoutError('INTENT_CHAIN_MISMATCH', `SODAX intent dstChain '${intentDstChain}' is not Stellar`);
    }
  }

  // Check Sonic Hub relay correlation if packet hash is attached (`chainId = '146'`, NOT 'stellar' 27)
  let relayJson = null;
  const hubTxHash = intentData?.hubTxHash || intentData?.txHash || filledEvent?.txHash || '';
  if (hubTxHash && sonicRpcUrl) {
    let relayRes;
    try {
      relayRes = await fetchImpl(`${baseSodax}/relay`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          action: 'get_transaction_packets',
          params: { chain_id: SONIC_HUB_CHAIN_ID, tx_hash: hubTxHash },
        }),
      });
      if (relayRes && (relayRes.status === 404 || relayRes.status === 405)) {
        relayRes = await fetchImpl(
          `${baseSodax}/relay/packets/${SONIC_HUB_CHAIN_ID}/${encodeURIComponent(hubTxHash)}`,
          { headers: { Accept: 'application/json' } }
        );
      }
    } catch (err) {
      throw new XlmCheckoutError(
        'SONIC_HUB_RELAY_UNAVAILABLE',
        `Failed to query Sonic Hub relay packet: ${err?.message || 'network error'}`
      );
    }
    if (!relayRes || !relayRes.ok) {
      throw new XlmCheckoutError(
        'SONIC_HUB_RELAY_UNAVAILABLE',
        `Sonic Hub relay packet lookup returned HTTP ${relayRes?.status || 'error'}`
      );
    }
    try {
      relayJson = await relayRes.json();
    } catch {
      throw new XlmCheckoutError('SONIC_HUB_RELAY_UNAVAILABLE', 'Sonic Hub relay packet response was not valid JSON');
    }
    const packetObj = Array.isArray(relayJson?.packets) ? relayJson.packets[0] : (Array.isArray(relayJson) ? relayJson[0] : relayJson);
    const relayState = String(packetObj?.status || relayJson?.status || '').toLowerCase();
    if (packetObj?.reverted === true || relayJson?.reverted === true || relayState === 'reverted' || relayState === 'failed') {
      throw new XlmCheckoutError('SONIC_HUB_PACKET_REVERTED', 'SODAX Sonic Hub relay packet reported a revert or failure');
    }
    relayJson = packetObj || relayJson;
  }

  const rawDstTxHash = String(
    intentData?.dstTxHash ||
      intentData?.destinationTxHash ||
      relayJson?.dst_tx_hash ||
      relayJson?.dstTxHash ||
      filledEvent?.dstTxHash ||
      ''
  ).trim();
  const authoritativeDstTxHash = rawDstTxHash.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(authoritativeDstTxHash)) {
    throw new XlmCheckoutError(
      'MISSING_INTENT_DST_TX',
      'SODAX intent did not provide a valid 64-hex destination Stellar transaction hash'
    );
  }
  const cleanCallerDstTx = String(dstTxHash || '').trim().toLowerCase();
  if (cleanCallerDstTx && cleanCallerDstTx !== authoritativeDstTxHash) {
    throw new XlmCheckoutError(
      'DST_TX_HASH_MISMATCH',
      'Submitted dstTxHash does not match authoritative SODAX intent destination transaction hash'
    );
  }

  const settlement = await verifyCheckoutSettlement({
    txHash: authoritativeDstTxHash,
    merchantDomain: effectiveDomain,
    merchantAddress: resolvedMerchantAddr,
    expectedAmount: effectiveAmount,
    expectedAsset: effectiveAsset,
    expectedOrderId: '',
    expectedMemo: '',
    expectedMuxedId: null,
    minCreatedAtSec,
    nullifierStore: null,
    rpcUrls,
    fetchImpl,
    nowSec,
  });

  if (nullifierStore && typeof nullifierStore.claimAtomic === 'function') {
    const claimedAll = await nullifierStore.claimAtomic(
      [`intent:${cleanIntent}`, `tx:${authoritativeDstTxHash}`],
      {
        intentHash: cleanIntent,
        dstTxHash: authoritativeDstTxHash,
        orderId: effectiveOrderId,
        claimedAt: Number(nowSec),
      }
    );
    if (!claimedAll) {
      throw new XlmCheckoutError('REPLAY_DETECTED', `SODAX intent ${cleanIntent} or tx ${authoritativeDstTxHash} has already been consumed`);
    }
  } else if (nullifierStore && typeof nullifierStore.claim === 'function') {
    const claimedIntent = await nullifierStore.claim(`intent:${cleanIntent}`, {
      dstTxHash: authoritativeDstTxHash,
      orderId: effectiveOrderId,
      claimedAt: Number(nowSec),
    });
    if (!claimedIntent) {
      throw new XlmCheckoutError('REPLAY_DETECTED', `SODAX intent ${cleanIntent} has already been consumed`);
    }
    const claimedTx = await nullifierStore.claim(`tx:${authoritativeDstTxHash}`, {
      intentHash: cleanIntent,
      orderId: effectiveOrderId,
      claimedAt: Number(nowSec),
    });
    if (!claimedTx) {
      throw new XlmCheckoutError('REPLAY_DETECTED', `Destination tx ${authoritativeDstTxHash} has already been consumed`);
    }
  }

  return {
    verified: true,
    orderId: effectiveOrderId || null,
    intentHash: cleanIntent,
    sonicHubChainId: SONIC_HUB_CHAIN_ID,
    intentData,
    settlement,
  };
}

async function simulateAndAssembleSorobanTx(rpc, baseTx, { maxResourceFeeStroops = 2_000_000n } = {}) {
  const rawSim = await rpc.simulateTransaction(baseTx.toXDR());
  const sim = rawSim && typeof rawSim === 'object' ? parseRawSimulation(rawSim) : null;
  if (!sim || rawSim?.error || SorobanRpcApi.isSimulationError(sim)) {
    throw new XlmCheckoutError(
      'SIMULATION_FAILED',
      `Soroban transaction simulation failed: ${rawSim?.error || sim?.error || 'unknown simulation error'}`
    );
  }
  if (SorobanRpcApi.isSimulationRestore(sim) || rawSim?.restorePreamble) {
    throw new XlmCheckoutError(
      'RESTORE_REQUIRED',
      'Soroban transaction requires archived state restoration before execution'
    );
  }
  if (!SorobanRpcApi.isSimulationSuccess(sim)) {
    throw new XlmCheckoutError('SIMULATION_FAILED', 'Soroban transaction simulation did not succeed');
  }
  const minResourceFee = BigInt(sim.minResourceFee || rawSim?.minResourceFee || '0');
  const maxFeeBig = BigInt(maxResourceFeeStroops ?? 2_000_000n);
  if (minResourceFee > maxFeeBig) {
    throw new XlmCheckoutError(
      'EXCESSIVE_RESOURCE_FEE',
      `Simulated Soroban resource fee (${minResourceFee} stroops) exceeds ceiling (${maxFeeBig} stroops)`
    );
  }
  return assembleTransaction(baseTx, sim).build();
}

/**
 * Prepare unsigned Soroban `DepositRouter::public_deposit` transaction for 100% Vault V4 (`XLD`) settlement.
 */
export async function createVaultAutoSweepTx({
  payerAddress,
  merchantAddress,
  asset = 'USDC',
  amount,
  minUstryOut = '0.01',
  swapsChain = [],
  depositRouterId = DEPOSIT_ROUTER_CONTRACT_ID,
  networkPassphrase = MAINNET_PASSPHRASE,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  simulate = true,
  maxResourceFeeStroops = 2_000_000n,
} = {}) {
  const cleanPayer = classifyStellarDestination(payerAddress);
  if (cleanPayer.kind !== 'G') {
    throw new XlmCheckoutError('INVALID_PAYER', 'payerAddress must be a G... account for Soroban public_deposit');
  }
  const cleanMerch = classifyStellarDestination(merchantAddress);
  const assetCfg = SETTLEMENT_ASSETS[String(asset || 'USDC').toUpperCase()];
  if (!assetCfg || assetCfg.code === 'XLD') {
    throw new XlmCheckoutError('UNSUPPORTED_SWEEP_ASSET', 'Auto-sweep supports USDC, XLM, or EURC into XLD');
  }

  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  const seq = await fetchAccountSequenceFromRpc(rpc, cleanPayer.address);
  const account = new Account(cleanPayer.address, seq);

  const amountStroops = parseAmountToStroops(amount, assetCfg.decimals);
  const minOutStroops = parseAmountToStroops(minUstryOut, 7);
  const router = new Contract(depositRouterId);

  const swapsVecScVal = xdr.ScVal.scvVec(
    (Array.isArray(swapsChain) ? swapsChain : []).map((hop) => xdr.ScVal.fromXDR(hop, 'base64'))
  );

  const op = router.call(
    'public_deposit',
    new Address(cleanPayer.address).toScVal(),
    new Address(cleanMerch.baseAddress).toScVal(),
    swapsVecScVal,
    new Address(assetCfg.sacId).toScVal(),
    nativeToScVal(amountStroops, { type: 'i128' }),
    nativeToScVal(minOutStroops, { type: 'i128' })
  );

  const baseTx = new TransactionBuilder(account, {
    fee: '100000',
    networkPassphrase,
  })
    .addOperation(op)
    .setTimeout(120)
    .build();

  const finalTx = simulate
    ? await simulateAndAssembleSorobanTx(rpc, baseTx, { maxResourceFeeStroops })
    : baseTx;

  return {
    unsignedXdr: finalTx.toXDR(),
    depositRouterId,
    payer: cleanPayer.address,
    recipient: cleanMerch.baseAddress,
    asset: assetCfg.code,
    amountStroops: amountStroops.toString(),
  };
}

/**
 * Build an unsigned Stellar refund XDR back to the buyer (`G...`/`M...` via classic `Operation.payment`,
 * or `C...`/`W...` via Protocol 23+/30 Soroban SAC `transfer` with CAP-0084 muxed contract ID).
 */
export async function createRefundXdr({
  merchantAddress,
  buyerAddress,
  amount,
  asset = 'USDC',
  memo = '',
  muxedId = null,
  sequence = '0',
  networkPassphrase = MAINNET_PASSPHRASE,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  simulate = true,
  maxResourceFeeStroops = 2_000_000n,
} = {}) {
  const merch = classifyStellarDestination(merchantAddress);
  if (merch.kind !== 'G') {
    throw new XlmCheckoutError('INVALID_MERCHANT_ADDRESS', 'Refund source merchantAddress must be a G... key');
  }
  const buyer = classifyStellarDestination(buyerAddress);
  const assetCfg = SETTLEMENT_ASSETS[String(asset || 'USDC').toUpperCase()];
  if (!assetCfg) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported refund asset '${asset}'`);
  }

  const stroops = parseAmountToStroops(amount, assetCfg.decimals);
  const amountStr = formatStroopsToDecimal(stroops, assetCfg.decimals);
  const rpc = (String(sequence || '0') === '0' || (simulate && (buyer.kind === 'C' || buyer.kind === 'W')))
    ? createSorobanRpcClient({ rpcUrls, fetchImpl })
    : null;
  let seqNum = String(sequence || '0');
  if (seqNum === '0') {
    seqNum = await fetchAccountSequenceFromRpc(rpc, merch.address);
  }

  if (buyer.kind === 'C' || buyer.kind === 'W') {
    if (!assetCfg.sacId) {
      throw new XlmCheckoutError('UNSUPPORTED_SAC_ASSET', `Soroban SAC refund is unavailable for asset '${assetCfg.code}'`);
    }
    let targetDest = buyer.address;
    let resolvedMuxedId = buyer.muxedId !== null ? buyer.muxedId.toString() : null;
    if (buyer.kind === 'C') {
      if (muxedId !== null && muxedId !== undefined && String(muxedId).trim() !== '') {
        targetDest = encodeMuxedContractAddress(buyer.baseAddress, String(muxedId).trim());
        resolvedMuxedId = classifyStellarDestination(targetDest).muxedId?.toString() || String(muxedId).trim();
      } else if (memo) {
        resolvedMuxedId = deriveOrderMuxedId(formatOrderMemo(memo));
        targetDest = encodeMuxedContractAddress(buyer.baseAddress, resolvedMuxedId);
      }
    }
    const sac = new Contract(assetCfg.sacId);
    const baseTx = new TransactionBuilder(new Account(merch.address, seqNum), {
      fee: '100000',
      networkPassphrase,
    })
      .addOperation(
        sac.call(
          'transfer',
          new Address(merch.address).toScVal(),
          new Address(targetDest).toScVal(),
          nativeToScVal(stroops, { type: 'i128' })
        )
      )
      .setTimeout(300)
      .build();
    const finalTx = simulate
      ? await simulateAndAssembleSorobanTx(rpc, baseTx, { maxResourceFeeStroops })
      : baseTx;
    return {
      unsignedXdr: finalTx.toXDR(),
      amount: amountStr,
      asset: assetCfg.code,
      destination: buyer.address,
      muxedDestination: targetDest !== buyer.baseAddress ? targetDest : null,
      muxedId: resolvedMuxedId,
      rail: 'soroban_sac',
      sacId: assetCfg.sacId,
    };
  }

  const stellarAsset = assetCfg.issuer === null ? Asset.native() : new Asset(assetCfg.code, assetCfg.issuer);
  const builder = new TransactionBuilder(new Account(merch.address, seqNum), {
    fee: '10000',
    networkPassphrase,
  }).addOperation(
    Operation.payment({
      destination: buyer.address,
      asset: stellarAsset,
      amount: amountStr,
    })
  );
  if (memo) {
    builder.addMemo(Memo.text(formatOrderMemo(memo)));
  }
  const tx = builder.setTimeout(300).build();
  return {
    unsignedXdr: tx.toXDR(),
    amount: amountStr,
    asset: assetCfg.code,
    destination: buyer.address,
    rail: 'stellar_classic',
  };
}

function sanitizeHttpAuthParamValue(raw) {
  return String(raw ?? '').replace(/[\r\n"]/g, '').trim();
}

/**
 * Build a multi-chain x402 v2 (`PAYMENT-REQUIRED`) + `@stellar/mpp` (`WWW-Authenticate: Payment`)
 * HTTP 402 payment challenge respecting CAP-0088 `maxLedger >= latestLedger + 20`, exact BigInt
 * decimals (7 on Stellar SAC, 6 on Base/Solana USDC with ceiling-rounded SODAX fee headroom),
 * and canonical un-muxed G... SODAX settlement targets.
 */
export function createX402Challenge({
  resource,
  merchantDomain,
  merchantAddress = '',
  vaultAddress = '',
  classicAddress = '',
  amount,
  asset = 'USDC',
  orderId,
  latestLedger,
  ledgerBuffer = 25,
  challengeToken = '',
  feeBumpEnabled = false,
  feePayer = '',
  facilitatorUrl = '',
  enableBaseUsdc = true,
  enableSolanaUsdc = true,
  sodaxFeeBufferBps = 75,
  crossChainTtlSec = 600,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const norm = normalizeDomainInput(merchantDomain);
  const cleanAsset = String(asset || 'USDC').trim().toUpperCase();
  const assetCfg = SETTLEMENT_ASSETS[cleanAsset];
  if (!assetCfg) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported x402 asset '${cleanAsset}'`);
  }
  const cleanOrderId = formatOrderMemo(orderId);
  const orderMuxedId = deriveOrderMuxedId(cleanOrderId);
  const stroops = parseAmountToUnits(amount, assetCfg.decimals);
  const amountDisplay = formatUnitsToDecimal(stroops, assetCfg.decimals);
  const curLedger = Number(latestLedger);
  if (!Number.isInteger(curLedger) || curLedger <= 0) {
    throw new XlmCheckoutError('INVALID_LEDGER', 'latestLedger must be a positive integer for x402 v2 CAP-0088 deadline');
  }
  const minSafeLedger = curLedger + X402_MIN_LEDGER_BUFFER;
  const maxLedger = Math.max(minSafeLedger, curLedger + Number(ledgerBuffer || 25));
  const crossChainDeadlineSec = Number(nowSec) + Math.max(120, Math.trunc(Number(crossChainTtlSec) || 600));
  if (vaultAddress) {
    const vaultCheck = classifyStellarDestination(vaultAddress);
    if (vaultCheck.kind !== 'C' && vaultCheck.kind !== 'W') {
      throw new XlmCheckoutError('INVALID_VAULT_ADDRESS', `vaultAddress must be a C... or W... contract address (got '${vaultCheck.kind}')`);
    }
  }
  if (classicAddress) {
    const classicCheck = classifyStellarDestination(classicAddress);
    if (classicCheck.kind !== 'G' && classicCheck.kind !== 'M') {
      throw new XlmCheckoutError('INVALID_CLASSIC_ADDRESS', `classicAddress must be a G... or M... Stellar address (got '${classicCheck.kind}')`);
    }
  }
  const destInfo = classifyStellarDestination(vaultAddress || merchantAddress || classicAddress);
  const classicCandidate = String(classicAddress || '').trim() || String(merchantAddress || '').trim();
  const classicDestInfo = classicCandidate ? classifyStellarDestination(classicCandidate) : null;

  const stellarExtra = {
    merchantDomain: norm.rootDomain,
    orderId: cleanOrderId,
    muxedId: orderMuxedId,
    assetCode: cleanAsset,
    feeBumpEnabled: Boolean(feeBumpEnabled && feePayer),
  };
  if (destInfo.kind === 'G') {
    stellarExtra.payToMuxed = new MuxedAccount(new Account(destInfo.baseAddress, '0'), orderMuxedId).accountId();
  } else if (destInfo.kind === 'C') {
    stellarExtra.payToMuxed = encodeMuxedContractAddress(destInfo.baseAddress, orderMuxedId);
  } else if (destInfo.kind === 'W') {
    stellarExtra.payToMuxed = destInfo.address;
    stellarExtra.muxedId = destInfo.muxedId.toString();
  }
  if (feeBumpEnabled && feePayer && StrKey.isValidEd25519PublicKey(String(feePayer).trim())) {
    stellarExtra.feePayer = String(feePayer).trim();
  }
  if (facilitatorUrl) {
    stellarExtra.facilitatorUrl = String(facilitatorUrl).trim();
  }

  const stellarAccept = {
    scheme: 'exact',
    network: 'stellar:pubnet',
    asset: assetCfg.sacId,
    assetCode: cleanAsset,
    assetContract: assetCfg.sacId,
    decimals: assetCfg.decimals,
    payTo: destInfo.address,
    maxAmountRequired: stroops.toString(),
    amountDisplay,
    maxTimeoutSeconds: Math.max(60, (maxLedger - curLedger) * 6),
    maxLedger,
    extra: stellarExtra,
  };

  const accepts = [stellarAccept];
  const crossChainAllowed = cleanAsset === 'USDC' && Boolean(classicDestInfo && classicDestInfo.kind === 'G');
  if (crossChainAllowed && enableBaseUsdc) {
    const baseUsdc = X402_NETWORK_ASSETS['eip155:8453'].assets.USDC;
    const baseUnits = scaleUnitsCeiling(stroops, assetCfg.decimals, baseUsdc.decimals, sodaxFeeBufferBps);
    accepts.push({
      scheme: 'sodax-intent',
      network: 'eip155:8453',
      asset: baseUsdc.contract,
      assetCode: 'USDC',
      decimals: baseUsdc.decimals,
      payTo: CROSS_CHAIN_ACTION_ROUTER_ID,
      maxAmountRequired: baseUnits.toString(),
      amountDisplay: formatUnitsToDecimal(baseUnits, baseUsdc.decimals),
      maxTimeoutSeconds: Math.max(120, crossChainDeadlineSec - Number(nowSec)),
      extra: {
        merchantDomain: norm.rootDomain,
        orderId: cleanOrderId,
        sodaxChain: '0x2105.base',
        settlementNetwork: 'stellar:pubnet',
        settlementAsset: USDC_SAC_ID,
        settlementDecimals: assetCfg.decimals,
        minSettlementUnits: stroops.toString(),
        settlementPayTo: assertSodaxSafeDestination(classicDestInfo.address),
        sodaxPartnerFeeBps: 30,
        crossChainDeadlineSec,
      },
    });
  }
  if (crossChainAllowed && enableSolanaUsdc) {
    const solUsdc = X402_NETWORK_ASSETS['solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'].assets.USDC;
    const solUnits = scaleUnitsCeiling(stroops, assetCfg.decimals, solUsdc.decimals, sodaxFeeBufferBps);
    accepts.push({
      scheme: 'sodax-intent',
      network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
      asset: solUsdc.contract,
      assetCode: 'USDC',
      decimals: solUsdc.decimals,
      payTo: CROSS_CHAIN_ACTION_ROUTER_ID,
      maxAmountRequired: solUnits.toString(),
      amountDisplay: formatUnitsToDecimal(solUnits, solUsdc.decimals),
      maxTimeoutSeconds: Math.max(120, crossChainDeadlineSec - Number(nowSec)),
      extra: {
        merchantDomain: norm.rootDomain,
        orderId: cleanOrderId,
        sodaxChain: 'solana',
        settlementNetwork: 'stellar:pubnet',
        settlementAsset: USDC_SAC_ID,
        settlementDecimals: assetCfg.decimals,
        minSettlementUnits: stroops.toString(),
        settlementPayTo: assertSodaxSafeDestination(classicDestInfo.address),
        sodaxPartnerFeeBps: 30,
        crossChainDeadlineSec,
      },
    });
  }

  const payload = {
    x402Version: 2,
    scheme: 'stellar-soroban-exact',
    network: 'stellar:pubnet',
    resource: String(resource || '/'),
    merchantDomain: norm.rootDomain,
    payTo: destInfo.address,
    asset: cleanAsset,
    assetContract: assetCfg.sacId,
    decimals: assetCfg.decimals,
    maxAmountRequired: stroops.toString(),
    amountDisplay,
    orderId: cleanOrderId,
    maxLedger,
    crossChainDeadlineSec,
    accepts,
  };
  const encoded = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const mppRequestObj = {
    id: cleanOrderId,
    realm: norm.rootDomain,
    resource: String(resource || '/'),
    amount: amountDisplay,
    currency: cleanAsset,
    accepts,
    ...(challengeToken ? { challengeToken } : {}),
  };
  const mppRequestB64 = base64UrlEncode(new TextEncoder().encode(JSON.stringify(mppRequestObj)));
  const expiresIso = new Date(crossChainDeadlineSec * 1000).toISOString();
  const wwwAuth = [
    `Payment id="${sanitizeHttpAuthParamValue(cleanOrderId)}"`,
    `realm="${sanitizeHttpAuthParamValue(norm.rootDomain)}"`,
    'method="stellar"',
    'intent="charge"',
    `request="${sanitizeHttpAuthParamValue(mppRequestB64)}"`,
    `expires="${sanitizeHttpAuthParamValue(expiresIso)}"`,
  ].join(', ');

  return {
    status: 402,
    headers: {
      'PAYMENT-REQUIRED': encoded,
      'WWW-Authenticate': wwwAuth,
      'Cache-Control': 'no-store',
    },
    payload,
  };
}

function decodeBase64UrlToJsonObject(raw) {
  const clean = String(raw || '').trim();
  const bytes = base64UrlDecode(clean);
  const parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Malformed JSON object');
  }
  return parsed;
}

export function parseX402PaymentHeader(headerValue) {
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    throw new XlmCheckoutError('MISSING_X402_SIGNATURE', 'Missing PAYMENT-SIGNATURE or Authorization: Payment header');
  }
  const raw = headerValue.trim();
  if (/^Bearer\s+x402_/i.test(raw)) {
    throw new XlmCheckoutError(
      'UNSUPPORTED_X402_HEADER',
      'Unsigned Bearer x402_ headers are rejected; use PAYMENT-SIGNATURE or Authorization: Payment'
    );
  }
  const mppMatch = raw.match(/^Payment\s+([A-Za-z0-9_-]+)$/i);
  if (mppMatch) {
    try {
      const parsed = decodeBase64UrlToJsonObject(mppMatch[1]);
      return {
        ...parsed,
        txHash: parsed.txHash || parsed.payload?.txHash || '',
        intentHash: parsed.intentHash || parsed.payload?.intentHash || '',
        challengeToken: parsed.challengeToken || parsed.opaque?.challengeToken || '',
        network: parsed.network || parsed.accepted?.network || '',
        scheme: parsed.scheme || parsed.accepted?.scheme || '',
        rawHeaderType: 'mpp',
      };
    } catch {
      throw new XlmCheckoutError('INVALID_X402_SIGNATURE', 'Malformed @stellar/mpp Authorization: Payment credential');
    }
  }
  if (/^Payment\s+/i.test(raw) && raw.includes('=')) {
    const kv = {};
    const paramRe = /([A-Za-z0-9_.-]+)=("([^"]*)"|[^,\s]+)/g;
    let m;
    while ((m = paramRe.exec(raw.replace(/^Payment\s+/i, ''))) !== null) {
      kv[m[1]] = m[3] !== undefined ? m[3] : m[2];
    }
    if (kv.txHash || kv.intentHash || kv.id) {
      return {
        ...kv,
        txHash: kv.txHash || '',
        intentHash: kv.intentHash || '',
        challengeToken: kv.challengeToken || '',
        network: kv.network || '',
        scheme: kv.scheme || kv.method || '',
        rawHeaderType: 'mpp-kv',
      };
    }
  }
  try {
    const parsed = decodeBase64UrlToJsonObject(raw);
    return {
      ...parsed,
      txHash: parsed.txHash || parsed.payload?.txHash || '',
      intentHash: parsed.intentHash || parsed.payload?.intentHash || '',
      challengeToken: parsed.challengeToken || parsed.opaque?.challengeToken || '',
      network: parsed.network || parsed.accepted?.network || '',
      scheme: parsed.scheme || parsed.accepted?.scheme || '',
      rawHeaderType: 'x402-v2',
    };
  } catch {
    throw new XlmCheckoutError('INVALID_X402_SIGNATURE', 'Malformed base64url PAYMENT-SIGNATURE header');
  }
}

function extractSorobanResourceFeeBigInt(tx) {
  try {
    const env = tx.toEnvelope();
    const txExt = env?.value?.tx?.ext ?? (typeof env?.v1 === 'function' ? env.v1()?.tx()?.ext?.() : env?.v1?.tx?.ext);
    const soroban =
      txExt?.value ??
      txExt?.v1 ??
      (typeof txExt?.sorobanData === 'function' ? txExt.sorobanData() : txExt?.sorobanData);
    const raw =
      soroban?.resourceFee ??
      soroban?.resource_fee ??
      (typeof soroban?.resourceFee === 'function' ? soroban.resourceFee() : 0);
    if (raw === undefined || raw === null) return 0n;
    return BigInt(typeof raw === 'function' ? raw() : raw.toString());
  } catch {
    return 0n;
  }
}

function isSignedAddressAuthEntry(entry) {
  if (!entry || typeof entry !== 'object') return false;
  const creds = typeof entry.credentials === 'function' ? entry.credentials() : entry.credentials;
  if (!creds || typeof creds !== 'object') return false;
  let addrCreds = null;
  if (typeof creds.switch === 'function') {
    const credType = creds.switch()?.name;
    if (credType !== 'sorobanCredentialsAddress' && credType !== 'sorobanCredentialsAddressV2') {
      return false;
    }
    addrCreds =
      typeof creds.address === 'function'
        ? creds.address()
        : (typeof creds.addressV2 === 'function' ? creds.addressV2() : (creds.value ?? creds.address ?? creds.addressV2));
  } else if (creds.address && typeof creds.address === 'object') {
    addrCreds = creds.address;
  } else if (creds.address_v2 && typeof creds.address_v2 === 'object') {
    addrCreds = creds.address_v2;
  } else if (creds.addressV2 && typeof creds.addressV2 === 'object') {
    addrCreds = creds.addressV2;
  } else {
    return false;
  }
  const sig = typeof addrCreds?.signature === 'function' ? addrCreds.signature() : addrCreds?.signature;
  if (!sig) return false;
  if (typeof sig.switch === 'function') {
    const sigType = sig.switch()?.name;
    return Boolean(sigType && sigType !== 'scvVoid');
  }
  if (typeof sig === 'string') return sig !== 'void' && sig.length > 0;
  if (typeof sig === 'object') {
    if ('void' in sig) return false;
    return Object.keys(sig).length > 0;
  }
  return false;
}

/**
 * Merchant-BYOG Fee-Bump sponsorship helper: wraps a buyer-signed inner Stellar payment or
 * Soroban SAC transfer strictly AFTER verifying single-op merchant settlement, `innerTx.source !== feePayer`,
 * `op.source === innerTx.source`, strict preconditions, valid Ed25519 signature from `innerTx.source`,
 * signed Soroban `op.auth` entries for non-source payers, total fee `<= maxOuterFeeStroops` (including Soroban
 * `resourceFee`), and passing Soroban simulation pre-flight within `maxResourceFeeHeadroomStroops`.
 *
 * Operational safety: always run with a dedicated low-balance gas-only `feePayer` keypair (never a merchant
 * treasury/owner key), rate-limit caller access, and submit the signed `feeBumpXdr` server-side immediately
 * rather than returning it to untrusted callers.
 */
export async function sponsorMerchantFeeBump({
  innerTxXdr,
  feePayerSecretKey,
  merchantAddress,
  expectedAmount,
  expectedAsset = 'USDC',
  expectedOrderId = '',
  maxOuterFeeStroops = 100_000,
  maxResourceFeeHeadroomStroops = 10_000,
  maxSponsoredTtlSec = 3600,
  nowSec = Math.floor(Date.now() / 1000),
  networkPassphrase = MAINNET_PASSPHRASE,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
}) {
  if (typeof innerTxXdr !== 'string' || !innerTxXdr.trim()) {
    throw new XlmCheckoutError('INVALID_INNER_TX', 'innerTxXdr is required for fee-bump sponsorship');
  }
  const cleanAsset = String(expectedAsset || 'USDC').trim().toUpperCase();
  const assetCfg = SETTLEMENT_ASSETS[cleanAsset];
  if (!assetCfg) {
    throw new XlmCheckoutError('UNSUPPORTED_ASSET', `Unsupported asset '${cleanAsset}'`);
  }
  const merchInfo = classifyStellarDestination(merchantAddress);
  const expectedStroops = parseAmountToUnits(expectedAmount, assetCfg.decimals);
  const feePayerKp = Keypair.fromSecret(String(feePayerSecretKey || '').trim());
  const feePayerPub = feePayerKp.publicKey();

  const innerTx = TransactionBuilder.fromXDR(innerTxXdr.trim(), networkPassphrase);
  if (innerTx instanceof FeeBumpTransaction) {
    throw new XlmCheckoutError('INVALID_INNER_TX', 'Nested FeeBumpTransaction is forbidden');
  }
  if (String(innerTx.source || '') === feePayerPub) {
    throw new XlmCheckoutError('FEE_BUMP_SOURCE_CONFLICT', 'innerTx source must differ from merchant feePayer');
  }
  const maxLedgerOrTime = Number(innerTx.timeBounds?.maxTime || 0);
  if (!Number.isFinite(maxLedgerOrTime) || maxLedgerOrTime <= 0) {
    throw new XlmCheckoutError('FEE_BUMP_UNBOUNDED_TX', 'Sponsored innerTx must carry a finite upper timeBounds expiry');
  }
  const cleanNowSec = Number(nowSec);
  const maxTtl = Math.max(1, Number(maxSponsoredTtlSec || 3600));
  if (maxLedgerOrTime <= cleanNowSec) {
    throw new XlmCheckoutError('FEE_BUMP_EXPIRED_TX', 'Sponsored innerTx timeBounds.maxTime has already expired');
  }
  if (maxLedgerOrTime > cleanNowSec + maxTtl) {
    throw new XlmCheckoutError('FEE_BUMP_UNBOUNDED_TX', `Sponsored innerTx maxTime exceeds maxSponsoredTtlSec (${maxTtl}s)`);
  }
  const minTime = Number(innerTx.timeBounds?.minTime || 0);
  if (minTime > 0 && minTime > cleanNowSec) {
    throw new XlmCheckoutError('FEE_BUMP_PRECONDITION_REJECTED', 'Sponsored innerTx timeBounds.minTime is in the future');
  }
  if (
    innerTx.ledgerBounds ||
    innerTx.minAccountSequence !== undefined ||
    (innerTx.minAccountSequenceAge !== undefined && Number(innerTx.minAccountSequenceAge) !== 0) ||
    (innerTx.minAccountSequenceLedgerGap !== undefined && Number(innerTx.minAccountSequenceLedgerGap) !== 0) ||
    (Array.isArray(innerTx.extraSigners) && innerTx.extraSigners.length > 0)
  ) {
    throw new XlmCheckoutError(
      'FEE_BUMP_PRECONDITION_REJECTED',
      'Sponsored innerTx contains unsupported preconditions (ledgerBounds, minAccountSequence, or extraSigners)'
    );
  }

  const ops = innerTx.operations || [];
  if (ops.length !== 1) {
    throw new XlmCheckoutError('FEE_BUMP_OP_REJECTED', 'Merchant fee-bump refuses multi-operation transactions');
  }

  const innerSourceBase = classifyStellarDestination(innerTx.source || '').baseAddress;
  let matchedMerchantPayment = false;
  let observedMuxedId = null;
  let sorobanFromBase = '';
  const op = ops[0];
  if (op.source) {
    const opSrcBase = classifyStellarDestination(op.source).baseAddress;
    if (opSrcBase !== innerSourceBase) {
      throw new XlmCheckoutError('FEE_BUMP_OP_REJECTED', 'Operation source must match inner transaction source');
    }
  }
  if (op.type === 'payment') {
    const opSrcInfo = classifyStellarDestination(op.source || innerTx.source || '');
    const opSrcValid = opSrcInfo.baseAddress !== merchInfo.baseAddress && opSrcInfo.baseAddress !== feePayerPub;
    const opDest = classifyStellarDestination(op.destination);
    const assetMatches = assetCfg.issuer === null
      ? op.asset?.isNative?.()
      : op.asset?.code === assetCfg.code && op.asset?.issuer === assetCfg.issuer;
    const amt = parseAmountToUnits(op.amount, assetCfg.decimals);
    if (opDest.isMuxed && opDest.muxedId !== null) observedMuxedId = opDest.muxedId;
    matchedMerchantPayment = opSrcValid && assetMatches && opDest.baseAddress === merchInfo.baseAddress && amt >= expectedStroops;
  } else if (op.type === 'invokeHostFunction') {
    const funcKind = typeof op.func?.switch === 'function' ? op.func.switch()?.name : op.func?.type;
    if (funcKind === 'hostFunctionTypeInvokeContract') {
      const invoke = typeof op.func.invokeContract === 'function' ? op.func.invokeContract() : op.func.invokeContract;
      const scContract = typeof invoke?.contractAddress === 'function' ? invoke.contractAddress() : invoke?.contractAddress;
      const rawFnName = typeof invoke?.functionName === "function" ? invoke.functionName() : invoke?.functionName;
      const fnName = rawFnName && (Buffer.isBuffer(rawFnName) || rawFnName instanceof Uint8Array)
        ? new TextDecoder().decode(rawFnName)
        : String(rawFnName || '');
      const fnArgs = typeof invoke?.args === 'function' ? invoke.args() : (Array.isArray(invoke?.args) ? invoke.args : []);
      const contractId = scContract ? Address.fromScAddress(scContract).toString() : '';
      if (contractId === assetCfg.sacId && (fnName === 'transfer' || fnName === 'transfer_muxed') && fnArgs.length === 3) {
        const fromAddr = classifyStellarDestination(String(scValToNative(fnArgs[0]) || ''));
        const toAddr = classifyStellarDestination(String(scValToNative(fnArgs[1]) || ''));
        const amt = BigInt(scValToNative(fnArgs[2]));
        sorobanFromBase = fromAddr.baseAddress;
        const fromValid = fromAddr.baseAddress !== merchInfo.baseAddress && fromAddr.baseAddress !== feePayerPub;
        if (toAddr.isMuxed && toAddr.muxedId !== null) observedMuxedId = toAddr.muxedId;
        matchedMerchantPayment = fromValid && toAddr.baseAddress === merchInfo.baseAddress && amt >= expectedStroops;
      }
    }
  }
  if (!matchedMerchantPayment) {
    throw new XlmCheckoutError(
      'FEE_BUMP_OP_REJECTED',
      'Inner transaction is not a valid single payment/transfer to merchantAddress meeting expectedAmount'
    );
  }
  if (op.type === 'invokeHostFunction' && sorobanFromBase && sorobanFromBase !== innerSourceBase) {
    const authEntries = Array.isArray(op.auth) ? op.auth : [];
    if (authEntries.length === 0 || !authEntries.every(isSignedAddressAuthEntry)) {
      throw new XlmCheckoutError(
        'FEE_BUMP_UNSIGNED_AUTH',
        'Soroban transfer from non-source address requires signed authorization entries'
      );
    }
  }
  if (!Array.isArray(innerTx.signatures) || innerTx.signatures.length === 0) {
    throw new XlmCheckoutError('FEE_BUMP_UNSIGNED_INNER_TX', 'Sponsored innerTx must carry at least one valid source signature');
  }
  const sourceKp = Keypair.fromPublicKey(innerSourceBase);
  const innerTxHash = innerTx.hash();
  const hasValidSourceSig = innerTx.signatures.some((sig) => {
    try {
      const rawSig = sig?.signature?.value ?? (typeof sig?.signature === 'function' ? sig.signature() : sig?.signature);
      if (!rawSig) return false;
      const sigBuf = Buffer.isBuffer(rawSig) ? rawSig : Buffer.from(rawSig);
      return sigBuf.length === 64 && sourceKp.verify(innerTxHash, sigBuf) === true;
    } catch {
      return false;
    }
  });
  if (!hasValidSourceSig) {
    throw new XlmCheckoutError(
      'FEE_BUMP_INVALID_SIGNATURE',
      'Sponsored innerTx does not carry a valid Ed25519 signature from innerTx.source'
    );
  }
  if (expectedOrderId) {
    const targetMemo = formatOrderMemo(expectedOrderId);
    const targetMuxedId = BigInt(deriveOrderMuxedId(expectedOrderId));
    const memoBytes = innerTx.memo?.type === 'text' ? innerTx.memo.value : null;
    const actualMemo = memoBytes ? new TextDecoder().decode(Uint8Array.from(memoBytes)) : '';
    const memoMatches = actualMemo === targetMemo;
    const muxMatches = observedMuxedId !== null && observedMuxedId === targetMuxedId;
    if (!memoMatches && !muxMatches) {
      throw new XlmCheckoutError(
        'ORDER_CORRELATION_MISMATCH',
        `Expected inner tx memo '${targetMemo}' or CAP-0067 muxedId '${targetMuxedId}', got memo='${actualMemo}'`
      );
    }
  }

  const maxTotalFee = BigInt(Math.max(1000, Math.min(Number(maxOuterFeeStroops) || 100_000, 1_000_000)));
  const innerTxFee = BigInt(String(innerTx.fee || '0'));
  const innerResourceFee = op.type === 'invokeHostFunction' ? extractSorobanResourceFeeBigInt(innerTx) : 0n;
  if (innerResourceFee < 0n || innerTxFee < innerResourceFee || innerTxFee > maxTotalFee || innerResourceFee >= maxTotalFee) {
    throw new XlmCheckoutError(
      'FEE_BUMP_FEE_EXCEEDS_CAP',
      `Inner transaction fee (${innerTxFee} stroops, resourceFee=${innerResourceFee}) exceeds maxOuterFeeStroops (${maxTotalFee} stroops)`
    );
  }

  if (op.type === 'invokeHostFunction') {
    const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
    const sim = await rpc.simulateTransaction(innerTx.toXDR());
    if (sim?.error || sim?.restorePreamble || !Array.isArray(sim?.results) || sim.results.length !== 1) {
      throw new XlmCheckoutError(
        'FEE_BUMP_SIM_FAILED',
        `Inner transaction simulation failed: ${sim?.error || (sim?.restorePreamble ? 'RESTORE_REQUIRED' : 'missing single invocation result')}`
      );
    }
    const simMinResourceFee = BigInt(String(sim?.minResourceFee ?? '0'));
    const headroom = BigInt(Math.max(0, Number(maxResourceFeeHeadroomStroops ?? 10_000)));
    if (simMinResourceFee > 0n && innerResourceFee < simMinResourceFee) {
      throw new XlmCheckoutError(
        'FEE_BUMP_SIM_FAILED',
        `Inner Soroban resourceFee (${innerResourceFee}) is below simulated minResourceFee (${simMinResourceFee})`
      );
    }
    if (innerResourceFee > simMinResourceFee + headroom) {
      throw new XlmCheckoutError(
        'FEE_BUMP_FEE_EXCEEDS_CAP',
        `Inner Soroban resourceFee (${innerResourceFee}) exceeds simulated minResourceFee (${simMinResourceFee}) + headroom (${headroom})`
      );
    }
  }

  const innerInclusionFee = innerTxFee - innerResourceFee;
  const remainingForInclusion = maxTotalFee - innerResourceFee;
  if (remainingForInclusion < 200n) {
    throw new XlmCheckoutError(
      'FEE_BUMP_FEE_EXCEEDS_CAP',
      `Insufficient fee budget remaining (${remainingForInclusion} stroops) for FeeBump inclusion fee`
    );
  }
  const outerInclusionBaseFee = remainingForInclusion / 2n;
  if (outerInclusionBaseFee < innerInclusionFee) {
    throw new XlmCheckoutError(
      'FEE_BUMP_FEE_EXCEEDS_CAP',
      `Inner inclusion fee (${innerInclusionFee}) exceeds max FeeBump per-op inclusion fee (${outerInclusionBaseFee})`
    );
  }

  const feeBump = TransactionBuilder.buildFeeBumpTransaction(
    feePayerKp.publicKey(),
    outerInclusionBaseFee.toString(),
    innerTx,
    networkPassphrase
  );
  if (BigInt(feeBump.fee) > maxTotalFee) {
    throw new XlmCheckoutError(
      'FEE_BUMP_FEE_EXCEEDS_CAP',
      `Constructed FeeBump total fee (${feeBump.fee}) exceeds maxOuterFeeStroops (${maxTotalFee})`
    );
  }
  feeBump.sign(feePayerKp);
  return {
    feeBumpXdr: feeBump.toXDR(),
    txHash: feeBump.hash().toString('hex'),
    feePayer: feePayerPub,
    maxFeeStroops: String(feeBump.fee),
  };
}

function assertCheckoutDomainLive(record, label, { allowGracePeriod = false, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!record) {
    throw new XlmCheckoutError('DOMAIN_NOT_FOUND', `Domain '${label}' was not found in Registry`);
  }
  if (record.status === DOMAIN_STATUS_LOCKED) {
    throw new XlmCheckoutError('DOMAIN_LOCKED', `Domain '${label}' is suspended by protocol policy`);
  }
  const nowBig = BigInt(nowSec);
  const inGrace = record.expiresAt > 0n && nowBig <= record.expiresAt + BigInt(GRACE_PERIOD_SEC);
  if (record.status === DOMAIN_STATUS_EXPIRED) {
    if (!allowGracePeriod || !inGrace) {
      throw new XlmCheckoutError('DOMAIN_EXPIRED', `Domain '${label}' has expired`);
    }
  }
  if (record.expiresAt > 0n && nowBig > record.expiresAt) {
    if (!allowGracePeriod || !inGrace) {
      throw new XlmCheckoutError('DOMAIN_EXPIRED', `Domain '${label}' has expired`);
    }
  }
}

/**
 * Resolve a buyer/agent `.xlm` domain's authoritative Stellar payer addresses (`owner` +
 * verified reciprocal `AgentFactory` `C...` Smart Account) and live combined `XLD` share balance
 * for anti-spoofed agentic `x402` loyalty quoting (`handleX402Protected` `expectedPayers`).
 */
export async function resolveAgentDomainPayers(
  agentDomain,
  {
    registryId = REGISTRY_CONTRACT_ID,
    agentFactoryId = AGENT_FACTORY_CONTRACT_ID,
    xldSacId = XLD_SAC_ID,
    deductSellingLiabilities = true,
    allowGracePeriod = false,
    rpcUrls = DEFAULT_RPC_URLS,
    fetchImpl = globalThis.fetch,
    nowSec = Math.floor(Date.now() / 1000),
  } = {}
) {
  const norm = normalizeDomainInput(agentDomain);
  const nodeBytes = await computeNodeAsync(norm.fullDomain);
  const parentNodeBytes = norm.isSubdomain ? await computeNodeAsync(norm.rootDomain) : null;
  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });

  const domKeyB64 = makeRegistryKeyB64(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]),
    registryId
  );
  const agentByNodeKeyB64 = makeRegistryKeyB64(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(nodeBytes)]),
    agentFactoryId
  );
  const batch1Keys = [domKeyB64, agentByNodeKeyB64];
  let parentKeyB64 = null;
  if (parentNodeBytes) {
    parentKeyB64 = makeRegistryKeyB64(
      xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(parentNodeBytes)]),
      registryId
    );
    batch1Keys.push(parentKeyB64);
  }

  const res1 = await rpc.getLedgerEntries(batch1Keys);
  const entries1 = Array.isArray(res1?.entries) ? res1.entries : [];
  const hasKeys1 = entries1.some((e) => typeof e?.key === 'string');
  const byKey1 = new Map(entries1.filter((e) => e?.key).map((e) => [e.key, e]));
  const getEntry1 = (idx, keyB64) => (hasKeys1 ? (byKey1.get(keyB64) || null) : (entries1[idx] || null));

  const record = decodeDomainRecordEntry(getEntry1(0, domKeyB64));
  assertCheckoutDomainLive(record, norm.fullDomain, { allowGracePeriod, nowSec });

  if (norm.isSubdomain) {
    const parentRec = decodeDomainRecordEntry(getEntry1(2, parentKeyB64));
    assertCheckoutDomainLive(parentRec, norm.rootDomain, { allowGracePeriod, nowSec });
    if (
      record.commitmentTier !== SUBDOMAIN_COMMITMENT_TIER
      || record.tokenId !== 0n
      || !constantTimeEqual(record.parentNode, parentNodeBytes)
      || !constantTimeEqual(parentRec.parentNode, ZERO_NODE_32)
      || record.registeredAt < parentRec.registeredAt
    ) {
      throw new XlmCheckoutError('FORGED_SUBDOMAIN', `Subdomain '${norm.fullDomain}' failed hierarchy verification`);
    }
    const authEpochRaw = parentRec.records?.auth_epoch;
    if (typeof authEpochRaw === 'string' && /^\d+$/.test(authEpochRaw.trim())) {
      if (record.registeredAt < BigInt(authEpochRaw.trim())) {
        throw new XlmCheckoutError('FORGED_SUBDOMAIN', `Subdomain '${norm.fullDomain}' predates parent auth_epoch`);
      }
    }
  } else {
    if (
      record.commitmentTier === SUBDOMAIN_COMMITMENT_TIER
      || !constantTimeEqual(record.parentNode, ZERO_NODE_32)
      || record.tokenId <= 0n
    ) {
      throw new XlmCheckoutError('FORGED_ROOT_DOMAIN', `Record for '${norm.fullDomain}' is not a valid root .xlm NFT`);
    }
    const rawName = String(record.records?.name || '').trim().toLowerCase();
    const cleanLabel = rawName.endsWith('.xlm') ? rawName.slice(0, -4) : rawName;
    if (!cleanLabel || cleanLabel !== norm.rootLabel) {
      throw new XlmCheckoutError('TLD_BINDING_MISMATCH', `DomainRecord name mismatch for '${norm.fullDomain}'`);
    }
    const expectedHash = await sha256Bytes(textEncoder.encode(`${cleanLabel}.xlm`));
    if (!constantTimeEqual(expectedHash, nodeBytes) || !constantTimeEqual(record.node, nodeBytes)) {
      throw new XlmCheckoutError('TLD_BINDING_MISMATCH', `DomainRecord node hash mismatch for '${norm.fullDomain}'`);
    }
  }

  const ownerCls = classifyStellarDestination(record.owner);
  if (ownerCls.kind !== 'G' && ownerCls.kind !== 'C') {
    throw new XlmCheckoutError('INVALID_DESTINATION', `Unsupported domain owner format '${record.owner}'`);
  }

  const agentCandidate = decodeFactoryAddressEntry(getEntry1(1, agentByNodeKeyB64));
  const hasCandidateContract = Boolean(agentCandidate && agentCandidate.startsWith('C'));

  const batch2Keys = [];
  const ownerIsG = ownerCls.kind === 'G';
  const ownerXldKeyB64 = ownerIsG
    ? xdr.LedgerKey.trustline(
        new xdr.LedgerKeyTrustLine({
          accountId: Keypair.fromPublicKey(record.owner).xdrPublicKey(),
          asset: new Asset('XLD', XLD_ISSUER).toTrustLineXDRObject(),
        })
      ).toXDR('base64')
    : buildSacBalanceLedgerKeyB64(record.owner, xldSacId);
  batch2Keys.push(ownerXldKeyB64);

  let nodeByAgentKeyB64 = null;
  let instanceKeyB64 = null;
  let candidateSacKeyB64 = null;
  if (hasCandidateContract) {
    nodeByAgentKeyB64 = makeRegistryKeyB64(
      xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('NodeByAgent'), new Address(agentCandidate).toScVal()]),
      agentFactoryId
    );
    instanceKeyB64 = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(agentCandidate).toScAddress(),
        key: xdr.ScVal.scvLedgerKeyContractInstance(),
        durability: xdr.ContractDataDurability.persistent,
      })
    ).toXDR('base64');
    batch2Keys.push(nodeByAgentKeyB64, instanceKeyB64);
    if (agentCandidate !== record.owner) {
      candidateSacKeyB64 = buildSacBalanceLedgerKeyB64(agentCandidate, xldSacId);
      batch2Keys.push(candidateSacKeyB64);
    }
  }

  const res2 = await rpc.getLedgerEntries(batch2Keys);
  const entries2 = Array.isArray(res2?.entries) ? res2.entries : [];
  const hasKeys2 = entries2.some((e) => typeof e?.key === 'string');
  const byKey2 = new Map(entries2.filter((e) => e?.key).map((e) => [e.key, e]));
  const getEntry2 = (idx, keyB64) => (hasKeys2 ? (byKey2.get(keyB64) || null) : (entries2[idx] || null));

  let totalXld = 0n;
  let xldAuthorized = false;
  if (ownerIsG) {
    const tl = decodeTrustlineEntry(getEntry2(0, ownerXldKeyB64));
    if (tl.exists && tl.authorized) {
      xldAuthorized = true;
      totalXld += deductSellingLiabilities ? tl.availableStroops : tl.balanceStroops;
    }
  } else {
    const sac = decodeSacBalanceEntry(getEntry2(0, ownerXldKeyB64));
    if (sac.exists && sac.authorized) {
      xldAuthorized = true;
      totalXld += sac.balance;
    }
  }

  const expectedPayers = [record.owner];
  let smartAccount = null;
  if (hasCandidateContract) {
    const recNodeByAgent = decodeBytes32ContractEntry(getEntry2(1, nodeByAgentKeyB64));
    const masterAddr = decodeSmartAccountMasterAddress(getEntry2(2, instanceKeyB64));
    const reciprocalOk = Boolean(
      recNodeByAgent
      && constantTimeEqual(recNodeByAgent, nodeBytes)
      && (agentCandidate === record.owner || (masterAddr && masterAddr === record.owner))
    );
    if (reciprocalOk) {
      smartAccount = agentCandidate;
      if (!expectedPayers.includes(agentCandidate)) {
        expectedPayers.push(agentCandidate);
        const candSac = decodeSacBalanceEntry(getEntry2(3, candidateSacKeyB64));
        if (candSac.exists && candSac.authorized) {
          xldAuthorized = true;
          totalXld += candSac.balance;
        }
      }
    }
  }

  return {
    ok: true,
    domain: norm.fullDomain,
    isSubdomain: norm.isSubdomain,
    owner: record.owner,
    smartAccount,
    expectedPayers,
    xldShares: totalXld.toString(),
    xldAuthorized,
    expiresAt: Number(record.expiresAt),
  };
}
