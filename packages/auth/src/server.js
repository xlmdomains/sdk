/**
 * Edge-native server SDK for Sign in with .xlm (`@xlmdomains/auth/server`).
 * Runs natively on Node 22+, Deno Deploy, Netlify Edge Functions, and Cloudflare Workers.
 * Uses `@stellar/stellar-sdk/base` + `@noble/ed25519` (`{ zip215: false }`) + Web `fetch()`.
 */
import * as ed25519 from '@noble/ed25519';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  Memo,
  Networks,
  Operation,
  StrKey,
  Transaction,
  TransactionBuilder,
  nativeToScVal,
  scValToNative,
  xdr,
} from '@stellar/stellar-sdk/base';
import {
  AGENT_FACTORY_CONTRACT_ID,
  AUTH_MODES,
  DEFAULT_RPC_URLS,
  DOMAIN_STATUS_EXPIRED,
  DOMAIN_STATUS_LOCKED,
  DOMAIN_STATUS_PRODUCTION,
  GRACE_PERIOD_SEC,
  MAINNET_PASSPHRASE,
  MAX_CHALLENGE_TTL_SEC,
  MAX_CLOCK_SKEW_SEC,
  MIN_CHALLENGE_TTL_SEC,
  PASSKEY_ORIGIN,
  PASSKEY_RP_ID,
  REGISTRY_CONTRACT_ID,
  SUBDOMAIN_COMMITMENT_TIER,
  XLD_ISSUER,
  XLD_SAC_ID,
  XlmAuthError,
  assertValidAuthMode,
  base64UrlDecode,
  base64UrlEncode,
  buildManageDataOpName,
  buildMultichainAuthMessage,
  buildSmartAccountAuthMessage,
  bytesToHex,
  computeCanonicalChallengeDigest,
  computeNodeAsync,
  concatBytes,
  constantTimeEqual,
  decodeBase58,
  hexToBytes,
  matchRedirectUriAgainstAuthOrigin,
  normalizeDomainInput,
  parseAndValidateAuthOrigins,
  parseCanonicalAuthUrl,
  sha256Bytes,
  sha256Hex,
} from './shared.js';

export { XlmAuthError, AUTH_MODES, REGISTRY_CONTRACT_ID, AGENT_FACTORY_CONTRACT_ID, XLD_ISSUER, XLD_SAC_ID };

const DEFAULT_EVM_RPC_URLS = Object.freeze({
  1: 'https://ethereum-rpc.publicnode.com',
  10: 'https://mainnet.optimism.io',
  137: 'https://polygon-bor-rpc.publicnode.com',
  146: 'https://rpc.soniclabs.com',
  295: 'https://mainnet.hashio.io/api',
  8453: 'https://mainnet.base.org',
  42161: 'https://arb1.arbitrum.io/rpc',
});

const ERC1271_MAGIC_PREFIX = '0x1626ba7e';
const EIP6492_MAGIC_SUFFIX_HEX = '6492649264926492649264926492649264926492649264926492649264926492';
// Canonical EIP-6492 ValidateSigOffchain bytecode from viem@2.x constants
const ERC6492_VALIDATOR_BYTECODE =
  '0x608060405234801561001057600080fd5b5060405161069438038061069483398101604081905261002f9161051e565b600061003c848484610048565b9050806000526001601ff35b60007f64926492649264926492649264926492649264926492649264926492649264926100748361040c565b036101e7576000606080848060200190518101906100929190610577565b60405192955090935091506000906001600160a01b038516906100b69085906105dd565b6000604051808303816000865af19150503d80600081146100f3576040519150601f19603f3d011682016040523d82523d6000602084013e6100f8565b606091505b50509050876001600160a01b03163b60000361016057806101605760405162461bcd60e51b815260206004820152601e60248201527f5369676e617475726556616c696461746f723a206465706c6f796d656e74000060448201526064015b60405180910390fd5b604051630b135d3f60e11b808252906001600160a01b038a1690631626ba7e90610190908b9087906004016105f9565b602060405180830381865afa1580156101ad573d6000803e3d6000fd5b505050506040513d601f19601f820116820180604052508101906101d19190610633565b6001600160e01b03191614945050505050610405565b6001600160a01b0384163b1561027a57604051630b135d3f60e11b808252906001600160a01b03861690631626ba7e9061022790879087906004016105f9565b602060405180830381865afa158015610244573d6000803e3d6000fd5b505050506040513d601f19601f820116820180604052508101906102689190610633565b6001600160e01b031916149050610405565b81516041146102df5760405162461bcd60e51b815260206004820152603a602482015260008051602061067483398151915260448201527f3a20696e76616c6964207369676e6174757265206c656e6774680000000000006064820152608401610157565b6102e7610425565b5060208201516040808401518451859392600091859190811061030c5761030c61065d565b016020015160f81c9050601b811480159061032b57508060ff16601c14155b1561038c5760405162461bcd60e51b815260206004820152603b602482015260008051602061067483398151915260448201527f3a20696e76616c6964207369676e617475726520762076616c756500000000006064820152608401610157565b60408051600081526020810180835289905260ff83169181019190915260608101849052608081018390526001600160a01b0389169060019060a0016020604051602081039080840390855afa1580156103ea573d6000803e3d6000fd5b505050602060405103516001600160a01b0316149450505050505b9392505050565b600060208251101561041d57600080fd5b508051015190565b60405180606001604052806003906020820280368337509192915050565b6001600160a01b038116811461045857600080fd5b50565b634e487b7160e01b600052604160045260246000fd5b60005b8381101561048c578181015183820152602001610474565b50506000910152565b600082601f8301126104a657600080fd5b81516001600160401b038111156104bf576104bf61045b565b604051601f8201601f19908116603f011681016001600160401b03811182821017156104ed576104ed61045b565b60405281815283820160200185101561050557600080fd5b610516826020830160208701610471565b949350505050565b60008060006060848603121561053357600080fd5b835161053e81610443565b6020850151604086015191945092506001600160401b0381111561056157600080fd5b61056d86828701610495565b9150509250925092565b60008060006060848603121561058c57600080fd5b835161059781610443565b60208501519093506001600160401b038111156105b357600080fd5b6105bf86828701610495565b604086015190935090506001600160401b0381111561056157600080fd5b600082516105ef818460208701610471565b9190910192915050565b828152604060208201526000825180604084015261061e816060850160208701610471565b601f01601f1916919091016060019392505050565b60006020828403121561064557600080fd5b81516001600160e01b03198116811461040557600080fd5b634e487b7160e01b600052603260045260246000fdfe5369676e617475726556616c696461746f72237265636f7665725369676e6572';

function abiPadUint256(num) {
  return BigInt(num).toString(16).padStart(64, '0');
}

function abiPadDynBytes(hexNo0x) {
  const clean = String(hexNo0x || '').toLowerCase();
  const lenHex = abiPadUint256(clean.length / 2);
  const rem = clean.length % 64;
  const padded = rem === 0 ? clean : clean + '0'.repeat(64 - rem);
  return lenHex + padded;
}

function encodeErc1271CallData(digestHex64, sigHexNo0x) {
  // isValidSignature(bytes32,bytes) -> selector 0x1626ba7e
  return `${ERC1271_MAGIC_PREFIX}${digestHex64}${abiPadUint256(64)}${abiPadDynBytes(sigHexNo0x)}`;
}

function encodeEip6492ValidatorCallData(address, digestHex64, sigHexNo0x) {
  const paddedAddr = address.replace(/^0x/i, '').toLowerCase().padStart(64, '0');
  return `${ERC6492_VALIDATOR_BYTECODE}${paddedAddr}${digestHex64}${abiPadUint256(96)}${abiPadDynBytes(sigHexNo0x)}`;
}

function extractEip6492InnerSigHex(sigHexNo0x) {
  try {
    const clean = sigHexNo0x.toLowerCase();
    if (!clean.endsWith(EIP6492_MAGIC_SUFFIX_HEX) || clean.length <= 64 + 192) return null;
    const body = clean.slice(0, clean.length - 64);
    const sigOffsetBytes = parseInt(body.slice(128, 192), 16);
    if (!Number.isFinite(sigOffsetBytes) || sigOffsetBytes < 96) return null;
    const startChar = sigOffsetBytes * 2;
    const sigLenBytes = parseInt(body.slice(startChar, startChar + 64), 16);
    if (!Number.isFinite(sigLenBytes) || sigLenBytes <= 0) return null;
    const sigHex = body.slice(startChar + 64, startChar + 64 + sigLenBytes * 2);
    return sigHex.length === sigLenBytes * 2 ? sigHex : null;
  } catch {
    return null;
  }
}

async function verifyEvmSmartWalletSignature({
  address,
  digest,
  sigHexNo0x,
  chainId,
  evmRpcUrls,
  fetchImpl,
}) {
  const rpcUrl = (evmRpcUrls && evmRpcUrls[chainId]) || DEFAULT_EVM_RPC_URLS[chainId] || DEFAULT_EVM_RPC_URLS[1];
  if (!rpcUrl || typeof fetchImpl !== 'function') return false;
  const digestHex64 = bytesToHex(digest);
  const callEth = async (callObj) => {
    const res = await fetchImpl(rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [callObj, 'latest'] }),
    });
    if (!res?.ok) return null;
    const json = await res.json();
    return typeof json?.result === 'string' ? json.result.toLowerCase() : null;
  };

  const has6492 = sigHexNo0x.toLowerCase().endsWith(EIP6492_MAGIC_SUFFIX_HEX);
  if (has6492) {
    const validatorRes = await callEth({ data: encodeEip6492ValidatorCallData(address, digestHex64, sigHexNo0x) }).catch(() => null);
    if (validatorRes && /^0x0*1$/.test(validatorRes)) {
      return true;
    }
    const innerSig = extractEip6492InnerSigHex(sigHexNo0x);
    if (innerSig) {
      const directInnerRes = await callEth({ to: address, data: encodeErc1271CallData(digestHex64, innerSig) }).catch(() => null);
      if (directInnerRes && directInnerRes.startsWith(ERC1271_MAGIC_PREFIX)) {
        return true;
      }
    }
    return false;
  }

  const directRes = await callEth({ to: address, data: encodeErc1271CallData(digestHex64, sigHexNo0x) }).catch(() => null);
  return Boolean(directRes && directRes.startsWith(ERC1271_MAGIC_PREFIX));
}

const ZERO_NODE_32 = new Uint8Array(32);
const AUTHORIZED_FLAG = 1;
const DUMMY_SIM_SOURCE = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';
const COOLDOWN_MS = 60_000;
const textDecoderAscii = new TextDecoder('ascii', { fatal: true });
const textEncoder = new TextEncoder();

const STATUS_LABELS = Object.freeze({
  0: 'Active',
  1: 'Production (Transfer Locked)',
  2: 'Leased',
  3: 'Expired',
  4: 'Locked (Suspended)',
});

/**
 * Create a single-use server-side authentication challenge + CSRF state.
 * Store `{ nonce, stateHashHex, clientDomain, mode, expectedOrigin, expectedRedirectUri, issuedAt, expiresAt }`
 * on the merchant backend bound to an `HttpOnly; Secure; SameSite=Lax` cookie.
 * @param {{
 *   clientDomain: string,
 *   mode?: 'owner' | 'subdomain' | 'any_xlm' | 'any_wallet' | 'minXldShares',
 *   expectedOrigin: string,
 *   expectedRedirectUri: string,
 *   ttlSeconds?: number,
 *   allowLocalhost?: boolean,
 *   nowSec?: number,
 * }} opts
 */
export async function createAuthChallenge({
  clientDomain,
  mode = 'owner',
  expectedOrigin,
  expectedRedirectUri,
  ttlSeconds = MAX_CHALLENGE_TTL_SEC,
  allowLocalhost = false,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  assertValidAuthMode(mode);
  const normClient = normalizeDomainInput(clientDomain);
  if (!normClient.isRoot) {
    throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'clientDomain must be a root .xlm domain');
  }
  const parsedOrigin = parseCanonicalAuthUrl(expectedOrigin, { allowLocalhost, allowQuery: false });
  const parsedRedirect = parseCanonicalAuthUrl(expectedRedirectUri, { allowLocalhost, allowQuery: false });
  if (parsedRedirect.origin !== parsedOrigin.origin) {
    throw new XlmAuthError('ORIGIN_MISMATCH', 'expectedRedirectUri origin must match expectedOrigin');
  }
  const ttl = Number(ttlSeconds);
  if (!Number.isInteger(ttl) || ttl < MIN_CHALLENGE_TTL_SEC || ttl > MAX_CHALLENGE_TTL_SEC) {
    throw new XlmAuthError(
      'INVALID_TTL',
      `ttlSeconds must be an integer in [${MIN_CHALLENGE_TTL_SEC}, ${MAX_CHALLENGE_TTL_SEC}]`
    );
  }

  const nonceBytes = new Uint8Array(32);
  const stateBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(nonceBytes);
  globalThis.crypto.getRandomValues(stateBytes);

  const nonce = base64UrlEncode(nonceBytes);
  const state = base64UrlEncode(stateBytes);
  const stateHashHex = await sha256Hex(state);

  return {
    nonce,
    state,
    stateHashHex,
    issuedAt: nowSec,
    expiresAt: nowSec + ttl,
    clientDomain: normClient.rootDomain,
    mode,
    expectedOrigin: parsedOrigin.origin,
    expectedRedirectUri: parsedRedirect.normalized,
  };
}

/**
 * Construct an unsubmittable `seqNum = '0'`, `fee = '100'`, finite-`timeBounds`
 * Stellar ManageData challenge transaction ready for wallet signing.
 * @param {{
 *   signerG: string,
 *   expectedOrigin: string,
 *   digestHex64: string,
 *   issuedAt: number,
 *   expiresAt: number,
 *   networkPassphrase?: string,
 * }} opts
 * @returns {string} Base64 TransactionEnvelope XDR
 */
export function buildAuthChallengeXdr({
  signerG,
  expectedOrigin,
  digestHex64,
  issuedAt,
  expiresAt,
  networkPassphrase = MAINNET_PASSPHRASE,
}) {
  if (!StrKey.isValidEd25519PublicKey(signerG)) {
    throw new XlmAuthError('INVALID_SIGNER', 'signerG must be a valid Stellar Ed25519 G... public key');
  }
  if (typeof digestHex64 !== 'string' || !/^[0-9a-f]{64}$/.test(digestHex64)) {
    throw new XlmAuthError('INVALID_DIGEST', 'digestHex64 must be a 64-char lowercase ASCII hex string');
  }
  const opName = buildManageDataOpName(expectedOrigin);
  // CRITICAL: `new Account(signerG, '-1')` produces `tx.sequence === '0'` after TransactionBuilder increments +1.
  const account = new Account(signerG, '-1');
  const tx = new TransactionBuilder(account, {
    fee: '100',
    networkPassphrase,
  })
    .addOperation(
      Operation.manageData({
        name: opName,
        value: textEncoder.encode(digestHex64),
      })
    )
    .addMemo(Memo.none())
    .setTimebounds(issuedAt, expiresAt)
    .build();

  if (tx.sequence !== '0') {
    throw new XlmAuthError('INTERNAL_SEQ_ERROR', 'Auth challenge sequence must equal 0');
  }
  return tx.toXDR();
}

/**
 * Sequential burst-and-failover JSON-RPC client for Soroban RPC (`fetch`-only).
 * @param {{ rpcUrls?: readonly string[], fetchImpl?: typeof fetch, timeoutMs?: number }} [opts]
 */
export function createSorobanRpcClient({
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
} = {}) {
  const cooldownUntil = new Map();
  let reqId = 1;

  async function callRpc(method, params) {
    const now = Date.now();
    const ordered = [];
    for (const url of rpcUrls) {
      if ((cooldownUntil.get(url) || 0) <= now) ordered.push(url);
    }
    if (ordered.length === 0) {
      ordered.push(...rpcUrls);
    }

    let lastErr = null;
    for (const url of ordered) {
      let attempt = 0;
      while (attempt < 2) {
        attempt++;
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
          const res = await fetchImpl(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ jsonrpc: '2.0', id: reqId++, method, params }),
            signal: controller.signal,
          });
          clearTimeout(timer);
          if (res.status === 429 || res.status >= 500) {
            cooldownUntil.set(url, Date.now() + COOLDOWN_MS);
            lastErr = new Error(`Soroban RPC ${url} returned HTTP ${res.status}`);
            if (attempt < 2) continue;
            break;
          }
          if (!res.ok) {
            lastErr = new Error(`Soroban RPC ${url} failed with HTTP ${res.status}`);
            break;
          }
          const json = await res.json();
          if (json?.error) {
            lastErr = new Error(`Soroban RPC ${url} error: ${json.error.message || JSON.stringify(json.error)}`);
            break;
          }
          return json.result;
        } catch (err) {
          clearTimeout(timer);
          cooldownUntil.set(url, Date.now() + COOLDOWN_MS);
          lastErr = err;
        }
      }
    }
    throw new XlmAuthError('RPC_UNAVAILABLE', `All Soroban RPC endpoints failed: ${lastErr?.message || 'unknown error'}`);
  }

  return {
    getLedgerEntries(keysBase64) {
      return callRpc('getLedgerEntries', { keys: keysBase64 });
    },
    simulateTransaction(txB64) {
      return callRpc('simulateTransaction', { transaction: txB64 });
    },
  };
}

/**
 * Build Soroban LedgerKey base64 string for `Registry` persistent storage keys.
 */
function buildRegistryLedgerKeyB64(scKeyVal, registryId = REGISTRY_CONTRACT_ID) {
  const lk = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(registryId).toScAddress(),
      key: scKeyVal,
      durability: xdr.ContractDataDurability.persistent,
    })
  );
  return lk.toXDR('base64');
}

export function buildDomainRecordKeyB64(nodeBytes, registryId = REGISTRY_CONTRACT_ID) {
  return buildRegistryLedgerKeyB64(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(nodeBytes)]),
    registryId
  );
}

export function buildReverseRecordKeyB64(address, registryId = REGISTRY_CONTRACT_ID) {
  return buildRegistryLedgerKeyB64(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('ReverseRecord'), new Address(address).toScVal()]),
    registryId
  );
}

export function buildAccountLedgerKeyB64(address) {
  const lk = xdr.LedgerKey.account(
    new xdr.LedgerKeyAccount({
      accountId: Keypair.fromPublicKey(address).xdrPublicKey(),
    })
  );
  return lk.toXDR('base64');
}

export function buildTrustlineLedgerKeyB64(address, assetCode = 'XLD', assetIssuer = XLD_ISSUER) {
  const lk = xdr.LedgerKey.trustline(
    new xdr.LedgerKeyTrustLine({
      accountId: Keypair.fromPublicKey(address).xdrPublicKey(),
      asset: new Asset(assetCode, assetIssuer).toTrustLineXDRObject(),
    })
  );
  return lk.toXDR('base64');
}

export function buildSacBalanceLedgerKeyB64(address, sacId = XLD_SAC_ID) {
  const lk = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(sacId).toScAddress(),
      key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('Balance'), new Address(address).toScVal()]),
      durability: xdr.ContractDataDurability.persistent,
    })
  );
  return lk.toXDR('base64');
}

/**
 * Decode a `DomainRecord` LedgerEntryData XDR string into normalized JS fields.
 */
export function decodeDomainRecordEntry(entry) {
  if (!entry?.xdr) return null;
  const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
  if (decoded.type !== 'contractData') return null;
  const native = scValToNative(decoded.contractData.val);
  if (!native || typeof native !== 'object') return null;

  const rawRecords = native.records instanceof Map
    ? Object.fromEntries(native.records)
    : (native.records || {});

  return {
    owner: String(native.owner || ''),
    records: rawRecords,
    registeredAt: BigInt(native.registered_at ?? 0),
    expiresAt: BigInt(native.expires_at ?? 0),
    node: native.node instanceof Uint8Array ? native.node : new Uint8Array(native.node || []),
    commitmentTier: Number(native.commitment_tier ?? 0),
    parentNode: native.parent_node instanceof Uint8Array ? native.parent_node : new Uint8Array(native.parent_node || []),
    status: Number(native.status ?? 0),
    tokenId: BigInt(native.token_id ?? 0),
    liveUntilLedgerSeq: Number(entry.liveUntilLedgerSeq || 0),
  };
}

function decodeAccountEntry(entry) {
  if (!entry?.xdr) return null;
  const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
  if (decoded.type !== 'account') return null;
  const acc = decoded.account;
  const thresholds = acc.thresholds?.value instanceof Uint8Array
    ? acc.thresholds.value
    : new Uint8Array(acc.thresholds || [0, 0, 0, 0]);
  const signers = [];
  for (const s of acc.signers || []) {
    if (s.key?.type === 'signerKeyTypeEd25519' && s.key.ed25519?.value) {
      signers.push({
        pubKeyBytes: s.key.ed25519.value,
        address: StrKey.encodeEd25519PublicKey(s.key.ed25519.value),
        weight: Number(s.weight || 0),
      });
    }
  }
  return {
    masterWeight: Number(thresholds[0] ?? 0),
    lowThreshold: Number(thresholds[1] ?? 0),
    medThreshold: Number(thresholds[2] ?? 0),
    highThreshold: Number(thresholds[3] ?? 0),
    signers,
  };
}

function decodeTrustlineEntry(entry) {
  if (!entry?.xdr) {
    return { exists: false, authorized: false, balance: 0n, sellingLiabilities: 0n, available: 0n };
  }
  const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
  if (decoded.type !== 'trustline') {
    return { exists: false, authorized: false, balance: 0n, sellingLiabilities: 0n, available: 0n };
  }
  const tl = decoded.trustLine;
  const balance = BigInt(tl.balance ?? 0);
  const flags = Number(tl.flags ?? 0);
  const authorized = (flags & AUTHORIZED_FLAG) !== 0;
  let sellingLiabilities = 0n;
  if ((tl.ext?.type === 'v1' || tl.ext?.type === 1) && tl.ext.v1?.liabilities) {
    sellingLiabilities = BigInt(tl.ext.v1.liabilities.selling ?? 0);
  }
  const available = balance > sellingLiabilities ? balance - sellingLiabilities : 0n;
  return { exists: true, authorized, balance, sellingLiabilities, available };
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
    // Fall through to missing
  }
  return { exists: false, authorized: false, balance: 0n };
}

function parseRequiredXldShares(mode, minXldShares) {
  if (mode !== 'minXldShares' && (minXldShares === undefined || minXldShares === null)) {
    return null;
  }
  const rawMin = String(minXldShares ?? '').trim();
  if (!/^\d+$/.test(rawMin)) {
    throw new XlmAuthError('INVALID_MIN_XLD', 'minXldShares must be a non-negative integer stroop string');
  }
  const required = BigInt(rawMin);
  if (mode === 'minXldShares' && required <= 0n) {
    throw new XlmAuthError('INVALID_MIN_XLD', 'minXldShares mode requires minXldShares > 0');
  }
  return required;
}

function decodeReverseRecordEntry(entry) {
  if (!entry?.xdr) return null;
  const decoded = xdr.LedgerEntryData.fromXDR(entry.xdr, 'base64');
  if (decoded.type !== 'contractData') return null;
  const val = scValToNative(decoded.contractData.val);
  return val instanceof Uint8Array && val.length === 32 ? val : null;
}

/**
 * Fallback simulation to detect archived persistent DomainRecord entries (`restorePreamble`).
 */
export async function checkDomainArchivalStatus(rpc, nodeBytes, { registryId = REGISTRY_CONTRACT_ID, networkPassphrase = MAINNET_PASSPHRASE } = {}) {
  try {
    const contract = new Contract(registryId);
    const tx = new TransactionBuilder(new Account(DUMMY_SIM_SOURCE, '-1'), {
      fee: '100',
      networkPassphrase,
    })
      .addOperation(contract.call('get_record_by_node', xdr.ScVal.scvBytes(nodeBytes)))
      .setTimeout(30)
      .build();
    const sim = await rpc.simulateTransaction(tx.toXDR());
    if (sim?.restorePreamble?.transactionData) {
      return { archived: true, restorePreamble: sim.restorePreamble };
    }
  } catch {
    // Fall through to missing
  }
  return { archived: false, restorePreamble: null };
}

/**
 * Enforce active, non-locked, non-expired DomainRecord state.
 */
async function assertDomainRecordLive(record, domainLabel, nodeBytes, rpc, { allowGracePeriod, nowSec, registryId, networkPassphrase }) {
  if (!record) {
    const arch = await checkDomainArchivalStatus(rpc, nodeBytes, { registryId, networkPassphrase });
    if (arch.archived) {
      throw new XlmAuthError(
        'DOMAIN_ARCHIVED_RESTORE_REQUIRED',
        `Domain '${domainLabel}' record is archived on Soroban and must be restored before signing in`,
        { domain: domainLabel }
      );
    }
    throw new XlmAuthError('DOMAIN_NOT_FOUND', `Domain '${domainLabel}' does not exist on-chain`, { domain: domainLabel });
  }
  if (record.status === DOMAIN_STATUS_LOCKED) {
    throw new XlmAuthError('DOMAIN_LOCKED', `Domain '${domainLabel}' is locked by protocol policy`, { domain: domainLabel });
  }
  const nowBig = BigInt(nowSec);
  if (record.expiresAt > 0n && nowBig > record.expiresAt) {
    if (allowGracePeriod && nowBig <= record.expiresAt + BigInt(GRACE_PERIOD_SEC)) {
      return;
    }
    if (nowBig <= record.expiresAt + BigInt(GRACE_PERIOD_SEC)) {
      throw new XlmAuthError(
        'DOMAIN_IN_GRACE_PERIOD',
        `Domain '${domainLabel}' has expired and is in its 30-day renewal grace period`,
        { domain: domainLabel, expiresAt: Number(record.expiresAt) }
      );
    }
    throw new XlmAuthError('DOMAIN_EXPIRED', `Domain '${domainLabel}' has expired`, { domain: domainLabel });
  }
}

/**
 * Verify Ed25519 signatures on a Transaction against on-chain AccountEntry weights
 * (strict SEP-0010 deduplication, `{ zip215: false }`, rejecting revoked `masterWeight = 0`).
 */
async function verifyTxSignaturesSep10(tx, signerG, accountEntry, thresholdLevel = 'med') {
  if (!tx.signatures || tx.signatures.length === 0 || tx.signatures.length > 20) {
    throw new XlmAuthError('INVALID_SIGNATURE_COUNT', 'Transaction must contain between 1 and 20 signatures');
  }

  const txHash = tx.hash();
  const candidates = new Map();

  if (accountEntry) {
    if (accountEntry.masterWeight > 0) {
      candidates.set(signerG, {
        pubKeyBytes: StrKey.decodeEd25519PublicKey(signerG),
        weight: accountEntry.masterWeight,
      });
    }
    for (const s of accountEntry.signers) {
      if (s.weight > 0) {
        candidates.set(s.address, { pubKeyBytes: s.pubKeyBytes, weight: s.weight });
      }
    }
    if (candidates.size === 0) {
      throw new XlmAuthError('NO_ACTIVE_SIGNERS', 'On-chain account has zero active Ed25519 signers or masterWeight is 0');
    }
  } else {
    candidates.set(signerG, {
      pubKeyBytes: StrKey.decodeEd25519PublicKey(signerG),
      weight: 1,
    });
  }

  const matchedAddresses = new Set();
  let totalWeight = 0;

  for (const decSig of tx.signatures) {
    const sigBytes = decSig?.signature?.value;
    const hintBytes = decSig?.hint?.value;
    if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== 64) {
      throw new XlmAuthError('INVALID_SIGNATURE', 'Malformed signature bytes');
    }

    // Order hint-matching candidates first, then fallback to remaining candidates
    const prioritized = [];
    const others = [];
    for (const [addr, info] of candidates.entries()) {
      const hintMatches = hintBytes instanceof Uint8Array
        && hintBytes.length === 4
        && info.pubKeyBytes[28] === hintBytes[0]
        && info.pubKeyBytes[29] === hintBytes[1]
        && info.pubKeyBytes[30] === hintBytes[2]
        && info.pubKeyBytes[31] === hintBytes[3];
      if (hintMatches) prioritized.push([addr, info]);
      else others.push([addr, info]);
    }

    let matchedAddr = null;
    for (const [addr, info] of [...prioritized, ...others]) {
      const valid = await ed25519.verifyAsync(sigBytes, txHash, info.pubKeyBytes, { zip215: false });
      if (valid) {
        matchedAddr = addr;
        break;
      }
    }

    if (!matchedAddr) {
      throw new XlmAuthError('INVALID_SIGNATURE', 'Transaction contains an invalid or unauthorized Ed25519 signature');
    }
    if (matchedAddresses.has(matchedAddr)) {
      throw new XlmAuthError('DUPLICATE_SIGNER', 'Transaction contains duplicate signatures from the same signer');
    }
    matchedAddresses.add(matchedAddr);
    totalWeight += candidates.get(matchedAddr).weight;
  }

  const requiredThreshold = accountEntry
    ? Math.max(1, thresholdLevel === 'low' ? accountEntry.lowThreshold : accountEntry.medThreshold)
    : 1;

  if (totalWeight < requiredThreshold) {
    throw new XlmAuthError(
      'INSUFFICIENT_SIGNER_WEIGHT',
      `Signature weight ${totalWeight} does not satisfy required threshold ${requiredThreshold}`
    );
  }
}

/**
 * Verify TLD binding (`sha256("${label}.xlm") === expectedNode`) to prevent
 * forged non-`.xlm` TLDs from `register_with_ustry`.
 */
async function assertTldBinding(record, expectedLabel, expectedNodeBytes) {
  const rawName = String(record?.records?.name || '').trim().toLowerCase();
  const cleanLabel = rawName.endsWith('.xlm') ? rawName.slice(0, -4) : rawName;
  if (!cleanLabel || cleanLabel !== expectedLabel) {
    throw new XlmAuthError('TLD_BINDING_MISMATCH', 'On-chain DomainRecord name record does not match claimed .xlm domain');
  }
  const computed = await sha256Bytes(textEncoder.encode(`${cleanLabel}.xlm`));
  if (!constantTimeEqual(computed, expectedNodeBytes) || !constantTimeEqual(record.node, expectedNodeBytes)) {
    throw new XlmAuthError('TLD_BINDING_MISMATCH', 'DomainRecord node hash fails .xlm TLD binding check');
  }
}

/**
 * Verify subdomain record hierarchy, non-orphan invariants, and optional `auth_epoch`.
 */
async function assertValidSubdomainRecord(subRecord, parentRecord, subNorm, parentNode, signerG, opts) {
  if (subRecord.owner.startsWith('C')) {
    throw new XlmAuthError('ERR_CONTRACT_OWNER_UNSUPPORTED', 'Smart contract C... domain owners are supported in Phase 2');
  }
  if (subRecord.owner !== signerG) {
    throw new XlmAuthError('OWNER_MISMATCH', `Signer does not own subdomain ${subNorm.fullDomain}`);
  }
  if (subRecord.commitmentTier !== SUBDOMAIN_COMMITMENT_TIER || subRecord.tokenId !== 0n) {
    throw new XlmAuthError('FORGED_SUBDOMAIN', 'Subdomain record failed commitment_tier / token_id verification');
  }
  if (!constantTimeEqual(subRecord.parentNode, parentNode)) {
    throw new XlmAuthError('FORGED_SUBDOMAIN', 'Subdomain parent_node does not match expected parent domain node');
  }
  if (!constantTimeEqual(parentRecord.parentNode, ZERO_NODE_32)) {
    throw new XlmAuthError('INVALID_PARENT_DOMAIN', 'Parent domain cannot itself be a subdomain');
  }
  if (subRecord.registeredAt < parentRecord.registeredAt) {
    throw new XlmAuthError('ORPHANED_SUBDOMAIN', 'Subdomain predates current parent domain registration');
  }
  const authEpochRaw = parentRecord.records?.auth_epoch;
  if (typeof authEpochRaw === 'string' && /^\d+$/.test(authEpochRaw.trim())) {
    if (subRecord.registeredAt < BigInt(authEpochRaw.trim())) {
      throw new XlmAuthError('SUBDOMAIN_EPOCH_REVOKED', 'Subdomain predates parent domain auth_epoch');
    }
  }
  if (opts.minSubdomainRegisteredAt !== undefined && opts.minSubdomainRegisteredAt !== null) {
    if (subRecord.registeredAt < BigInt(opts.minSubdomainRegisteredAt)) {
      throw new XlmAuthError('SUBDOMAIN_EPOCH_REVOKED', 'Subdomain predates configured minSubdomainRegisteredAt');
    }
  }
  if (opts.pinnedOwner && parentRecord.owner !== opts.pinnedOwner) {
    throw new XlmAuthError('PINNED_OWNER_MISMATCH', 'Parent domain owner does not match pinnedOwner');
  }
}

/**
 * Verify a signed Sign in with .xlm proof against Soroban Registry & Account state.
 * Fail-closed across all 5 modes (`owner`, `subdomain`, `any_xlm`, `any_wallet`, `minXldShares`).
 */
export async function verifyXlmAuthProof(opts) {
  const {
    signedXdr,
    mode = 'owner',
    clientDomain,
    expectedOrigin,
    expectedRedirectUri,
    expectedNonce,
    expectedState,
    subjectDomain = '',
    pinnedOwner = undefined,
    minXldShares = undefined,
    minSubdomainRegisteredAt = undefined,
    allowGracePeriod = false,
    allowSubdomains = false,
    allowLocalhost = false,
    thresholdLevel = 'med',
    deductSellingLiabilities = true,
    networkPassphrase = MAINNET_PASSPHRASE,
    registryId = REGISTRY_CONTRACT_ID,
    rpcUrls = DEFAULT_RPC_URLS,
    fetchImpl = globalThis.fetch,
    nowSec = Math.floor(Date.now() / 1000),
  } = opts || {};

  assertValidAuthMode(mode);
  if (typeof signedXdr !== 'string' || !signedXdr.trim()) {
    throw new XlmAuthError('MISSING_XDR', 'signedXdr is required');
  }
  const clientNorm = normalizeDomainInput(clientDomain);
  if (!clientNorm.isRoot) {
    throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'clientDomain must be a root .xlm domain');
  }
  if (typeof expectedNonce !== 'string' || expectedNonce.length < 16) {
    throw new XlmAuthError('INVALID_NONCE', 'expectedNonce must be >= 16 chars');
  }
  if (typeof expectedState !== 'string' || expectedState.length < 16) {
    throw new XlmAuthError('INVALID_STATE', 'expectedState must be >= 16 chars');
  }

  const parsedOrigin = parseCanonicalAuthUrl(expectedOrigin, { allowLocalhost, allowQuery: false });
  const parsedRedirect = parseCanonicalAuthUrl(expectedRedirectUri, { allowLocalhost, allowQuery: true });
  if (parsedRedirect.origin !== parsedOrigin.origin) {
    throw new XlmAuthError('ORIGIN_MISMATCH', 'expectedRedirectUri origin must match expectedOrigin');
  }

  const requiredXldShares = parseRequiredXldShares(mode, minXldShares);

  // 1. Envelope type & strict tx structural validation (pre-RPC, 0 external calls)
  let envelope;
  try {
    envelope = xdr.TransactionEnvelope.fromXDR(signedXdr, 'base64');
  } catch (err) {
    throw new XlmAuthError('MALFORMED_XDR', `Invalid base64 TransactionEnvelope: ${err.message}`);
  }
  if (envelope.type !== 'envelopeTypeTx') {
    throw new XlmAuthError(
      'UNSUPPORTED_ENVELOPE_TYPE',
      `Only TransactionV1 (envelopeTypeTx) is allowed; got ${envelope.type}`
    );
  }

  let tx;
  try {
    tx = TransactionBuilder.fromXDR(signedXdr, networkPassphrase);
  } catch (err) {
    throw new XlmAuthError('MALFORMED_TX', `Failed to parse transaction for network: ${err.message}`);
  }
  if (!(tx instanceof Transaction)) {
    throw new XlmAuthError('UNSUPPORTED_ENVELOPE_TYPE', 'FeeBumpTransaction envelopes are forbidden');
  }

  if (tx.sequence !== '0') {
    throw new XlmAuthError('INVALID_SEQUENCE', `Auth challenge sequence must be '0', got '${tx.sequence}'`);
  }
  if (String(tx.fee) !== '100') {
    throw new XlmAuthError('INVALID_FEE', `Auth challenge fee must be '100' stroops, got '${tx.fee}'`);
  }
  if (tx.memo?.type !== 'none') {
    throw new XlmAuthError('FORBIDDEN_MEMO', 'Auth challenge transactions must use MEMO_NONE');
  }
  if (
    tx.ledgerBounds
    || tx.minAccountSequence
    || tx.minAccountSequenceAge
    || tx.minAccountSequenceLedgerGap
    || (tx.extraSigners && tx.extraSigners.length > 0)
  ) {
    throw new XlmAuthError('FORBIDDEN_PRECONDITIONS', 'Extra CAP-0021 preconditions are forbidden in auth challenges');
  }
  if (!tx.timeBounds) {
    throw new XlmAuthError('MISSING_TIMEBOUNDS', 'Finite timeBounds are required');
  }
  const minTime = Number(tx.timeBounds.minTime);
  const maxTime = Number(tx.timeBounds.maxTime);
  if (
    !Number.isSafeInteger(minTime)
    || !Number.isSafeInteger(maxTime)
    || minTime <= 0
    || maxTime <= minTime
    || (maxTime - minTime) > MAX_CHALLENGE_TTL_SEC
  ) {
    throw new XlmAuthError('INVALID_TIMEBOUNDS', 'Auth challenge timeBounds are infinite or exceed 300s');
  }
  if (minTime > nowSec + MAX_CLOCK_SKEW_SEC || nowSec > maxTime) {
    throw new XlmAuthError('CHALLENGE_EXPIRED', 'Auth challenge is expired or not yet valid');
  }

  const signerG = tx.source;
  if (signerG.startsWith('C')) {
    throw new XlmAuthError('ERR_CONTRACT_OWNER_UNSUPPORTED', 'Smart contract C... accounts are supported in Phase 2');
  }
  if (signerG.startsWith('M')) {
    throw new XlmAuthError('ERR_MUXED_UNSUPPORTED', 'Muxed M... accounts are not supported; sign with the underlying G... address');
  }
  if (!StrKey.isValidEd25519PublicKey(signerG)) {
    throw new XlmAuthError('INVALID_SIGNER', 'Invalid Stellar G... source account');
  }

  if (!tx.operations || tx.operations.length !== 1) {
    throw new XlmAuthError('INVALID_OPERATION_COUNT', 'Auth challenge must contain exactly 1 operation');
  }
  const op = tx.operations[0];
  if (op.type !== 'manageData') {
    throw new XlmAuthError('INVALID_OPERATION_TYPE', 'Auth challenge operation must be manageData');
  }
  if (op.source !== undefined && op.source !== signerG) {
    throw new XlmAuthError('INVALID_OP_SOURCE', 'Foreign operation source account is forbidden');
  }
  if (typeof op.name !== 'string' || op.name.startsWith('xlm.domains:')) {
    throw new XlmAuthError('FORBIDDEN_OP_NAME', 'ManageData operation name violates protocol domain separation');
  }
  const expectedOpName = buildManageDataOpName(parsedOrigin.origin);
  if (op.name !== expectedOpName) {
    throw new XlmAuthError('OP_NAME_MISMATCH', `Expected ManageData name '${expectedOpName}', got '${op.name}'`);
  }
  if (!(op.value instanceof Uint8Array) || op.value.length !== 64) {
    throw new XlmAuthError('INVALID_OP_VALUE', 'ManageData value must be a 64-byte lowercase ASCII hex SHA-256 digest');
  }
  let opValueAscii;
  try {
    opValueAscii = textDecoderAscii.decode(op.value);
  } catch {
    throw new XlmAuthError('INVALID_OP_VALUE', 'ManageData value must be pure ASCII hex');
  }
  if (!/^[0-9a-f]{64}$/.test(opValueAscii)) {
    throw new XlmAuthError('INVALID_OP_VALUE', 'ManageData value must be 64 lowercase hex characters');
  }

  // 2. Determine target subject domain norm per mode
  let subjectNorm = null;
  const trimmedSubject = String(subjectDomain || '').trim();
  if (mode === 'owner') {
    subjectNorm = trimmedSubject ? normalizeDomainInput(trimmedSubject) : clientNorm;
    if (subjectNorm.fullDomain !== clientNorm.fullDomain) {
      throw new XlmAuthError('SUBJECT_MISMATCH', 'In owner mode, subjectDomain must equal clientDomain');
    }
  } else if (mode === 'subdomain') {
    if (!trimmedSubject) {
      throw new XlmAuthError('MISSING_SUBJECT_DOMAIN', 'subdomain mode requires a sub.parent.xlm domain');
    }
    subjectNorm = normalizeDomainInput(trimmedSubject);
    if (!subjectNorm.isSubdomain || subjectNorm.rootDomain !== clientNorm.fullDomain) {
      throw new XlmAuthError('INVALID_SUBDOMAIN', `Subdomain must be a direct child of ${clientNorm.fullDomain}`);
    }
  } else if (mode === 'any_xlm') {
    if (!trimmedSubject) {
      throw new XlmAuthError('MISSING_SUBJECT_DOMAIN', 'any_xlm mode requires a verified .xlm domain');
    }
    subjectNorm = normalizeDomainInput(trimmedSubject);
    if (subjectNorm.isSubdomain && !allowSubdomains) {
      throw new XlmAuthError('SUBDOMAIN_NOT_ALLOWED', 'Subdomains are disabled unless allowSubdomains: true is configured');
    }
  } else {
    // any_wallet or minXldShares
    if (trimmedSubject) {
      subjectNorm = normalizeDomainInput(trimmedSubject);
      if (subjectNorm.isSubdomain && !allowSubdomains) {
        throw new XlmAuthError('SUBDOMAIN_NOT_ALLOWED', 'Subdomains are disabled unless allowSubdomains: true is configured');
      }
    }
  }

  // 3. Recompute length-prefixed SHA-256 digest & verify against ManageData value BEFORE RPC
  const stateHashHex = await sha256Hex(expectedState);
  const expectedDigestHex = await computeCanonicalChallengeDigest({
    networkPassphrase,
    mode,
    clientDomain: clientNorm.fullDomain,
    expectedOrigin: parsedOrigin.origin,
    expectedRedirectUri: parsedRedirect.normalized,
    subjectDomain: subjectNorm ? subjectNorm.fullDomain : '',
    signerG,
    nonce: expectedNonce,
    stateHashHex,
    issuedAt: minTime,
    expiresAt: maxTime,
  });

  if (!constantTimeEqual(opValueAscii, expectedDigestHex)) {
    throw new XlmAuthError('CHALLENGE_DIGEST_MISMATCH', 'Signed challenge digest does not match expected session parameters');
  }

  // 4. Build single batched Soroban getLedgerEntries request
  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  const keySlot = new Map();
  const keysB64 = [];
  const addKey = (slot, b64) => {
    if (!keySlot.has(slot)) {
      keySlot.set(slot, keysB64.length);
      keysB64.push(b64);
    }
    return keySlot.get(slot);
  };

  const clientNode = await computeNodeAsync(clientNorm.fullDomain);
  const subjectNode = subjectNorm ? await computeNodeAsync(subjectNorm.fullDomain) : null;
  const subjectParentNode = subjectNorm?.isSubdomain
    ? await computeNodeAsync(subjectNorm.rootDomain)
    : null;

  const accIdx = addKey('account', buildAccountLedgerKeyB64(signerG));
  const clientIdx = addKey('client', buildDomainRecordKeyB64(clientNode, registryId));

  let subjectIdx = clientIdx;
  if (subjectNorm && subjectNorm.fullDomain !== clientNorm.fullDomain) {
    subjectIdx = addKey('subject', buildDomainRecordKeyB64(subjectNode, registryId));
  }

  let subjectParentIdx = null;
  if (subjectNorm?.isSubdomain) {
    subjectParentIdx = subjectNorm.rootDomain === clientNorm.fullDomain
      ? clientIdx
      : addKey('subjectParent', buildDomainRecordKeyB64(subjectParentNode, registryId));
  }

  let reverseIdx = null;
  if ((mode === 'any_wallet' || mode === 'minXldShares') && !subjectNorm) {
    reverseIdx = addKey('reverse', buildReverseRecordKeyB64(signerG, registryId));
  }

  let trustlineIdx = null;
  if (requiredXldShares !== null) {
    trustlineIdx = addKey('trustline', buildTrustlineLedgerKeyB64(signerG, 'XLD', XLD_ISSUER));
  }

  const rpcRes = await rpc.getLedgerEntries(keysB64);
  const rawEntries = Array.isArray(rpcRes?.entries) ? rpcRes.entries : [];

  // Map returned entries back to requested keys by decoding their key XDR or matching key field
  const entryByKeyB64 = new Map();
  for (const item of rawEntries) {
    if (item?.key) entryByKeyB64.set(item.key, item);
  }
  const getEntryAt = (idx) => (idx !== null && idx !== undefined ? entryByKeyB64.get(keysB64[idx]) || null : null);

  // 5. Verify SEP-0010 Ed25519 signature(s) against live AccountEntry (or unfunded master key)
  const accountEntry = decodeAccountEntry(getEntryAt(accIdx));
  await verifyTxSignaturesSep10(tx, signerG, accountEntry, thresholdLevel);

  // 6. Verify clientDomain (all 5 modes anchor auth_origin on-chain!)
  const clientRecord = decodeDomainRecordEntry(getEntryAt(clientIdx));
  await assertDomainRecordLive(clientRecord, clientNorm.fullDomain, clientNode, rpc, {
    allowGracePeriod: false,
    nowSec,
    registryId,
    networkPassphrase,
  });

  const originCheck = matchRedirectUriAgainstAuthOrigin(
    parsedRedirect.normalized,
    clientRecord.records?.auth_origin || '',
    { allowLocalhost }
  );
  if (!originCheck.ok) {
    throw new XlmAuthError(originCheck.code, originCheck.reason);
  }

  // 7. Mode-specific live Soroban assertions
  let resolvedDomain = null;
  let resolvedNodeHex = null;
  let resolvedTokenId = null;
  let resolvedExpiresAt = null;
  let resolvedPfp = null;

  if (mode === 'owner') {
    if (clientRecord.owner.startsWith('C')) {
      throw new XlmAuthError('ERR_CONTRACT_OWNER_UNSUPPORTED', 'Smart contract C... owners are supported in Phase 2');
    }
    if (clientRecord.owner !== signerG) {
      throw new XlmAuthError('OWNER_MISMATCH', `Signer ${signerG} is not the on-chain owner of ${clientNorm.fullDomain}`);
    }
    if (pinnedOwner && clientRecord.owner !== pinnedOwner) {
      throw new XlmAuthError('PINNED_OWNER_MISMATCH', 'Domain owner does not match pinnedOwner');
    }
    await assertTldBinding(clientRecord, clientNorm.rootLabel, clientNode);
    resolvedDomain = clientNorm.fullDomain;
    resolvedNodeHex = bytesToHex(clientNode);
    resolvedTokenId = clientRecord.tokenId.toString();
    resolvedExpiresAt = Number(clientRecord.expiresAt);
    resolvedPfp = clientRecord.records?.pfp || null;
  } else if (mode === 'subdomain') {
    const subRecord = decodeDomainRecordEntry(getEntryAt(subjectIdx));
    await assertDomainRecordLive(subRecord, subjectNorm.fullDomain, subjectNode, rpc, {
      allowGracePeriod,
      nowSec,
      registryId,
      networkPassphrase,
    });
    await assertValidSubdomainRecord(subRecord, clientRecord, subjectNorm, clientNode, signerG, {
      minSubdomainRegisteredAt,
      pinnedOwner,
    });
    resolvedDomain = subjectNorm.fullDomain;
    resolvedNodeHex = bytesToHex(subjectNode);
    resolvedTokenId = subRecord.tokenId.toString();
    resolvedExpiresAt = Number(subRecord.expiresAt);
    resolvedPfp = subRecord.records?.pfp || null;
  } else if (subjectNorm) {
    // any_xlm (or any_wallet / minXldShares with explicitly signed subjectDomain)
    const subjectRecord = decodeDomainRecordEntry(getEntryAt(subjectIdx));
    await assertDomainRecordLive(subjectRecord, subjectNorm.fullDomain, subjectNode, rpc, {
      allowGracePeriod,
      nowSec,
      registryId,
      networkPassphrase,
    });
    if (subjectNorm.isSubdomain) {
      const parentRecord = decodeDomainRecordEntry(getEntryAt(subjectParentIdx));
      await assertDomainRecordLive(parentRecord, subjectNorm.rootDomain, subjectParentNode, rpc, {
        allowGracePeriod,
        nowSec,
        registryId,
        networkPassphrase,
      });
      await assertValidSubdomainRecord(subjectRecord, parentRecord, subjectNorm, subjectParentNode, signerG, {
        minSubdomainRegisteredAt,
        pinnedOwner,
      });
    } else {
      if (subjectRecord.owner.startsWith('C')) {
        throw new XlmAuthError('ERR_CONTRACT_OWNER_UNSUPPORTED', 'Smart contract C... owners are supported in Phase 2');
      }
      if (subjectRecord.owner !== signerG) {
        throw new XlmAuthError('OWNER_MISMATCH', `Signer does not own ${subjectNorm.fullDomain}`);
      }
      if (subjectRecord.commitmentTier === SUBDOMAIN_COMMITMENT_TIER || !constantTimeEqual(subjectRecord.parentNode, ZERO_NODE_32) || subjectRecord.tokenId <= 0n) {
        throw new XlmAuthError('FORGED_ROOT_DOMAIN', 'Record is not a registered root .xlm NFT domain');
      }
      await assertTldBinding(subjectRecord, subjectNorm.rootLabel, subjectNode);
      if (pinnedOwner && subjectRecord.owner !== pinnedOwner) {
        throw new XlmAuthError('PINNED_OWNER_MISMATCH', 'Domain owner does not match pinnedOwner');
      }
    }
    resolvedDomain = subjectNorm.fullDomain;
    resolvedNodeHex = bytesToHex(subjectNode);
    resolvedTokenId = subjectRecord.tokenId.toString();
    resolvedExpiresAt = Number(subjectRecord.expiresAt);
    resolvedPfp = subjectRecord.records?.pfp || null;
  } else if (reverseIdx !== null) {
    // any_wallet / minXldShares enrichment from ReverseRecord (never fails auth if absent/unowned)
    const revNode = decodeReverseRecordEntry(getEntryAt(reverseIdx));
    if (revNode) {
      try {
        const revKeyB64 = buildDomainRecordKeyB64(revNode, registryId);
        const revLookup = await rpc.getLedgerEntries([revKeyB64]);
        const revRec = decodeDomainRecordEntry(revLookup?.entries?.[0]);
        if (
          revRec
          && revRec.owner === signerG
          && revRec.status !== DOMAIN_STATUS_LOCKED
          && BigInt(nowSec) <= revRec.expiresAt
          && revRec.records?.name
        ) {
          const cleanName = String(revRec.records.name).trim().toLowerCase().replace(/\.xlm$/, '');
          const normRev = normalizeDomainInput(cleanName);
          const expectedRevNode = await sha256Bytes(textEncoder.encode(normRev.rootDomain));
          if (constantTimeEqual(expectedRevNode, revNode) && revRec.tokenId > 0n) {
            resolvedDomain = normRev.rootDomain;
            resolvedNodeHex = bytesToHex(revNode);
            resolvedTokenId = revRec.tokenId.toString();
            resolvedExpiresAt = Number(revRec.expiresAt);
            resolvedPfp = revRec.records?.pfp || null;
          }
        }
      } catch {
        // Optional enrichment only; never block any_wallet on missing/stale reverse lookup
      }
    }
  }

  // 8. Optional / required XLD Vault share threshold check (classic G... SAC trustline)
  let xldInfo = null;
  if (trustlineIdx !== null) {
    xldInfo = decodeTrustlineEntry(getEntryAt(trustlineIdx));
    const effective = deductSellingLiabilities ? xldInfo.available : xldInfo.balance;
    if (!xldInfo.exists || !xldInfo.authorized || effective < requiredXldShares) {
      throw new XlmAuthError(
        'INSUFFICIENT_XLD_SHARES',
        `Signer holds ${effective.toString()} available XLD stroops; required ${requiredXldShares.toString()}`,
        {
          requiredShares: requiredXldShares.toString(),
          availableShares: effective.toString(),
          authorized: xldInfo.authorized,
        }
      );
    }
  }

  return {
    ok: true,
    sub: resolvedNodeHex ? `xlm:${resolvedNodeHex}:${signerG}` : `stellar:pubnet:${signerG}`,
    address: signerG,
    domain: resolvedDomain,
    node: resolvedNodeHex,
    tokenId: resolvedTokenId,
    expiresAt: resolvedExpiresAt,
    pfp: resolvedPfp,
    authEpoch: typeof clientRecord.records?.auth_epoch === 'string' && /^\d+$/.test(clientRecord.records.auth_epoch.trim()) ? clientRecord.records.auth_epoch.trim() : null,
    xldShares: xldInfo ? (deductSellingLiabilities ? xldInfo.available.toString() : xldInfo.balance.toString()) : null,
    clientDomain: clientNorm.fullDomain,
    expectedOrigin: parsedOrigin.origin,
    mode,
    issuedAt: minTime,
    expiresAtChallenge: maxTime,
    originWarning: originCheck.warning,
  };
}

function decodeSolanaSignatureBytes(sigInput) {
  if (sigInput instanceof Uint8Array) {
    if (sigInput.length !== 64) {
      throw new XlmAuthError('INVALID_SIGNATURE', 'Solana signature must be 64 bytes');
    }
    return sigInput;
  }
  const raw = String(sigInput || '').trim();
  if (!raw) {
    throw new XlmAuthError('INVALID_SIGNATURE', 'Missing Solana signature');
  }
  const cleanHex = raw.startsWith('0x') || raw.startsWith('0X') ? raw.slice(2) : raw;
  if (/^[0-9a-fA-F]{128}$/.test(cleanHex)) {
    return hexToBytes(cleanHex);
  }
  if (/^[1-9A-HJ-NP-Za-km-z]{64,96}$/.test(raw)) {
    try {
      const b58 = decodeBase58(raw);
      if (b58.length === 64) return b58;
    } catch {
      // Fall through to base64url / base64
    }
  }
  if (/^[A-Za-z0-9_-]{85,88}=*$/.test(raw)) {
    try {
      const b64u = base64UrlDecode(raw.replace(/=+$/, ''));
      if (b64u.length === 64) return b64u;
    } catch {
      // Fall through to standard base64
    }
  }
  const b64 = raw.replace(/-/g, '+').replace(/_/g, '/');
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  let decoded;
  try {
    const bin = atob(b64 + pad);
    decoded = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) decoded[i] = bin.charCodeAt(i);
  } catch {
    throw new XlmAuthError('INVALID_SIGNATURE', 'Malformed Solana signature encoding');
  }
  if (decoded.length !== 64) {
    throw new XlmAuthError('INVALID_SIGNATURE', `Solana signature must decode to 64 bytes, got ${decoded.length}`);
  }
  return decoded;
}

/**
 * Verify a multichain wallet signature proof (`evm` SIWE EIP-191 or `solana` SIWS Ed25519).
 * Fail-closed: strictly restricted to `mode === 'any_wallet'` and validates on-chain
 * `clientDomain` `auth_origin` via Soroban RPC before returning a verified session.
 */
export async function verifyMultichainAuthProof(opts) {
  const {
    chain,
    chainId = 1,
    address,
    message,
    signature,
    mode = 'any_wallet',
    clientDomain,
    expectedOrigin,
    expectedRedirectUri,
    expectedNonce,
    expectedState,
    issuedAt,
    expiresAt,
    minXldShares = undefined,
    allowLocalhost = false,
    networkPassphrase = MAINNET_PASSPHRASE,
    registryId = REGISTRY_CONTRACT_ID,
    rpcUrls = DEFAULT_RPC_URLS,
    evmRpcUrls = DEFAULT_EVM_RPC_URLS,
    fetchImpl = globalThis.fetch,
    nowSec = Math.floor(Date.now() / 1000),
  } = opts || {};

  const parsedChainId = Number(chainId);
  const evmChainId = Number.isSafeInteger(parsedChainId) && parsedChainId > 0 ? parsedChainId : 1;

  assertValidAuthMode(mode);
  if (mode !== 'any_wallet') {
    throw new XlmAuthError(
      'MULTICHAIN_REQUIRES_ANY_WALLET',
      `Multichain EVM/Solana sign-in is allowed only for mode='any_wallet' (got '${mode}')`
    );
  }
  const requiredXldShares = parseRequiredXldShares(mode, minXldShares);
  if (requiredXldShares !== null && requiredXldShares > 0n) {
    throw new XlmAuthError(
      'MULTICHAIN_UNSUPPORTED_MIN_XLD',
      'EVM/Solana multichain sign-in cannot satisfy Stellar XLD minXldShares gating'
    );
  }

  const normChain = String(chain || '').trim().toLowerCase();
  if (normChain !== 'evm' && normChain !== 'solana') {
    throw new XlmAuthError('UNSUPPORTED_CHAIN', `Unsupported multichain auth chain '${chain}'`);
  }

  const clientNorm = normalizeDomainInput(clientDomain);
  if (!clientNorm.isRoot) {
    throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'clientDomain must be a root .xlm domain');
  }
  if (typeof expectedNonce !== 'string' || expectedNonce.length < 16) {
    throw new XlmAuthError('INVALID_NONCE', 'expectedNonce must be >= 16 chars');
  }
  if (typeof expectedState !== 'string' || expectedState.length < 16) {
    throw new XlmAuthError('INVALID_STATE', 'expectedState must be >= 16 chars');
  }

  const parsedOrigin = parseCanonicalAuthUrl(expectedOrigin, { allowLocalhost, allowQuery: false });
  const parsedRedirect = parseCanonicalAuthUrl(expectedRedirectUri, { allowLocalhost, allowQuery: true });
  if (parsedRedirect.origin !== parsedOrigin.origin) {
    throw new XlmAuthError('ORIGIN_MISMATCH', 'expectedRedirectUri origin must match expectedOrigin');
  }

  const minTime = Number(issuedAt);
  const maxTime = Number(expiresAt);
  if (
    !Number.isSafeInteger(minTime)
    || !Number.isSafeInteger(maxTime)
    || minTime <= 0
    || maxTime <= minTime
    || (maxTime - minTime) > MAX_CHALLENGE_TTL_SEC
  ) {
    throw new XlmAuthError('INVALID_TIMEBOUNDS', 'Multichain auth timeBounds are invalid or exceed 300s');
  }
  if (minTime > nowSec + MAX_CLOCK_SKEW_SEC || nowSec > maxTime) {
    throw new XlmAuthError('CHALLENGE_EXPIRED', 'Multichain auth challenge is expired or not yet valid');
  }

  let normalizedAddress = '';
  if (normChain === 'evm') {
    const rawAddr = String(address || '').trim();
    if (!/^0x[0-9a-fA-F]{40}$/.test(rawAddr)) {
      throw new XlmAuthError('INVALID_SIGNER', 'EVM address must be a valid 0x 20-byte hex address');
    }
    normalizedAddress = rawAddr.toLowerCase();
  } else {
    const rawAddr = String(address || '').trim();
    const pubBytes = decodeBase58(rawAddr);
    if (pubBytes.length !== 32) {
      throw new XlmAuthError('INVALID_SIGNER', 'Solana address must decode to a 32-byte Ed25519 public key');
    }
    normalizedAddress = rawAddr;
  }

  const stateHashHex = await sha256Hex(expectedState);
  const expectedMessage = buildMultichainAuthMessage({
    chain: normChain,
    address: normalizedAddress,
    clientDomain: clientNorm.fullDomain,
    expectedOrigin: parsedOrigin.origin,
    expectedRedirectUri: parsedRedirect.normalized,
    nonce: expectedNonce,
    stateHashHex,
    issuedAt: minTime,
    expiresAt: maxTime,
  });
  if (typeof message !== 'string' || !constantTimeEqual(message, expectedMessage)) {
    throw new XlmAuthError('CHALLENGE_DIGEST_MISMATCH', 'Signed multichain auth message does not match expected session challenge');
  }

  if (normChain === 'evm') {
    const rawSig = String(signature || '').trim();
    const hexSig = rawSig.startsWith('0x') || rawSig.startsWith('0X') ? rawSig.slice(2) : rawSig;
    if (hexSig.length < 130 || hexSig.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hexSig)) {
      throw new XlmAuthError('INVALID_SIGNATURE', 'EVM signature must be valid hex of at least 65 bytes');
    }
    const msgBytes = textEncoder.encode(expectedMessage);
    const prefixBytes = textEncoder.encode(`\x19Ethereum Signed Message:\n${msgBytes.length}`);
    const digest = keccak_256(concatBytes(prefixBytes, msgBytes));

    let verified = false;
    if (hexSig.length === 130) {
      const sigBytes = hexToBytes(hexSig);
      const vRaw = sigBytes[64];
      const recovery = vRaw >= 27 ? vRaw - 27 : vRaw;
      if (recovery === 0 || recovery === 1) {
        try {
          const rec65 = new Uint8Array(65);
          rec65[0] = recovery;
          rec65.set(sigBytes.subarray(0, 64), 1);
          const recoveredCompressed = secp256k1.recoverPublicKey(rec65, digest, { prehash: false });
          const uncompressed = secp256k1.Point.fromBytes(recoveredCompressed).toBytes(false);
          const derivedAddr = `0x${bytesToHex(keccak_256(uncompressed.subarray(1)).slice(-20))}`;
          if (constantTimeEqual(derivedAddr, normalizedAddress)) {
            verified = true;
          }
        } catch {}
      }
    }

    if (!verified) {
      verified = await verifyEvmSmartWalletSignature({
        address: normalizedAddress,
        digest,
        sigHexNo0x: hexSig,
        chainId: evmChainId,
        evmRpcUrls,
        fetchImpl,
      });
    }

    if (!verified) {
      throw new XlmAuthError('INVALID_SIGNATURE', 'EVM EOA / ERC-1271 / EIP-6492 signature verification failed');
    }
  } else {
    const pubBytes = decodeBase58(normalizedAddress);
    const sigBytes = decodeSolanaSignatureBytes(signature);
    const msgBytes = textEncoder.encode(expectedMessage);
    const valid = await ed25519.verifyAsync(sigBytes, msgBytes, pubBytes, { zip215: false });
    if (!valid) {
      throw new XlmAuthError('INVALID_SIGNATURE', 'Solana Ed25519 signature verification failed');
    }
  }

  // Verify on-chain clientDomain DomainRecord & auth_origin binding via Soroban RPC
  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  const clientNode = await computeNodeAsync(clientNorm.fullDomain);
  const clientKeyB64 = buildDomainRecordKeyB64(clientNode, registryId);
  const rpcRes = await rpc.getLedgerEntries([clientKeyB64]);
  const rpcEntries = Array.isArray(rpcRes?.entries) ? rpcRes.entries : [];
  const rpcHasKeys = rpcEntries.some((e) => typeof e?.key === 'string');
  const clientEntry = rpcHasKeys
    ? (rpcEntries.find((e) => e?.key === clientKeyB64) || null)
    : (rpcEntries[0] || null);
  const clientRecord = decodeDomainRecordEntry(clientEntry);
  await assertDomainRecordLive(clientRecord, clientNorm.fullDomain, clientNode, rpc, {
    allowGracePeriod: false,
    nowSec,
    registryId,
    networkPassphrase,
  });

  const originCheck = matchRedirectUriAgainstAuthOrigin(
    parsedRedirect.normalized,
    clientRecord.records?.auth_origin || '',
    { allowLocalhost }
  );
  if (!originCheck.ok) {
    throw new XlmAuthError(originCheck.code, originCheck.reason);
  }

  return {
    ok: true,
    sub: normChain === 'evm' ? `eip155:${evmChainId}:${normalizedAddress}` : `solana:mainnet:${normalizedAddress}`,
    proofType: normChain === 'evm' ? 'siwe' : 'siws',
    chain: normChain,
    address: normalizedAddress,
    domain: null,
    node: null,
    tokenId: null,
    expiresAt: null,
    pfp: null,
    authEpoch: typeof clientRecord.records?.auth_epoch === 'string' && /^\d+$/.test(clientRecord.records.auth_epoch.trim()) ? clientRecord.records.auth_epoch.trim() : null,
    xldShares: null,
    clientDomain: clientNorm.fullDomain,
    expectedOrigin: parsedOrigin.origin,
    mode: 'any_wallet',
    issuedAt: minTime,
    expiresAtChallenge: maxTime,
    originWarning: originCheck.warning,
  };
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

/**
 * Phase 2 SEP-0045 Soroban Smart Account (`C...`) authentication verifier.
 * Verifies cryptographic `__check_auth(signature_payload, signature, [])` via
 * Soroban RPC simulation, validates live `auth_origin` + `DomainRecord`, enforces off-chain
 * CAP-51 WebAuthn checks (`id.xlm.domains`, UV, `crossOrigin !== true`), and requires live
 * `MasterAddress === rec.owner` alongside reciprocal `AgentFactory` bindings after domain transfers.
 */
export async function verifySmartAccountAuthProof(opts) {
  const {
    smartAccountAddress,
    signatureScValXdr,
    authContextsXdr = [],
    mode = 'any_wallet',
    clientDomain,
    expectedOrigin,
    expectedRedirectUri,
    expectedNonce,
    expectedState,
    issuedAt,
    expiresAt,
    subjectDomain = '',
    pinnedOwner = undefined,
    minXldShares = undefined,
    deductSellingLiabilities = true,
    minSubdomainRegisteredAt = undefined,
    expectedPasskeyOrigin = PASSKEY_ORIGIN,
    expectedPasskeyRpId = PASSKEY_RP_ID,
    allowGracePeriod = false,
    allowSubdomains = false,
    allowLocalhost = false,
    networkPassphrase = MAINNET_PASSPHRASE,
    registryId = REGISTRY_CONTRACT_ID,
    agentFactoryId = AGENT_FACTORY_CONTRACT_ID,
    xldSacId = XLD_SAC_ID,
    rpcUrls = DEFAULT_RPC_URLS,
    fetchImpl = globalThis.fetch,
    nowSec = Math.floor(Date.now() / 1000),
  } = opts || {};

  assertValidAuthMode(mode);
  const requiredXldShares = parseRequiredXldShares(mode, minXldShares);
  const cleanAddr = String(smartAccountAddress || '').trim();
  if (!cleanAddr || !StrKey.isValidContract(cleanAddr)) {
    throw new XlmAuthError('INVALID_SIGNER', 'smartAccountAddress must be a valid Soroban C... contract address');
  }
  if (typeof signatureScValXdr !== 'string' || !signatureScValXdr.trim() || signatureScValXdr.length > 4096) {
    throw new XlmAuthError('INVALID_SIGNATURE', 'signatureScValXdr is required and bounded for Smart Account auth');
  }
  if (!Array.isArray(authContextsXdr) || authContextsXdr.length > 0) {
    throw new XlmAuthError('INVALID_SIGNATURE', 'Caller-supplied authContextsXdr is forbidden for SEP-0045 authentication');
  }

  let signatureScVal;
  try {
    signatureScVal = xdr.ScVal.fromXDR(signatureScValXdr.trim(), 'base64');
  } catch {
    throw new XlmAuthError('INVALID_SIGNATURE', 'Malformed XDR in Smart Account signatureScValXdr');
  }

  // Reject Session keys explicitly before RPC simulation
  let sigVariantTag = '';
  let sigVariantPayload = null;
  if (signatureScVal?.type === 'scvVec') {
    const vec = Array.isArray(signatureScVal.value) ? signatureScVal.value : [];
    if (vec.length > 0 && vec[0]?.type === 'scvSymbol') {
      sigVariantTag = String(scValToNative(vec[0]) || '');
      sigVariantPayload = vec[1] || null;
    }
  }
  if (sigVariantTag === 'Session') {
    throw new XlmAuthError('INVALID_SIGNATURE', 'Session keys cannot authorize SEP-0045 login');
  }

  const clientNorm = normalizeDomainInput(clientDomain);
  if (!clientNorm.isRoot) {
    throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'clientDomain must be a root .xlm domain');
  }
  if (typeof expectedNonce !== 'string' || expectedNonce.length < 16) {
    throw new XlmAuthError('INVALID_NONCE', 'expectedNonce must be >= 16 chars');
  }
  if (typeof expectedState !== 'string' || expectedState.length < 16) {
    throw new XlmAuthError('INVALID_STATE', 'expectedState must be >= 16 chars');
  }

  const parsedOrigin = parseCanonicalAuthUrl(expectedOrigin, { allowLocalhost, allowQuery: false });
  const parsedRedirect = parseCanonicalAuthUrl(expectedRedirectUri, { allowLocalhost, allowQuery: true });
  if (parsedRedirect.origin !== parsedOrigin.origin) {
    throw new XlmAuthError('ORIGIN_MISMATCH', 'expectedRedirectUri origin must match expectedOrigin');
  }

  const cleanPasskeyRpId = String(expectedPasskeyRpId || '').trim().toLowerCase();
  const cleanPasskeyOrigin = String(expectedPasskeyOrigin || '').trim().toLowerCase();
  if (cleanPasskeyRpId === 'xlm.domains' || cleanPasskeyOrigin === 'https://xlm.domains') {
    throw new XlmAuthError('INVALID_RP_ID', 'Apex xlm.domains is forbidden for CAP-51 WebAuthn; use id.xlm.domains');
  }

  const minTime = Number(issuedAt);
  const maxTime = Number(expiresAt);
  if (
    !Number.isSafeInteger(minTime)
    || !Number.isSafeInteger(maxTime)
    || minTime <= 0
    || maxTime <= minTime
    || (maxTime - minTime) > MAX_CHALLENGE_TTL_SEC
  ) {
    throw new XlmAuthError('INVALID_TIMEBOUNDS', 'Smart Account auth timeBounds are invalid or exceed 300s');
  }
  if (minTime > nowSec + MAX_CLOCK_SKEW_SEC || nowSec > maxTime) {
    throw new XlmAuthError('CHALLENGE_EXPIRED', 'Smart Account auth challenge is expired or not yet valid');
  }

  const stateHashHex = await sha256Hex(expectedState);
  const canonicalMsg = buildSmartAccountAuthMessage({
    smartAccountAddress: cleanAddr,
    clientDomain: clientNorm.fullDomain,
    expectedOrigin: parsedOrigin.origin,
    expectedRedirectUri: parsedRedirect.normalized,
    nonce: expectedNonce,
    stateHashHex,
    issuedAt: minTime,
    expiresAt: maxTime,
    networkPassphrase,
    mode,
    subjectDomain,
  });
  const payloadHash = await sha256Bytes(textEncoder.encode(canonicalMsg));

  // Off-chain CAP-51 WebAuthn verification when signature uses AgentSignature::WebAuthn
  if (sigVariantTag === 'WebAuthn') {
    if (!sigVariantPayload) {
      throw new XlmAuthError('INVALID_WEBAUTHN_PROOF', 'WebAuthn variant is missing WebAuthnSigData payload');
    }
    let webauthnData;
    try {
      webauthnData = scValToNative(sigVariantPayload);
    } catch {
      throw new XlmAuthError('INVALID_WEBAUTHN_PROOF', 'Malformed WebAuthnSigData struct');
    }
    const authData = webauthnData?.authenticator_data;
    const clientJsonBytes = webauthnData?.client_data_json;
    if (!(authData instanceof Uint8Array) || authData.length < 37 || !(clientJsonBytes instanceof Uint8Array)) {
      throw new XlmAuthError('INVALID_WEBAUTHN_PROOF', 'WebAuthn proof is missing authenticator_data or client_data_json');
    }
    const flags = authData[32];
    if ((flags & 0x05) !== 0x05) {
      throw new XlmAuthError('USER_VERIFICATION_REQUIRED', 'CAP-51 WebAuthn assertion must assert both UP (0x01) and UV (0x04)');
    }
    const expectedRpHash = await sha256Bytes(textEncoder.encode(cleanPasskeyRpId));
    if (!constantTimeEqual(authData.subarray(0, 32), expectedRpHash)) {
      throw new XlmAuthError('RP_ID_MISMATCH', `CAP-51 WebAuthn rpIdHash must match '${cleanPasskeyRpId}'`);
    }
    let clientData;
    try {
      const jsonText = new TextDecoder('utf-8', { fatal: true }).decode(clientJsonBytes);
      clientData = JSON.parse(jsonText);
    } catch {
      throw new XlmAuthError('INVALID_WEBAUTHN_PROOF', 'Malformed UTF-8/JSON in WebAuthn clientDataJSON');
    }
    if (!clientData || typeof clientData !== 'object' || Array.isArray(clientData)) {
      throw new XlmAuthError('INVALID_WEBAUTHN_PROOF', 'clientDataJSON must be a JSON object');
    }
    if (clientData.type !== 'webauthn.get') {
      throw new XlmAuthError('INVALID_WEBAUTHN_PROOF', 'clientDataJSON.type must be webauthn.get');
    }
    if (clientData.challenge !== base64UrlEncode(payloadHash)) {
      throw new XlmAuthError('INVALID_WEBAUTHN_PROOF', 'clientDataJSON.challenge does not match SEP-0045 digest');
    }
    if (String(clientData.origin || '').toLowerCase() !== cleanPasskeyOrigin) {
      throw new XlmAuthError('ORIGIN_MISMATCH', `CAP-51 WebAuthn origin must match '${cleanPasskeyOrigin}'`);
    }
    if ((clientData.crossOrigin !== undefined && clientData.crossOrigin !== false) || clientData.topOrigin !== undefined) {
      throw new XlmAuthError('CROSS_ORIGIN_FORBIDDEN', 'Cross-origin or framed WebAuthn assertions are forbidden for CAP-51 login');
    }
  }

  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  const simTx = new TransactionBuilder(new Account(DUMMY_SIM_SOURCE, '0'), {
    fee: '100',
    networkPassphrase,
  })
    .addOperation(
      new Contract(cleanAddr).call(
        '__check_auth',
        xdr.ScVal.scvBytes(payloadHash),
        signatureScVal,
        xdr.ScVal.scvVec([])
      )
    )
    .setTimeout(60)
    .build();

  let simRes;
  try {
    simRes = await rpc.simulateTransaction(simTx.toXDR('base64'));
  } catch (rpcErr) {
    throw new XlmAuthError('RPC_UNAVAILABLE', `Failed to simulate Smart Account __check_auth: ${rpcErr?.message || 'RPC error'}`);
  }
  if (simRes?.restorePreamble?.transactionData) {
    throw new XlmAuthError('ACCOUNT_ARCHIVED_RESTORE_REQUIRED', 'Smart Account contract footprint archived and requires restore');
  }
  if (!simRes || simRes.error || !Array.isArray(simRes.results) || simRes.results.length !== 1 || simRes.results[0]?.xdr !== 'AAAAAA==') {
    throw new XlmAuthError('INVALID_SIGNATURE', `Smart Account __check_auth rejected signature: ${simRes?.error || 'invalid simulation result'}`);
  }

  const clientNode = await computeNodeAsync(clientNorm.fullDomain);
  const clientKeyB64 = buildDomainRecordKeyB64(clientNode, registryId);
  const keys = [clientKeyB64];

  let subjectNorm = null;
  let subjectNode = null;
  let subjectKeyIdx = null;
  let subjectParentNode = null;
  let subjectParentIdx = null;
  if (subjectDomain && String(subjectDomain).trim()) {
    subjectNorm = normalizeDomainInput(subjectDomain);
    if (mode === 'owner' && subjectNorm.fullDomain !== clientNorm.fullDomain) {
      throw new XlmAuthError('OWNERSHIP_MODE_MISMATCH', 'subjectDomain must match clientDomain in owner mode');
    }
    subjectNode = await computeNodeAsync(subjectNorm.fullDomain);
    subjectKeyIdx = keys.length;
    keys.push(buildDomainRecordKeyB64(subjectNode, registryId));
    if (subjectNorm.isSubdomain) {
      subjectParentNode = await computeNodeAsync(subjectNorm.rootDomain);
      subjectParentIdx = keys.length;
      keys.push(buildDomainRecordKeyB64(subjectParentNode, registryId));
    }
  } else if (mode === 'subdomain') {
    throw new XlmAuthError('SUBJECT_DOMAIN_REQUIRED', 'subdomain mode requires subjectDomain');
  }

  const factoryNodeKeyB64 = buildRegistryLedgerKeyB64(
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('NodeByAgent'), new Address(cleanAddr).toScVal()]),
    agentFactoryId
  );
  const factoryNodeIdx = keys.length;
  keys.push(factoryNodeKeyB64);

  const accountInstanceKeyB64 = xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: new Address(cleanAddr).toScAddress(),
      key: xdr.ScVal.scvLedgerKeyContractInstance(),
      durability: xdr.ContractDataDurability.persistent,
    })
  ).toXDR('base64');
  const accountInstanceIdx = keys.length;
  keys.push(accountInstanceKeyB64);

  const targetNodeForAgentByNode = subjectNode || (mode === 'owner' ? clientNode : null);
  let targetAgentByNodeIdx = null;
  if (targetNodeForAgentByNode) {
    const agentByNodeKeyB64 = buildRegistryLedgerKeyB64(
      xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(targetNodeForAgentByNode)]),
      agentFactoryId
    );
    targetAgentByNodeIdx = keys.length;
    keys.push(agentByNodeKeyB64);
  }

  let sacBalanceIdx = null;
  if (requiredXldShares !== null) {
    sacBalanceIdx = keys.length;
    keys.push(buildSacBalanceLedgerKeyB64(cleanAddr, xldSacId));
  }

  const ledgerRes = await rpc.getLedgerEntries(keys);
  const entries = Array.isArray(ledgerRes?.entries) ? ledgerRes.entries : [];
  const hasKeyProps = entries.some((e) => typeof e?.key === 'string');
  const byKey = new Map(entries.filter((e) => e?.key).map((e) => [e.key, e]));
  const getEntryAt = (idx) => {
    if (idx === null || idx === undefined) return null;
    if (hasKeyProps) return byKey.get(keys[idx]) || null;
    return entries[idx] || null;
  };

  const clientRecord = decodeDomainRecordEntry(getEntryAt(0));
  await assertDomainRecordLive(clientRecord, clientNorm.fullDomain, clientNode, rpc, {
    allowGracePeriod: false,
    nowSec,
    registryId,
    networkPassphrase,
  });

  const originCheck = matchRedirectUriAgainstAuthOrigin(
    parsedRedirect.normalized,
    clientRecord.records?.auth_origin || '',
    { allowLocalhost }
  );
  if (!originCheck.ok) {
    throw new XlmAuthError(originCheck.code, originCheck.reason);
  }

  let factoryBoundNode = null;
  const factoryEntry = getEntryAt(factoryNodeIdx);
  if (factoryEntry?.xdr) {
    try {
      const dec = xdr.LedgerEntryData.fromXDR(factoryEntry.xdr, 'base64');
      if (dec?.type === 'contractData') {
        const raw = scValToNative(dec.contractData.val);
        if (raw instanceof Uint8Array && raw.length === 32) {
          factoryBoundNode = raw;
        }
      }
    } catch {}
  }

  const accountMasterAddress = decodeSmartAccountMasterAddress(getEntryAt(accountInstanceIdx));
  const initialAgentByNodeAddr = decodeFactoryAddressEntry(getEntryAt(targetAgentByNodeIdx));

  const isContractControllingDomain = (rec, nodeBytes, agentByNodeAddr) => {
    if (!rec) return false;
    if (rec.owner === cleanAddr) return true;
    return Boolean(
      factoryBoundNode
      && constantTimeEqual(factoryBoundNode, nodeBytes)
      && agentByNodeAddr === cleanAddr
      && accountMasterAddress
      && accountMasterAddress === rec.owner
    );
  };

  let resolvedDomain = null;
  let resolvedNodeHex = null;
  let resolvedTokenId = null;
  let resolvedExpiresAt = null;
  let resolvedPfp = null;
  let verifiedLinkedOwnerG = null;

  if (mode === 'owner') {
    if (!isContractControllingDomain(clientRecord, clientNode, initialAgentByNodeAddr)) {
      throw new XlmAuthError('OWNER_MISMATCH', `Smart Account ${cleanAddr} does not control ${clientNorm.fullDomain}`);
    }
    if (pinnedOwner && clientRecord.owner !== pinnedOwner) {
      throw new XlmAuthError('PINNED_OWNER_MISMATCH', 'Domain owner does not match pinnedOwner');
    }
    await assertTldBinding(clientRecord, clientNorm.rootLabel, clientNode);
    if (clientRecord.owner !== cleanAddr && StrKey.isValidEd25519PublicKey(clientRecord.owner)) {
      verifiedLinkedOwnerG = clientRecord.owner;
    }
    resolvedDomain = clientNorm.fullDomain;
    resolvedNodeHex = bytesToHex(clientNode);
    resolvedTokenId = clientRecord.tokenId.toString();
    resolvedExpiresAt = Number(clientRecord.expiresAt);
    resolvedPfp = clientRecord.records?.pfp || null;
  } else if (mode === 'subdomain') {
    const subRecord = decodeDomainRecordEntry(getEntryAt(subjectKeyIdx));
    await assertDomainRecordLive(subRecord, subjectNorm.fullDomain, subjectNode, rpc, {
      allowGracePeriod,
      nowSec,
      registryId,
      networkPassphrase,
    });
    if (!isContractControllingDomain(subRecord, subjectNode, initialAgentByNodeAddr)) {
      throw new XlmAuthError('OWNER_MISMATCH', `Smart Account does not control subdomain ${subjectNorm.fullDomain}`);
    }
    if (
      subRecord.commitmentTier !== SUBDOMAIN_COMMITMENT_TIER
      || subRecord.tokenId !== 0n
      || !constantTimeEqual(subRecord.parentNode, clientNode)
      || !constantTimeEqual(clientRecord.parentNode, ZERO_NODE_32)
      || subRecord.registeredAt < clientRecord.registeredAt
    ) {
      throw new XlmAuthError('INVALID_SUBDOMAIN_PARENT', `Subdomain ${subjectNorm.fullDomain} does not match parent ${clientNorm.fullDomain}`);
    }
    const parentEpochRaw = clientRecord.records?.auth_epoch;
    if (typeof parentEpochRaw === 'string' && /^\d+$/.test(parentEpochRaw.trim())) {
      if (subRecord.registeredAt < BigInt(parentEpochRaw.trim())) {
        throw new XlmAuthError('SUBDOMAIN_EPOCH_REVOKED', 'Subdomain predates parent domain auth_epoch');
      }
    }
    if (minSubdomainRegisteredAt !== undefined && minSubdomainRegisteredAt !== null) {
      if (subRecord.registeredAt < BigInt(minSubdomainRegisteredAt)) {
        throw new XlmAuthError('SUBDOMAIN_EPOCH_REVOKED', 'Subdomain predates configured minSubdomainRegisteredAt');
      }
    }
    if (pinnedOwner && clientRecord.owner !== pinnedOwner) {
      throw new XlmAuthError('PINNED_OWNER_MISMATCH', 'Parent domain owner does not match pinnedOwner');
    }
    if (subRecord.owner !== cleanAddr && StrKey.isValidEd25519PublicKey(subRecord.owner)) {
      verifiedLinkedOwnerG = subRecord.owner;
    }
    resolvedDomain = subjectNorm.fullDomain;
    resolvedNodeHex = bytesToHex(subjectNode);
    resolvedTokenId = subRecord.tokenId.toString();
    resolvedExpiresAt = Number(subRecord.expiresAt);
    resolvedPfp = subRecord.records?.pfp || null;
  } else if (subjectNorm) {
    const subjectRecord = decodeDomainRecordEntry(getEntryAt(subjectKeyIdx));
    await assertDomainRecordLive(subjectRecord, subjectNorm.fullDomain, subjectNode, rpc, {
      allowGracePeriod,
      nowSec,
      registryId,
      networkPassphrase,
    });
    if (!isContractControllingDomain(subjectRecord, subjectNode, initialAgentByNodeAddr)) {
      throw new XlmAuthError('OWNER_MISMATCH', `Smart Account does not control ${subjectNorm.fullDomain}`);
    }
    if (subjectNorm.isSubdomain) {
      if (!allowSubdomains) {
        throw new XlmAuthError('SUBDOMAIN_NOT_ALLOWED', 'Subdomain sign-in is disabled unless allowSubdomains=true');
      }
      const parentRecord = decodeDomainRecordEntry(getEntryAt(subjectParentIdx));
      await assertDomainRecordLive(parentRecord, subjectNorm.rootDomain, subjectParentNode, rpc, {
        allowGracePeriod,
        nowSec,
        registryId,
        networkPassphrase,
      });
      if (
        subjectRecord.commitmentTier !== SUBDOMAIN_COMMITMENT_TIER
        || subjectRecord.tokenId !== 0n
        || !constantTimeEqual(subjectRecord.parentNode, subjectParentNode)
        || !constantTimeEqual(parentRecord.parentNode, ZERO_NODE_32)
        || subjectRecord.registeredAt < parentRecord.registeredAt
      ) {
        throw new XlmAuthError('INVALID_SUBDOMAIN_PARENT', 'Subdomain parent link mismatch');
      }
      const parentEpochRaw = parentRecord.records?.auth_epoch;
      if (typeof parentEpochRaw === 'string' && /^\d+$/.test(parentEpochRaw.trim())) {
        if (subjectRecord.registeredAt < BigInt(parentEpochRaw.trim())) {
          throw new XlmAuthError('SUBDOMAIN_EPOCH_REVOKED', 'Subdomain predates parent domain auth_epoch');
        }
      }
      if (minSubdomainRegisteredAt !== undefined && minSubdomainRegisteredAt !== null) {
        if (subjectRecord.registeredAt < BigInt(minSubdomainRegisteredAt)) {
          throw new XlmAuthError('SUBDOMAIN_EPOCH_REVOKED', 'Subdomain predates configured minSubdomainRegisteredAt');
        }
      }
      if (pinnedOwner && parentRecord.owner !== pinnedOwner) {
        throw new XlmAuthError('PINNED_OWNER_MISMATCH', 'Parent domain owner does not match pinnedOwner');
      }
    } else {
      if (subjectRecord.tokenId <= 0n) {
        throw new XlmAuthError('FORGED_ROOT_DOMAIN', 'Root domain must carry a positive SEP-0050 tokenId');
      }
      await assertTldBinding(subjectRecord, subjectNorm.rootLabel, subjectNode);
      if (pinnedOwner && subjectRecord.owner !== pinnedOwner) {
        throw new XlmAuthError('PINNED_OWNER_MISMATCH', 'Domain owner does not match pinnedOwner');
      }
    }
    if (subjectRecord.owner !== cleanAddr && StrKey.isValidEd25519PublicKey(subjectRecord.owner)) {
      verifiedLinkedOwnerG = subjectRecord.owner;
    }
    resolvedDomain = subjectNorm.fullDomain;
    resolvedNodeHex = bytesToHex(subjectNode);
    resolvedTokenId = subjectRecord.tokenId.toString();
    resolvedExpiresAt = Number(subjectRecord.expiresAt);
    resolvedPfp = subjectRecord.records?.pfp || null;
  } else if (factoryBoundNode) {
    const boundKeyB64 = buildDomainRecordKeyB64(factoryBoundNode, registryId);
    const boundAgentKeyB64 = buildRegistryLedgerKeyB64(
      xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(factoryBoundNode)]),
      agentFactoryId
    );
    const boundRes = await rpc.getLedgerEntries([boundKeyB64, boundAgentKeyB64]);
    const bEntries = Array.isArray(boundRes?.entries) ? boundRes.entries : [];
    const bHasKeyProps = bEntries.some((e) => typeof e?.key === 'string');
    const bByKey = new Map(bEntries.filter((e) => e?.key).map((e) => [e.key, e]));
    const boundEntry = bHasKeyProps ? (bByKey.get(boundKeyB64) || null) : (bEntries[0] || null);
    const boundAgentEntry = bHasKeyProps ? (bByKey.get(boundAgentKeyB64) || null) : (bEntries[1] || null);

    const boundRecord = decodeDomainRecordEntry(boundEntry);
    const boundAgentAddr = decodeFactoryAddressEntry(boundAgentEntry);
    const expired = boundRecord && ((boundRecord.expiresAt > 0n && BigInt(nowSec) > boundRecord.expiresAt) || boundRecord.status === DOMAIN_STATUS_EXPIRED);
    const inGrace = boundRecord && boundRecord.expiresAt > 0n && BigInt(nowSec) <= boundRecord.expiresAt + BigInt(GRACE_PERIOD_SEC);
    const controlled = isContractControllingDomain(boundRecord, factoryBoundNode, boundAgentAddr);
    if (
      boundRecord
      && controlled
      && boundRecord.status !== DOMAIN_STATUS_LOCKED
      && (!expired || (allowGracePeriod && inGrace))
      && boundRecord.tokenId > 0n
      && constantTimeEqual(boundRecord.parentNode, ZERO_NODE_32)
      && boundRecord.commitmentTier !== SUBDOMAIN_COMMITMENT_TIER
      && boundRecord.records?.name
    ) {
      const normName = String(boundRecord.records.name).trim().toLowerCase();
      const label = normName.endsWith('.xlm') ? normName.slice(0, -4) : normName;
      await assertTldBinding(boundRecord, label, factoryBoundNode);
      if (pinnedOwner && boundRecord.owner !== pinnedOwner) {
        throw new XlmAuthError('PINNED_OWNER_MISMATCH', 'Domain owner does not match pinnedOwner');
      }
      if (boundRecord.owner !== cleanAddr && StrKey.isValidEd25519PublicKey(boundRecord.owner)) {
        verifiedLinkedOwnerG = boundRecord.owner;
      }
      resolvedDomain = `${label}.xlm`;
      resolvedNodeHex = bytesToHex(factoryBoundNode);
      resolvedTokenId = boundRecord.tokenId.toString();
      resolvedExpiresAt = Number(boundRecord.expiresAt);
      resolvedPfp = boundRecord.records?.pfp || null;
    } else if (mode === 'any_xlm') {
      throw new XlmAuthError('OWNER_MISMATCH', `Smart Account ${cleanAddr} does not currently control an active .xlm domain`);
    }
  } else if (mode === 'any_xlm') {
    throw new XlmAuthError('SUBJECT_DOMAIN_REQUIRED', 'any_xlm mode requires subjectDomain or an active AgentFactory domain binding');
  }

  let verifiedXldSharesStr = null;
  if (requiredXldShares !== null) {
    const sacBal = decodeSacBalanceEntry(getEntryAt(sacBalanceIdx));
    let effectiveXld = (sacBal.exists && sacBal.authorized) ? sacBal.balance : 0n;
    let ownerAuthorized = false;

    if (verifiedLinkedOwnerG) {
      const ownerTlKey = buildTrustlineLedgerKeyB64(verifiedLinkedOwnerG, 'XLD', XLD_ISSUER);
      const tlRes = await rpc.getLedgerEntries([ownerTlKey]);
      const tlEntries = Array.isArray(tlRes?.entries) ? tlRes.entries : [];
      const tlHasKey = tlEntries.some((e) => typeof e?.key === 'string');
      const tlEntry = tlHasKey ? (tlEntries.find((e) => e?.key === ownerTlKey) || null) : (tlEntries[0] || null);
      const ownerTl = decodeTrustlineEntry(tlEntry);
      if (ownerTl.exists && ownerTl.authorized) {
        ownerAuthorized = true;
        effectiveXld += deductSellingLiabilities ? ownerTl.available : ownerTl.balance;
      }
    }

    const anyAuthorized = (sacBal.exists && sacBal.authorized) || ownerAuthorized;
    if (!anyAuthorized || effectiveXld < requiredXldShares) {
      throw new XlmAuthError(
        'INSUFFICIENT_XLD_SHARES',
        `Smart Account holds ${effectiveXld.toString()} available XLD stroops; required ${requiredXldShares.toString()}`,
        {
          requiredShares: requiredXldShares.toString(),
          availableShares: effectiveXld.toString(),
          authorized: anyAuthorized,
        }
      );
    }
    verifiedXldSharesStr = effectiveXld.toString();
  }

  return {
    ok: true,
    sub: `stellar:contract:${cleanAddr}`,
    proofType: 'sep0045',
    chain: 'stellar_soroban',
    address: cleanAddr,
    domain: resolvedDomain,
    node: resolvedNodeHex,
    tokenId: resolvedTokenId,
    expiresAt: resolvedExpiresAt,
    pfp: resolvedPfp,
    authEpoch: typeof clientRecord.records?.auth_epoch === 'string' && /^\d+$/.test(clientRecord.records.auth_epoch.trim()) ? clientRecord.records.auth_epoch.trim() : null,
    xldShares: verifiedXldSharesStr,
    clientDomain: clientNorm.fullDomain,
    expectedOrigin: parsedOrigin.origin,
    mode,
    issuedAt: minTime,
    expiresAtChallenge: maxTime,
    originWarning: originCheck.warning,
  };
}

/**
 * Inspect live Soroban Registry configuration & Sign in with .xlm readiness for a domain.
 * Shared by `@xlmdomains/auth/server` and MCP `inspect_auth_config`.
 */
export async function inspectAuthConfig(domain, {
  registryId = REGISTRY_CONTRACT_ID,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  networkPassphrase = MAINNET_PASSPHRASE,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const norm = normalizeDomainInput(domain);
  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  const nodeBytes = await computeNodeAsync(norm.fullDomain);
  const keys = [buildDomainRecordKeyB64(nodeBytes, registryId)];
  let parentNode = null;
  if (norm.isSubdomain) {
    parentNode = await computeNodeAsync(norm.rootDomain);
    keys.push(buildDomainRecordKeyB64(parentNode, registryId));
  }

  const res = await rpc.getLedgerEntries(keys);
  const entries = Array.isArray(res?.entries) ? res.entries : [];
  const byKey = new Map(entries.map((e) => [e.key, e]));

  const record = decodeDomainRecordEntry(byKey.get(keys[0]));
  const latestLedger = Number(res?.latestLedger || 0);

  if (!record) {
    const arch = await checkDomainArchivalStatus(rpc, nodeBytes, { registryId, networkPassphrase });
    return {
      domain: norm.fullDomain,
      exists: false,
      archived: arch.archived,
      readyForSignIn: false,
      warnings: [arch.archived ? 'Domain record is archived on Soroban and requires restore_footprint.' : 'Domain is not registered on Soroban.'],
    };
  }

  const nowBig = BigInt(nowSec);
  const expired = record.expiresAt > 0n && nowBig > record.expiresAt;
  const inGracePeriod = expired && nowBig <= record.expiresAt + BigInt(GRACE_PERIOD_SEC);
  const recordKeys = Object.keys(record.records || {});
  const rawAuthOrigin = record.records?.auth_origin || '';
  const warnings = [];

  let parsedOrigins = [];
  if (!norm.isSubdomain) {
    try {
      parsedOrigins = parseAndValidateAuthOrigins(rawAuthOrigin, { allowLocalhost: false });
    } catch (err) {
      warnings.push(`Invalid auth_origin record: ${err.message}`);
    }
    if (!rawAuthOrigin.trim()) {
      warnings.push('No auth_origin record configured. Run set_auth_origin before accepting logins.');
    }
    if (record.status !== DOMAIN_STATUS_PRODUCTION) {
      warnings.push('Transfer lock (Production status) is not enabled; selling this domain preserves auth_origin.');
    }
  }
  if (record.owner.startsWith('C')) {
    warnings.push('Domain owner is a C... smart account; logins use CAP-51 SEP-0045 verification.');
  }
  if (record.status === DOMAIN_STATUS_LOCKED) {
    warnings.push('Domain is locked by protocol policy and cannot authenticate.');
  }
  if (expired) {
    warnings.push(inGracePeriod ? 'Domain is expired (in 30-day grace period).' : 'Domain is expired.');
  }
  if (recordKeys.length >= 20 && !recordKeys.includes('auth_origin')) {
    warnings.push('Domain has reached MAX_RECORDS (20/20); no record slot remains for auth_origin.');
  }

  let parentStatus = null;
  if (norm.isSubdomain) {
    const parentRecord = decodeDomainRecordEntry(byKey.get(keys[1]));
    parentStatus = parentRecord
      ? {
          domain: norm.rootDomain,
          owner: parentRecord.owner,
          expired: parentRecord.expiresAt > 0n && nowBig > parentRecord.expiresAt,
          locked: parentRecord.status === DOMAIN_STATUS_LOCKED,
          validParentLink: constantTimeEqual(record.parentNode, parentNode)
            && record.commitmentTier === SUBDOMAIN_COMMITMENT_TIER
            && record.registeredAt >= parentRecord.registeredAt,
        }
      : { domain: norm.rootDomain, exists: false };
    if (!parentStatus.validParentLink || parentStatus.expired || parentStatus.locked) {
      warnings.push('Subdomain parent verification check failed (orphaned, expired, or locked parent).');
    }
  }

  const ledgersLeft = record.liveUntilLedgerSeq > latestLedger ? record.liveUntilLedgerSeq - latestLedger : 0;
  const estimatedTtlDays = Number(((ledgersLeft * 5) / 86400).toFixed(1));

  const readyForSignIn = Boolean(
    record
    && !expired
    && record.status !== DOMAIN_STATUS_LOCKED
    && (norm.isSubdomain ? parentStatus?.validParentLink && !parentStatus.expired && !parentStatus.locked : parsedOrigins.length > 0)
  );

  return {
    domain: norm.fullDomain,
    exists: true,
    archived: false,
    owner: record.owner,
    ownerType: record.owner.startsWith('C') ? 'C' : 'G',
    authProofMode: record.owner.startsWith('C') ? 'sep0045' : 'sep0010',
    statusCode: record.status,
    statusLabel: STATUS_LABELS[record.status] || (record.status === DOMAIN_STATUS_EXPIRED ? 'Expired' : 'Unknown'),
    isTransferLocked: record.status === DOMAIN_STATUS_PRODUCTION,
    registeredAt: Number(record.registeredAt),
    expiresAt: Number(record.expiresAt),
    expired,
    inGracePeriod,
    liveUntilLedgerSeq: record.liveUntilLedgerSeq,
    estimatedTtlDays,
    recordSlotsUsed: recordKeys.length,
    maxRecords: 20,
    authEpoch: typeof record.records?.auth_epoch === 'string' && /^\d+$/.test(record.records.auth_epoch.trim()) ? record.records.auth_epoch.trim() : null,
    authOrigins: parsedOrigins.map((o) => ({
      origin: o.origin,
      pathname: o.pathname,
      pathPinned: o.pathPinned,
      normalized: o.normalized,
    })),
    parentStatus,
    readyForSignIn,
    warnings,
  };
}

function isDomainRecordLiveNonThrowing(rec, { allowGracePeriod = false, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!rec || rec.status === DOMAIN_STATUS_LOCKED) return false;
  const nowBig = BigInt(nowSec);
  if (rec.status === DOMAIN_STATUS_EXPIRED) {
    return allowGracePeriod && rec.expiresAt > 0n && nowBig <= rec.expiresAt + BigInt(GRACE_PERIOD_SEC);
  }
  if (rec.expiresAt > 0n && nowBig > rec.expiresAt) {
    return allowGracePeriod && nowBig <= rec.expiresAt + BigInt(GRACE_PERIOD_SEC);
  }
  return true;
}

async function verifyRootTldNonThrowing(rec, expectedNodeBytes) {
  if (!rec || rec.commitmentTier === SUBDOMAIN_COMMITMENT_TIER || !constantTimeEqual(rec.parentNode, ZERO_NODE_32) || rec.tokenId <= 0n) {
    return null;
  }
  const rawName = String(rec.records?.name || '').trim().toLowerCase();
  const cleanLabel = rawName.endsWith('.xlm') ? rawName.slice(0, -4) : rawName;
  if (!cleanLabel) return null;
  try {
    const norm = normalizeDomainInput(cleanLabel);
    if (!norm.isRoot) return null;
    const computed = await sha256Bytes(textEncoder.encode(norm.rootDomain));
    if (!constantTimeEqual(computed, expectedNodeBytes) || !constantTimeEqual(rec.node, expectedNodeBytes)) {
      return null;
    }
    return norm.rootDomain;
  } catch {
    return null;
  }
}

function isSubdomainHierarchyValidNonThrowing(subRec, parentRec, parentNode, { allowGracePeriod = false, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  if (!isDomainRecordLiveNonThrowing(subRec, { allowGracePeriod, nowSec })) return false;
  if (!isDomainRecordLiveNonThrowing(parentRec, { allowGracePeriod, nowSec })) return false;
  if (subRec.commitmentTier !== SUBDOMAIN_COMMITMENT_TIER || subRec.tokenId !== 0n) return false;
  if (!constantTimeEqual(subRec.parentNode, parentNode)) return false;
  if (!constantTimeEqual(parentRec.parentNode, ZERO_NODE_32)) return false;
  if (subRec.registeredAt < parentRec.registeredAt) return false;
  const authEpochRaw = parentRec.records?.auth_epoch;
  if (typeof authEpochRaw === 'string' && /^\d+$/.test(authEpochRaw.trim())) {
    if (subRec.registeredAt < BigInt(authEpochRaw.trim())) return false;
  }
  return true;
}

/**
 * Resolve a shopper or member's live on-chain `.xlm` perks in a minimal batched Soroban RPC lookup:
 * active `.xlm` primary domain (`ReverseRecord` / `AgentFactory`), `*.merchant.xlm` VIP subdomain,
 * and authorized `XLD` share balance (`G...` classic trustline + `C...` SAC / linked `G...` owner).
 * Safely returns `{ addressType: 'non_stellar', ... }` for EVM/Solana wallets from `any_wallet`.
 */
export async function fetchMemberPerks({
  address,
  merchantDomain = '',
  subdomain = '',
  minXldShares = null,
  deductSellingLiabilities = true,
  allowGracePeriod = false,
  registryId = REGISTRY_CONTRACT_ID,
  agentFactoryId = AGENT_FACTORY_CONTRACT_ID,
  xldSacId = XLD_SAC_ID,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  let requiredXld = null;
  if (minXldShares !== null && minXldShares !== undefined && minXldShares !== '') {
    const rawMin = String(minXldShares).trim();
    if (!/^\d+$/.test(rawMin)) {
      throw new XlmAuthError('INVALID_MIN_XLD', 'minXldShares must be a non-negative integer stroop string');
    }
    requiredXld = BigInt(rawMin);
  }

  let merchantNorm = null;
  if (merchantDomain && String(merchantDomain).trim()) {
    merchantNorm = normalizeDomainInput(String(merchantDomain));
    if (!merchantNorm.isRoot) {
      throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'merchantDomain must be a root .xlm domain');
    }
  }

  let subNorm = null;
  if (subdomain && String(subdomain).trim()) {
    if (!merchantNorm) {
      throw new XlmAuthError('INVALID_CLIENT_DOMAIN', 'merchantDomain must be a valid root .xlm domain when subdomain is specified');
    }
    try {
      const cand = normalizeDomainInput(String(subdomain));
      if (cand.isSubdomain && cand.rootDomain === merchantNorm.rootDomain) {
        subNorm = cand;
      }
    } catch {
      subNorm = null;
    }
  }

  const cleanAddr = String(address || '').trim();
  const isG = StrKey.isValidEd25519PublicKey(cleanAddr);
  const isC = !isG && StrKey.isValidContract(cleanAddr);

  if (!isG && !isC) {
    return {
      ok: true,
      address: cleanAddr,
      addressType: 'non_stellar',
      hasActiveXlm: false,
      primaryDomain: null,
      primaryDomainExpiresAt: null,
      primaryDomainPfp: null,
      vipSubdomain: null,
      hasVipSubdomain: false,
      xldShares: '0',
      xldAuthorized: false,
      hasXld: false,
      meetsXldThreshold: requiredXld !== null ? false : null,
    };
  }

  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  const keys = [];
  const keySlot = new Map();
  const addKey = (slot, b64) => {
    if (!keySlot.has(slot)) {
      keySlot.set(slot, keys.length);
      keys.push(b64);
    }
    return keySlot.get(slot);
  };

  let subNode = null;
  let parentNode = null;
  if (subNorm && merchantNorm) {
    subNode = await computeNodeAsync(subNorm.fullDomain);
    parentNode = await computeNodeAsync(merchantNorm.rootDomain);
  }

  let revIdx = null;
  let tlIdx = null;
  let sacIdx = null;
  let factoryNodeIdx = null;
  let instanceIdx = null;
  let subIdx = null;
  let parentIdx = null;
  let subAgentIdx = null;

  if (isG) {
    revIdx = addKey('rev', buildReverseRecordKeyB64(cleanAddr, registryId));
    tlIdx = addKey('tl', buildTrustlineLedgerKeyB64(cleanAddr, 'XLD', XLD_ISSUER));
  } else {
    sacIdx = addKey('sac', buildSacBalanceLedgerKeyB64(cleanAddr, xldSacId));
    factoryNodeIdx = addKey(
      'factoryNode',
      buildRegistryLedgerKeyB64(
        xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('NodeByAgent'), new Address(cleanAddr).toScVal()]),
        agentFactoryId
      )
    );
    instanceIdx = addKey(
      'instance',
      xdr.LedgerKey.contractData(
        new xdr.LedgerKeyContractData({
          contract: new Address(cleanAddr).toScAddress(),
          key: xdr.ScVal.scvLedgerKeyContractInstance(),
          durability: xdr.ContractDataDurability.persistent,
        })
      ).toXDR('base64')
    );
  }

  if (subNode && parentNode) {
    subIdx = addKey('sub', buildDomainRecordKeyB64(subNode, registryId));
    parentIdx = addKey('parent', buildDomainRecordKeyB64(parentNode, registryId));
    if (isC) {
      subAgentIdx = addKey(
        'subAgent',
        buildRegistryLedgerKeyB64(
          xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(subNode)]),
          agentFactoryId
        )
      );
    }
  }

  const rpcRes = await rpc.getLedgerEntries(keys);
  const rawEntries = Array.isArray(rpcRes?.entries) ? rpcRes.entries : [];
  const hasKeyProps = rawEntries.some((e) => typeof e?.key === 'string');
  const byKey = new Map(rawEntries.filter((e) => e?.key).map((e) => [e.key, e]));
  const getEntry = (idx) => {
    if (idx === null || idx === undefined) return null;
    if (hasKeyProps) return byKey.get(keys[idx]) || null;
    return rawEntries[idx] || null;
  };

  let primaryDomain = null;
  let primaryDomainExpiresAt = null;
  let primaryDomainPfp = null;
  let vipSubdomain = null;
  let totalXld = 0n;
  let xldAuthorized = false;

  if (isG) {
    const tl = decodeTrustlineEntry(getEntry(tlIdx));
    xldAuthorized = Boolean(tl.exists && tl.authorized);
    totalXld = xldAuthorized ? (deductSellingLiabilities ? tl.available : tl.balance) : 0n;

    if (subIdx !== null && parentIdx !== null) {
      const subRec = decodeDomainRecordEntry(getEntry(subIdx));
      const parentRec = decodeDomainRecordEntry(getEntry(parentIdx));
      if (
        subRec
        && subRec.owner === cleanAddr
        && isSubdomainHierarchyValidNonThrowing(subRec, parentRec, parentNode, { allowGracePeriod, nowSec })
      ) {
        vipSubdomain = subNorm.fullDomain;
      }
    }

    const revNode = decodeReverseRecordEntry(getEntry(revIdx));
    if (revNode) {
      try {
        const revDomainKeyB64 = buildDomainRecordKeyB64(revNode, registryId);
        const revLookup = await rpc.getLedgerEntries([revDomainKeyB64]);
        const revEntries = Array.isArray(revLookup?.entries) ? revLookup.entries : [];
        const revHasKey = revEntries.some((e) => typeof e?.key === 'string');
        const revEntry = revHasKey ? (revEntries.find((e) => e?.key === revDomainKeyB64) || null) : (revEntries[0] || null);
        const revRec = decodeDomainRecordEntry(revEntry);
        if (
          revRec
          && revRec.owner === cleanAddr
          && isDomainRecordLiveNonThrowing(revRec, { allowGracePeriod, nowSec })
        ) {
          const verifiedName = await verifyRootTldNonThrowing(revRec, revNode);
          if (verifiedName) {
            primaryDomain = verifiedName;
            primaryDomainExpiresAt = Number(revRec.expiresAt);
            primaryDomainPfp = revRec.records?.pfp || null;
          }
        }
      } catch {
        // Non-fatal reverse enrichment lookup
      }
    }
  } else {
    const sacBal = decodeSacBalanceEntry(getEntry(sacIdx));
    if (sacBal.exists && sacBal.authorized) {
      xldAuthorized = true;
      totalXld = sacBal.balance;
    }

    const accountMasterAddress = decodeSmartAccountMasterAddress(getEntry(instanceIdx));
    let factoryBoundNode = null;
    const factoryEntry = getEntry(factoryNodeIdx);
    if (factoryEntry?.xdr) {
      try {
        const dec = xdr.LedgerEntryData.fromXDR(factoryEntry.xdr, 'base64');
        if (dec?.type === 'contractData') {
          const raw = scValToNative(dec.contractData.val);
          if (raw instanceof Uint8Array && raw.length === 32) {
            factoryBoundNode = raw;
          }
        }
      } catch {}
    }

    if (subIdx !== null && parentIdx !== null) {
      const subRec = decodeDomainRecordEntry(getEntry(subIdx));
      const parentRec = decodeDomainRecordEntry(getEntry(parentIdx));
      const subAgentAddr = decodeFactoryAddressEntry(getEntry(subAgentIdx));
      const subControlled = subRec && (
        subRec.owner === cleanAddr
        || (factoryBoundNode
          && constantTimeEqual(factoryBoundNode, subNode)
          && subAgentAddr === cleanAddr
          && accountMasterAddress
          && accountMasterAddress === subRec.owner)
      );
      if (
        subControlled
        && isSubdomainHierarchyValidNonThrowing(subRec, parentRec, parentNode, { allowGracePeriod, nowSec })
      ) {
        vipSubdomain = subNorm.fullDomain;
      }
    }

    if (factoryBoundNode) {
      try {
        const boundDomainKeyB64 = buildDomainRecordKeyB64(factoryBoundNode, registryId);
        const boundAgentKeyB64 = buildRegistryLedgerKeyB64(
          xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('AgentByNode'), xdr.ScVal.scvBytes(factoryBoundNode)]),
          agentFactoryId
        );
        const boundLookup = await rpc.getLedgerEntries([boundDomainKeyB64, boundAgentKeyB64]);
        const bEntries = Array.isArray(boundLookup?.entries) ? boundLookup.entries : [];
        const bHasKeys = bEntries.some((e) => typeof e?.key === 'string');
        const bByKey = new Map(bEntries.filter((e) => e?.key).map((e) => [e.key, e]));
        const boundRec = decodeDomainRecordEntry(bHasKeys ? (bByKey.get(boundDomainKeyB64) || null) : (bEntries[0] || null));
        const boundAgentAddr = decodeFactoryAddressEntry(bHasKeys ? (bByKey.get(boundAgentKeyB64) || null) : (bEntries[1] || null));
        const controlled = boundRec && (
          boundRec.owner === cleanAddr
          || (boundAgentAddr === cleanAddr && accountMasterAddress && accountMasterAddress === boundRec.owner)
        );
        if (controlled && isDomainRecordLiveNonThrowing(boundRec, { allowGracePeriod, nowSec })) {
          const verifiedName = await verifyRootTldNonThrowing(boundRec, factoryBoundNode);
          if (verifiedName) {
            primaryDomain = verifiedName;
            primaryDomainExpiresAt = Number(boundRec.expiresAt);
            primaryDomainPfp = boundRec.records?.pfp || null;

            if (boundRec.owner !== cleanAddr && StrKey.isValidEd25519PublicKey(boundRec.owner)) {
              const ownerTlKey = buildTrustlineLedgerKeyB64(boundRec.owner, 'XLD', XLD_ISSUER);
              const tlLookup = await rpc.getLedgerEntries([ownerTlKey]);
              const tlEntries = Array.isArray(tlLookup?.entries) ? tlLookup.entries : [];
              const tlHasKey = tlEntries.some((e) => typeof e?.key === 'string');
              const tlEntry = tlHasKey ? (tlEntries.find((e) => e?.key === ownerTlKey) || null) : (tlEntries[0] || null);
              const ownerTl = decodeTrustlineEntry(tlEntry);
              if (ownerTl.exists && ownerTl.authorized) {
                xldAuthorized = true;
                totalXld += deductSellingLiabilities ? ownerTl.available : ownerTl.balance;
              }
            }
          }
        }
      } catch {
        // Non-fatal primary lookup
      }
    }
  }

  return {
    ok: true,
    address: cleanAddr,
    addressType: isG ? 'G' : 'C',
    hasActiveXlm: Boolean(primaryDomain),
    primaryDomain,
    primaryDomainExpiresAt,
    primaryDomainPfp,
    vipSubdomain,
    hasVipSubdomain: Boolean(vipSubdomain),
    xldShares: totalXld.toString(),
    xldAuthorized,
    hasXld: xldAuthorized && totalXld > 0n,
    meetsXldThreshold: requiredXld !== null ? (xldAuthorized && totalXld >= requiredXld) : null,
  };
}
