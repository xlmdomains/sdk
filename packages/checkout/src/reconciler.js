/**
 * Async slow-intent settlement reconciler (`@xlmdomains/checkout/reconciler`)
 * Designed for Cloudflare Workers `scheduled()` Cron triggers on Bitcoin / slow SODAX settlements.
 */
import {
  DEFAULT_RPC_URLS,
  DEFAULT_SODAX_API_URL,
  DEFAULT_SONIC_RPC_URL,
  SETTLEMENT_ASSETS,
  XlmCheckoutError,
  classifyStellarDestination,
  decodeSodaxStellarAddress,
  parseAmountToStroops,
} from './shared.js';
import { inspectPayConfig, verifyCrossChainSodaxSettlement } from './server.js';

const SODAX_RELAY_CHAIN_ID_MAP = Object.freeze({
  ethereum: '2',
  eth: '2',
  arbitrum: '23',
  '0xa4b1.arbitrum': '23',
  base: '30',
  '0x2105.base': '30',
  optimism: '24',
  '0xa.optimism': '24',
  polygon: '5',
  '0x89.polygon': '5',
  avax: '6',
  avalanche: '6',
  '0xa86a.avax': '6',
  bsc: '4',
  bnb: '4',
  '0x38.bsc': '4',
  sonic: '146',
  hedera: '18501',
  robinhood: '21071',
  solana: '1',
  bitcoin: '627463',
  stellar: '27',
});

async function discoverIntentBySourceTx(order, { sodaxApiUrl, fetchImpl, nullifierStore }) {
  const srcTxHash = String(order?.srcTxHash || '').trim();
  const srcChainKey = String(order?.srcChain || '').trim().toLowerCase();
  const srcChainId = SODAX_RELAY_CHAIN_ID_MAP[srcChainKey];
  if (!srcTxHash || !srcChainId) return '';

  const baseSodax = String(sodaxApiUrl || DEFAULT_SODAX_API_URL).replace(/\/+$/, '');
  const relayRes = await fetchImpl(`${baseSodax}/relay`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      action: 'get_transaction_packets',
      params: { chain_id: srcChainId, tx_hash: srcTxHash },
    }),
  }).catch(() => null);
  if (!relayRes || !relayRes.ok) return '';
  const relayJson = await relayRes.json().catch(() => null);
  const packet = Array.isArray(relayJson?.packets)
    ? relayJson.packets[0]
    : Array.isArray(relayJson)
      ? relayJson[0]
      : relayJson;
  const hubCreateTxHash = String(packet?.dst_tx_hash || packet?.dstTxHash || '').trim();
  if (!hubCreateTxHash) return '';

  const intentTxRes = await fetchImpl(`${baseSodax}/be/intent/tx/${encodeURIComponent(hubCreateTxHash)}`, {
    headers: { Accept: 'application/json' },
  }).catch(() => null);
  if (!intentTxRes || !intentTxRes.ok) return '';
  const intentTxJson = await intentTxRes.json().catch(() => null);
  const hash = String(intentTxJson?.intentHash || intentTxJson?.intent?.intentHash || '').trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(hash)) return '';
  if (nullifierStore && typeof nullifierStore.has === 'function' && (await nullifierStore.has(`intent:${hash}`))) {
    return '';
  }
  return hash;
}

async function discoverIntentForPendingOrder(order, { sodaxApiUrl, rpcUrls, fetchImpl, nowSec, nullifierStore }) {
  const hubAddr = String(order?.hubAddress || '').trim();
  if (!hubAddr || !hubAddr.startsWith('0x')) return '';
  const assetKey = String(order?.expectedAsset || 'USDC').trim().toUpperCase();
  const assetCfg = SETTLEMENT_ASSETS[assetKey];
  if (!assetCfg) return '';

  let merchantAddr = String(order?.merchantAddress || '').trim();
  if (!merchantAddr && order?.merchantDomain) {
    const cfg = await inspectPayConfig(order.merchantDomain, { rpcUrls, fetchImpl, nowSec }).catch(() => null);
    merchantAddr = cfg?.sodaxSettlementAddress || '';
  }
  if (!merchantAddr) return '';

  let merchantCls;
  try {
    merchantCls = classifyStellarDestination(merchantAddr);
  } catch {
    return '';
  }
  if (merchantCls.kind !== 'G') return '';
  const merchantBase = merchantCls.baseAddress;
  const expectedStroops = parseAmountToStroops(order.expectedAmount, assetCfg.decimals);
  const minCreatedSec = Number(order.createdAtSec || 0) - 120;
  const baseSodax = String(sodaxApiUrl || DEFAULT_SODAX_API_URL).replace(/\/+$/, '');

  const res = await fetchImpl(`${baseSodax}/be/intent/user/${encodeURIComponent(hubAddr)}?limit=20`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) return '';
  const json = await res.json().catch(() => null);
  const items = Array.isArray(json?.items) ? json.items : [];

  const validOut = [
    assetCfg.sacId.toLowerCase(),
    assetCfg.code.toLowerCase(),
    assetCfg.hubAsset ? assetCfg.hubAsset.toLowerCase() : '',
    assetCfg.issuer ? `${assetCfg.code}:${assetCfg.issuer}`.toLowerCase() : '',
  ].filter(Boolean);

  // Prefer settled/closed intents before open ones
  const sortedItems = [...items].sort((a, b) => {
    const aFilled = a?.open === false || a?.filled === true ? 1 : 0;
    const bFilled = b?.open === false || b?.filled === true ? 1 : 0;
    return bFilled - aFilled;
  });

  for (const row of sortedItems) {
    const intent = row?.intent || row;
    if (!intent) continue;
    const rowState = String(row?.status || row?.state || '').toLowerCase();
    if (rowState === 'reverted' || rowState === 'failed' || rowState === 'cancelled') continue;
    const createdSec = row?.createdAt ? Math.floor(new Date(row.createdAt).getTime() / 1000) : 0;
    if (minCreatedSec > 0 && createdSec > 0 && createdSec < minCreatedSec) continue;

    const dstAddr = decodeSodaxStellarAddress(row?.dstAddress || intent?.dstAddress || '');
    let dstBase = '';
    try {
      if (dstAddr) dstBase = classifyStellarDestination(dstAddr).baseAddress;
    } catch {
      dstBase = '';
    }
    if (dstBase !== merchantBase) continue;

    const outTok = String(row?.outputToken || intent?.outputToken || '').trim().toLowerCase();
    if (!outTok || !validOut.includes(outTok)) continue;

    try {
      const minOut = BigInt(intent?.minOutputAmount ?? row?.minOutputAmount ?? 0);
      if (minOut < expectedStroops) continue;
    } catch {
      continue;
    }

    const hash = String(row?.intentHash || '').trim().toLowerCase();
    if (!/^0x[0-9a-f]{64}$/.test(hash)) continue;
    if (nullifierStore && typeof nullifierStore.has === 'function' && (await nullifierStore.has(`intent:${hash}`))) {
      continue;
    }
    return hash;
  }
  return '';
}

/**
 * Reconcile up to `maxBatch` pending slow-intent orders (Stage 1 hub discovery + Stage 2 3-hop verification).
 */
export async function reconcilePendingSodaxOrders({
  pendingOrders = [],
  sessionSecret,
  nullifierStore,
  onIntentDiscovered = null,
  onOrderSettled = null,
  onOrderExpired = null,
  sodaxApiUrl = DEFAULT_SODAX_API_URL,
  sonicRpcUrl = DEFAULT_SONIC_RPC_URL,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  nowSec = Math.floor(Date.now() / 1000),
  maxBatch = 25,
} = {}) {
  if (!Array.isArray(pendingOrders) || pendingOrders.length === 0) {
    return { processed: 0, settled: [], pending: [], expired: [], errors: [] };
  }
  if (!sessionSecret) {
    throw new XlmCheckoutError('MISSING_SESSION_SECRET', 'reconcilePendingSodaxOrders requires sessionSecret');
  }

  const batch = pendingOrders.slice(0, Math.max(1, Math.min(100, Number(maxBatch) || 25)));
  const settled = [];
  const pending = [];
  const expired = [];
  const errors = [];

  for (const order of batch) {
    try {
      let intentHash = String(order?.intentHash || '').trim().toLowerCase();
      if (!intentHash && order?.srcTxHash && order?.srcChain) {
        intentHash = await discoverIntentBySourceTx(order, { sodaxApiUrl, fetchImpl, nullifierStore });
      }
      if (!intentHash && order?.hubAddress) {
        intentHash = await discoverIntentForPendingOrder(order, {
          sodaxApiUrl,
          rpcUrls,
          fetchImpl,
          nowSec,
          nullifierStore,
        });
      }
      if (intentHash && intentHash !== String(order?.intentHash || '').trim().toLowerCase() && typeof onIntentDiscovered === 'function') {
        await onIntentDiscovered(order, intentHash);
      }

      const deadlineSec = Number(order?.pendingDeadlineSec || 0);
      if (!intentHash) {
        if (deadlineSec > 0 && Number(nowSec) > deadlineSec + 300) {
          if (typeof onOrderExpired === 'function') {
            await onOrderExpired(order, 'PENDING_INTENT_EXPIRED');
          }
          expired.push({ orderId: order?.orderId, reason: 'PENDING_INTENT_EXPIRED' });
        } else {
          pending.push({ orderId: order?.orderId, status: 'AWAITING_INTENT_INDEXING' });
        }
        continue;
      }

      const result = await verifyCrossChainSodaxSettlement({
        sessionToken: order.sessionToken,
        sessionSecret,
        allowExpiredSessionForPending: true,
        pendingDeadlineSec: order.pendingDeadlineSec || null,
        intentHash,
        nullifierStore,
        merchantDomain: order.merchantDomain || '',
        merchantAddress: order.merchantAddress || '',
        expectedAmount: order.expectedAmount,
        expectedAsset: order.expectedAsset || 'USDC',
        expectedOrderId: order.orderId || '',
        sodaxApiUrl,
        sonicRpcUrl,
        rpcUrls,
        fetchImpl,
        nowSec,
      });

      if (typeof onOrderSettled === 'function') {
        await onOrderSettled(order, result);
      }
      settled.push({
        orderId: order.orderId,
        intentHash,
        dstTxHash: result?.settlement?.txHash || '',
      });
    } catch (err) {
      const code = err?.code || 'RECONCILE_ERROR';
      const deadlineSec = Number(order?.pendingDeadlineSec || 0);
      const isTransient =
        code === 'RPC_UNREACHABLE' ||
        code === 'INTENT_NOT_FILLED' ||
        code === 'TX_NOT_CONFIRMED' ||
        code === 'MISSING_INTENT_DST_TX' ||
        code === 'SODAX_INTENT_LOOKUP_FAILED' ||
        code === 'SONIC_HUB_RELAY_UNAVAILABLE';
      const isRevertedOrExpired =
        code !== 'RPC_UNREACHABLE' &&
        (code === 'SONIC_HUB_PACKET_REVERTED' ||
          code === 'SESSION_EXPIRED' ||
          (deadlineSec > 0 && Number(nowSec) > deadlineSec + 300));

      if (code === 'RPC_UNREACHABLE') {
        pending.push({ orderId: order?.orderId, status: code });
      } else if (isTransient) {
        if (deadlineSec > 0 && Number(nowSec) > deadlineSec + 300) {
          if (typeof onOrderExpired === 'function') await onOrderExpired(order, 'PENDING_INTENT_EXPIRED');
          expired.push({ orderId: order?.orderId, reason: 'PENDING_INTENT_EXPIRED' });
        } else {
          pending.push({ orderId: order?.orderId, status: code });
        }
      } else if (isRevertedOrExpired) {
        if (typeof onOrderExpired === 'function') await onOrderExpired(order, code);
        expired.push({ orderId: order?.orderId, reason: code });
      } else {
        errors.push({ orderId: order?.orderId, code, message: err?.message || String(err) });
      }
    }
  }

  return {
    processed: batch.length,
    settled,
    pending,
    expired,
    errors,
  };
}
