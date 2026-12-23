/**
 * Shared passive wallet provider discovery for EIP-6963 (EVM) and SEP-0060 (Stellar / SEP-43).
 * Security invariants:
 *  - Strictly passive registry: never silently connects or triggers signing on page load.
 *  - Never touches `window.ethereum` directly (prevents wallet extension collision popups).
 *  - Dual-event SEP-0060 support: listens/requests on BOTH upstream Stellar `stellar:*` and
 *    existing `sep0060:*` event channels with deduplication and SEP-43 method normalization.
 *  - CSP-safe icon sanitization: accepts only local `/icons/...` paths or safe `data:image/*`.
 */

const SAFE_DATA_IMAGE_RASTER_RE = /^data:image\/(?:png|webp|jpeg);base64,[A-Za-z0-9+/=]+$/i;
const SAFE_DATA_IMAGE_SVG_B64_RE = /^data:image\/svg\+xml;base64,[A-Za-z0-9+/=]+$/i;
const SAFE_DATA_IMAGE_SVG_UTF8_RE = /^data:image\/svg\+xml(?:;charset=utf-8|;utf8)?,/i;
const SAFE_LOCAL_ICON_PATH_RE = /^\/(?:icons\/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+\.(?:svg|png|webp))(?:\?[A-Za-z0-9._=&-]+)?$/i;

const evmProvidersByRdns = new Map();
const stellarProvidersByKey = new Map();
const subscribers = new Set();

let eip6963Initialized = false;
let sep60Initialized = false;

function notifySubscribers() {
  for (const fn of subscribers) {
    try {
      fn({
        evm: getDiscoveredEvmProviders(),
        stellar: getDiscoveredStellarProviders(),
      });
    } catch {
      // Listener errors must not break discovery
    }
  }
}

export function subscribeWalletDiscovery(cb) {
  if (typeof cb !== 'function') return () => {};
  subscribers.add(cb);
  return () => subscribers.delete(cb);
}

/**
 * Sanitize an extension-supplied icon string under strict `img-src 'self' data:` CSP.
 * Rejects external HTTP(S) URLs, javascript: URIs, and SVGs containing active markup.
 */
export function sanitizeWalletIcon(rawIcon, fallbackIcon = '/icons/xlm.svg') {
  if (typeof rawIcon !== 'string') return fallbackIcon;
  const trimmed = rawIcon.trim();
  if (!trimmed || trimmed.length > 65536) return fallbackIcon;
  if (SAFE_LOCAL_ICON_PATH_RE.test(trimmed)) return trimmed;
  if (SAFE_DATA_IMAGE_RASTER_RE.test(trimmed)) return trimmed;

  if (SAFE_DATA_IMAGE_SVG_B64_RE.test(trimmed)) {
    try {
      const b64 = trimmed.split(',')[1] || '';
      const decoded = globalThis.atob(b64);
      if (/<script|\bon[a-z]+\s*=|javascript:|<foreignObject|<iframe/i.test(decoded)) {
        return fallbackIcon;
      }
      return trimmed;
    } catch {
      return fallbackIcon;
    }
  }

  if (SAFE_DATA_IMAGE_SVG_UTF8_RE.test(trimmed)) {
    try {
      const body = decodeURIComponent(trimmed.slice(trimmed.indexOf(',') + 1));
      if (/<script|\bon[a-z]+\s*=|javascript:|<foreignObject|<iframe/i.test(body)) {
        return fallbackIcon;
      }
      return trimmed;
    } catch {
      return fallbackIcon;
    }
  }

  return fallbackIcon;
}

function unwrapProviderError(res, walletName = 'Wallet') {
  if (res && typeof res === 'object' && res.error) {
    const errMsg = typeof res.error === 'string'
      ? res.error
      : (res.error.message || JSON.stringify(res.error));
    throw new Error(`${walletName}: ${errMsg}`);
  }
  return res;
}

/**
 * Normalize a SEP-0060 / SEP-43 Stellar provider into a uniform adapter interface.
 */
export function normalizeSep60Provider(detail) {
  const info = detail?.info || {};
  const provider = detail?.provider;
  if (!provider || typeof provider !== 'object') return null;
  if (info.uuid !== undefined && (typeof info.uuid !== 'string' || !info.uuid.trim())) return null;
  if (info.rdns !== undefined && typeof info.rdns !== 'string') return null;
  const rawKey = String(info.rdns || info.id || info.uuid || info.name || '').trim().toLowerCase();
  if (!rawKey) return null;

  const id = String(info.id || rawKey).trim();
  const name = String(info.name || id || 'Stellar Wallet').trim().slice(0, 64);
  const rdns = String(info.rdns || id).trim().toLowerCase();
  const icon = sanitizeWalletIcon(info.icon, '/icons/stellar.svg');

  const getAddressFn = typeof provider.getAddress === 'function'
    ? () => provider.getAddress()
    : (typeof provider.getPublicKey === 'function' ? () => provider.getPublicKey() : null);

  if (!getAddressFn || typeof provider.signTransaction !== 'function') {
    return null;
  }

  const adapter = {
    key: rdns || id,
    id,
    rdns,
    uuid: String(info.uuid || rdns || id).trim(),
    name,
    description: String(info.description || 'SEP-0060 Browser Wallet').trim().slice(0, 120),
    icon,
    kind: 'stellar',
    source: 'sep0060',
    rawDetail: detail,
    provider,
    async getAddress() {
      const res = unwrapProviderError(await getAddressFn(), name);
      const addr = typeof res === 'string' ? res : (res?.address || res?.publicKey || '');
      return String(addr || '').trim();
    },
    async getNetwork() {
      if (typeof provider.getNetwork === 'function') {
        const res = unwrapProviderError(await provider.getNetwork(), name);
        if (typeof res === 'string') return { network: res, networkPassphrase: '' };
        return {
          network: String(res?.network || res?.name || ''),
          networkPassphrase: String(res?.networkPassphrase || ''),
        };
      }
      return {
        network: 'PUBLIC',
        networkPassphrase: 'Public Global Stellar Network ; September 2015',
      };
    },
    async isConnected() {
      if (typeof provider.isConnected === 'function') {
        const res = unwrapProviderError(await provider.isConnected(), name);
        return typeof res === 'boolean' ? res : Boolean(res?.isConnected);
      }
      try {
        return Boolean(await adapter.getAddress());
      } catch {
        return false;
      }
    },
    async signTransaction(xdr, opts = {}) {
      const signed = unwrapProviderError(await provider.signTransaction(xdr, opts), name);
      const signedTxXdr = typeof signed === 'string'
        ? signed
        : (signed?.signedTxXdr || signed?.signedXDR || signed?.xdr || '');
      return { signedTxXdr };
    },
    async signAuthEntry(entryXdr, opts = {}) {
      if (typeof provider.signAuthEntry !== 'function') {
        throw new Error(`${name} does not implement SEP-43 signAuthEntry().`);
      }
      const res = unwrapProviderError(await provider.signAuthEntry(entryXdr, opts), name);
      return res;
    },
    async signMessage(message, opts = {}) {
      if (typeof provider.signMessage !== 'function') {
        throw new Error(`${name} does not implement SEP-43 signMessage().`);
      }
      const res = unwrapProviderError(await provider.signMessage(message, opts), name);
      return res;
    },
  };

  return adapter;
}

export function initEip6963Discovery(targetWindow = typeof window !== 'undefined' ? window : null) {
  if (!targetWindow || typeof targetWindow.addEventListener !== 'function') return [];
  if (!eip6963Initialized) {
    eip6963Initialized = true;
    targetWindow.addEventListener('eip6963:announceProvider', (event) => {
      const detail = event?.detail;
      const rdns = String(detail?.info?.rdns || detail?.info?.uuid || '').trim().toLowerCase();
      if (!rdns || !detail?.provider) return;
      const existing = evmProvidersByRdns.get(rdns);
      if (existing) {
        const sameProvider = existing.provider === detail.provider;
        const sameUuid = existing.info?.uuid && detail.info?.uuid && existing.info.uuid === detail.info.uuid;
        if (!sameProvider && !sameUuid) {
          return; // First-registration-wins per RDNS to prevent spoofing/hijacking
        }
      }
      evmProvidersByRdns.set(rdns, {
        ...detail,
        info: {
          ...detail.info,
          rdns,
          icon: sanitizeWalletIcon(detail.info?.icon, '/icons/eth.svg'),
        },
      });
      notifySubscribers();
    });
  }
  try {
    targetWindow.dispatchEvent(new Event('eip6963:requestProvider'));
  } catch {
    // Ignore dispatch errors
  }
  return getDiscoveredEvmProviders();
}

export function getDiscoveredEvmProviders() {
  return Array.from(evmProvidersByRdns.values());
}

export function findEip6963ByRdns(rdnsList = []) {
  const wanted = new Set(rdnsList.map((r) => String(r || '').toLowerCase()));
  for (const item of evmProvidersByRdns.values()) {
    const r = String(item?.info?.rdns || '').toLowerCase();
    if (wanted.has(r)) return item;
  }
  return null;
}

/**
 * Initialize dual-event SEP-0060 Stellar Wallet Provider Discovery:
 * listens & requests on BOTH `stellar:*` (upstream SEP-0060 draft)
 * and `sep0060:*` (existing @xlmdomains/agent-provider event channel).
 */
export function initSep60Discovery(targetWindow = typeof window !== 'undefined' ? window : null) {
  if (!targetWindow || typeof targetWindow.addEventListener !== 'function') return [];
  if (!sep60Initialized) {
    sep60Initialized = true;
    const onAnnounce = (event) => {
      const normalized = normalizeSep60Provider(event?.detail);
      if (!normalized) return;
      const existing = stellarProvidersByKey.get(normalized.key);
      if (existing) {
        const sameProvider = existing.provider === normalized.provider;
        const sameUuid = existing.uuid && normalized.uuid && existing.uuid === normalized.uuid;
        if (!sameProvider && !sameUuid) {
          return; // First-registration-wins per RDNS/key
        }
      }
      stellarProvidersByKey.set(normalized.key, normalized);
      notifySubscribers();
    };
    targetWindow.addEventListener('stellar:announceProvider', onAnnounce);
    targetWindow.addEventListener('sep0060:announceProvider', onAnnounce);
  }

  for (const reqEventName of ['stellar:requestProvider', 'sep0060:requestProvider']) {
    try {
      const evt = typeof CustomEvent === 'function'
        ? new CustomEvent(reqEventName)
        : new Event(reqEventName);
      targetWindow.dispatchEvent(evt);
    } catch {
      // Ignore synthetic event errors
    }
  }

  return getDiscoveredStellarProviders();
}

export function getDiscoveredStellarProviders() {
  return Array.from(stellarProvidersByKey.values());
}

export function findSep60Provider(keyOrId) {
  const lower = String(keyOrId || '').trim().toLowerCase();
  if (!lower) return null;
  if (stellarProvidersByKey.has(lower)) return stellarProvidersByKey.get(lower);
  for (const item of stellarProvidersByKey.values()) {
    if (item.id.toLowerCase() === lower || item.rdns === lower || item.uuid.toLowerCase() === lower) {
      return item;
    }
  }
  return null;
}

export function resetWalletDiscoveryForTests() {
  evmProvidersByRdns.clear();
  stellarProvidersByKey.clear();
  eip6963Initialized = false;
  sep60Initialized = false;
}
