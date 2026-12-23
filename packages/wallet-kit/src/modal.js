/**
 * Shared modular wallet picker renderer (`wallet_first` for Checkout, `network_first` for Auth / App).
 * Uses safe DOM creation (zero innerHTML interpolation of external metadata).
 */
import { NETWORK_ICONS, WALLET_ICONS, getWalletIcon } from './icons.js';
import {
  getDiscoveredEvmProviders,
  getDiscoveredStellarProviders,
  initEip6963Discovery,
  initSep60Discovery,
  subscribeWalletDiscovery,
} from './discovery.js';

export const NETWORK_CATALOG = Object.freeze([
  {
    id: 'stellar',
    name: 'Stellar',
    meta: 'XLM · USDC · AQUA · XLD (~5s)',
    icon: NETWORK_ICONS.stellar,
    wallets: [
      { id: 'lobstr', name: 'LOBSTR', meta: 'Extension & Mobile', icon: WALLET_ICONS.lobstr },
      { id: 'varial', name: 'Varial (Freighter)', meta: 'Extension & Mobile', icon: WALLET_ICONS.varial },
      { id: 'metamask_stellar', name: 'MetaMask (Stellar)', meta: 'Multichain Native', icon: WALLET_ICONS.metamask },
      { id: 'xbull', name: 'xBull Wallet', meta: 'Extension / Web', icon: WALLET_ICONS.xbull },
      { id: 'hot', name: 'HOT Wallet', meta: 'Web / Telegram', icon: WALLET_ICONS.hot },
      { id: 'scopuly', name: 'Scopuly', meta: 'Extension / Web', icon: WALLET_ICONS.scopuly },
      { id: 'albedo', name: 'Albedo', meta: 'Web Signer', icon: WALLET_ICONS.albedo },
      { id: 'ledger', name: 'Ledger Hardware', meta: 'USB Clear Sign', icon: WALLET_ICONS.ledger },
      { id: 'sep0007', name: 'SEP-0007 Mobile QR', meta: 'Any Stellar Wallet', icon: WALLET_ICONS.sep0007, payOnly: true },
    ],
  },
  {
    id: 'evm',
    name: 'Ethereum & L2s',
    meta: 'Base · Arbitrum · ETH · Polygon · Sonic · Robinhood',
    icon: NETWORK_ICONS.evm,
    wallets: [
      { id: 'metamask_evm', name: 'MetaMask', meta: 'Browser & Mobile', icon: WALLET_ICONS.metamask },
      { id: 'coinbase_evm', name: 'Coinbase Wallet', meta: 'Base · ETH · USDC', icon: WALLET_ICONS.coinbase },
      { id: 'wc_evm', name: 'WalletConnect QR', meta: 'Any Mobile EVM Wallet', icon: WALLET_ICONS.walletconnect },
    ],
  },
  {
    id: 'solana',
    name: 'Solana',
    meta: 'SOL · USDC · USDT',
    icon: NETWORK_ICONS.solana,
    wallets: [
      { id: 'phantom_solana', name: 'Phantom', meta: 'Extension & Mobile', icon: WALLET_ICONS.phantom },
      { id: 'seeker_solana', name: 'Solana Seeker', meta: 'Seed Vault (MWA 2.0)', icon: WALLET_ICONS.seeker },
      { id: 'solflare_solana', name: 'Solflare', meta: 'Extension', icon: WALLET_ICONS.solflare },
      { id: 'metamask_solana', name: 'MetaMask (Solana)', meta: 'Multichain Native', icon: WALLET_ICONS.metamask },
    ],
  },
  {
    id: 'bitcoin',
    name: 'Bitcoin',
    meta: 'Native L1 USER Mode',
    icon: NETWORK_ICONS.bitcoin,
    payOnly: true,
    wallets: [
      { id: 'unisat_btc', name: 'UniSat', meta: 'SegWit USER Mode', icon: WALLET_ICONS.bitcoin },
      { id: 'xverse_btc', name: 'Xverse', meta: 'SegWit USER Mode', icon: WALLET_ICONS.bitcoin },
      { id: 'leather_btc', name: 'Leather', meta: 'SegWit USER Mode', icon: WALLET_ICONS.bitcoin },
    ],
  },
  {
    id: 'hedera',
    name: 'Hedera',
    meta: 'HBAR · USDC',
    icon: NETWORK_ICONS.hedera,
    wallets: [
      { id: 'hashpack', name: 'HashPack / Hedera EVM', meta: 'WalletConnect / EVM', icon: WALLET_ICONS.hashpack },
    ],
  },
  {
    id: 'icp',
    name: 'Internet Computer',
    meta: 'ICP · ckUSDC · ckBTC',
    icon: NETWORK_ICONS.icp,
    wallets: [
      { id: 'internet_identity', name: 'Internet Identity', meta: 'Use .xlm Passkey (CAP-51) or self-custody wallet', badgeText: 'Paused', icon: WALLET_ICONS.icp },
      { id: 'oisy', name: 'OISY Wallet', meta: 'Paused pending native ICRC-25 signer SDK', badgeText: 'Paused', icon: WALLET_ICONS.oisy },
    ],
  },
]);

export const QUICK_CHECKOUT_WALLETS = Object.freeze([
  { id: 'metamask', name: 'MetaMask', meta: 'ETH · Base · SOL · XLM', icon: WALLET_ICONS.metamask },
  { id: 'coinbase', name: 'Coinbase Wallet', meta: 'Base · ETH · USDC', icon: WALLET_ICONS.coinbase },
  { id: 'phantom', name: 'Phantom', meta: 'SOL · USDC · ETH', icon: WALLET_ICONS.phantom },
  { id: 'lobstr', name: 'LOBSTR', meta: 'XLM · USDC (~5s)', icon: WALLET_ICONS.lobstr },
]);

function makeEl(tag, className, text = '') {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text) el.textContent = text;
  return el;
}

function createIconImg(src) {
  const img = document.createElement('img');
  img.src = src || WALLET_ICONS.vault;
  img.alt = '';
  img.width = 30;
  img.height = 30;
  img.className = 'xwk-icon-box';
  return img;
}

function buildRowButton({ icon, name, meta, badgeText, arrow = '→', onClick }) {
  const btn = makeEl('button', 'xwk-row-btn');
  btn.type = 'button';
  btn.setAttribute('role', 'listitem');

  const left = makeEl('span', 'xwk-row-left');
  left.appendChild(createIconImg(icon));

  const stack = makeEl('span', 'xwk-tile-text');
  stack.appendChild(makeEl('span', 'xwk-tile-name', name));
  if (meta) stack.appendChild(makeEl('span', 'xwk-tile-meta', meta));
  left.appendChild(stack);
  btn.appendChild(left);

  if (badgeText) {
    btn.appendChild(makeEl('span', 'xwk-badge', badgeText));
  } else if (arrow) {
    const arw = makeEl('span', 'xwk-arrow', arrow);
    arw.setAttribute('aria-hidden', 'true');
    btn.appendChild(arw);
  }

  btn.addEventListener('click', () => onClick?.());
  return btn;
}

function buildTileButton({ icon, name, meta, wide = false, onClick }) {
  const btn = makeEl('button', wide ? 'xwk-tile-btn xwk-tile-wide' : 'xwk-tile-btn');
  btn.type = 'button';
  btn.setAttribute('role', 'listitem');
  btn.appendChild(createIconImg(icon));

  const stack = makeEl('span', 'xwk-tile-text');
  stack.appendChild(makeEl('span', 'xwk-tile-name', name));
  if (meta) stack.appendChild(makeEl('span', 'xwk-tile-meta', meta));
  btn.appendChild(stack);
  btn.addEventListener('click', () => onClick?.());
  return btn;
}

/**
 * Mount the unified `@xlmdomains/wallet-kit` picker into `container`.
 * Supports both `'wallet_first'` (Pay Checkout) and `'network_first'` (Auth / Flagship App).
 */
export function renderWalletPicker(container, opts = {}) {
  const {
    mode = 'network_first',
    isMobile = false,
    includeBitcoin = mode === 'wallet_first',
    includePasskey = true,
    includeVault = mode === 'wallet_first',
    onSelectWallet,
    onSelectDetectedEvm,
    onSelectDetectedStellar,
    onSelectPasskey,
    onSelectVault,
  } = opts;

  initEip6963Discovery();
  initSep60Discovery();

  const state = {
    view: mode === 'wallet_first' ? 'quick' : 'networks',
    selectedNetwork: null,
  };

  function collectDetectedEntries() {
    const detected = [];
    for (const sp of getDiscoveredStellarProviders()) {
      detected.push({
        kind: 'sep0060',
        name: sp.name,
        meta: 'Stellar · SEP-0060 Detected',
        icon: sp.icon,
        badge: 'Detected',
        onClick: () => onSelectDetectedStellar?.(sp),
      });
    }
    for (const evm of getDiscoveredEvmProviders()) {
      detected.push({
        kind: 'eip6963',
        name: String(evm.info?.name || 'EVM Wallet'),
        meta: 'EVM · EIP-6963 Detected',
        icon: evm.info?.icon || WALLET_ICONS.eth || '/icons/eth.svg',
        badge: 'Detected',
        onClick: () => onSelectDetectedEvm?.(evm),
      });
    }
    return detected;
  }

  function draw() {
    if (!container) return;
    container.textContent = '';
    const root = makeEl('div', 'xwk-root');
    const detected = collectDetectedEntries();

    if (state.view === 'quick') {
      if (detected.length > 0) {
        root.appendChild(makeEl('div', 'xwk-section-label', 'Detected on This Browser'));
        const dList = makeEl('div', 'xwk-list');
        dList.setAttribute('role', 'list');
        for (const entry of detected) {
          dList.appendChild(buildRowButton({
            icon: entry.icon,
            name: entry.name,
            meta: entry.meta,
            badgeText: entry.badge,
            onClick: entry.onClick,
          }));
        }
        root.appendChild(dList);
      }

      root.appendChild(makeEl('div', 'xwk-section-label', 'Choose a Wallet'));
      const grid = makeEl('div', 'xwk-grid');
      grid.setAttribute('role', 'list');
      for (const w of QUICK_CHECKOUT_WALLETS) {
        grid.appendChild(buildTileButton({
          icon: w.icon,
          name: w.name,
          meta: w.meta,
          onClick: () => onSelectWallet?.(w.id),
        }));
      }
      grid.appendChild(buildTileButton({
        icon: WALLET_ICONS.varial,
        name: 'Varial (Freighter)',
        meta: 'Stellar Extension & Mobile',
        onClick: () => onSelectWallet?.('varial'),
      }));
      if (includeVault) {
        grid.appendChild(buildTileButton({
          icon: WALLET_ICONS.vault,
          name: '1-Tap Smart Vault',
          meta: 'Vault V4 XLD · CAP-51 Ready',
          onClick: () => (onSelectVault ? onSelectVault() : onSelectWallet?.('vault')),
        }));
      }
      root.appendChild(grid);

      const browseBtn = makeEl('button', 'xwk-network-trigger', 'Browse All Networks & Wallets (BTC, ICP, Hedera, QR) →');
      browseBtn.type = 'button';
      browseBtn.addEventListener('click', () => {
        state.view = 'networks';
        draw();
      });
      root.appendChild(browseBtn);
      container.appendChild(root);
      return;
    }

    if (state.view === 'networks') {
      const hdr = makeEl('div', 'xwk-header-row');
      hdr.appendChild(makeEl('h3', 'xwk-title', 'Select Network'));
      if (mode === 'wallet_first') {
        const backBtn = makeEl('button', 'xwk-back-btn', '← Popular Wallets');
        backBtn.type = 'button';
        backBtn.addEventListener('click', () => {
          state.view = 'quick';
          draw();
        });
        hdr.appendChild(backBtn);
      }
      root.appendChild(hdr);

      if (detected.length > 0) {
        root.appendChild(makeEl('div', 'xwk-section-label', 'Detected on This Browser'));
        const dList = makeEl('div', 'xwk-list');
        dList.setAttribute('role', 'list');
        for (const entry of detected) {
          dList.appendChild(buildRowButton({
            icon: entry.icon,
            name: entry.name,
            meta: entry.meta,
            badgeText: entry.badge,
            onClick: entry.onClick,
          }));
        }
        root.appendChild(dList);
      }

      const list = makeEl('div', 'xwk-list');
      list.setAttribute('role', 'list');

      if (includePasskey) {
        list.appendChild(buildRowButton({
          icon: getWalletIcon('passkey'),
          name: '.xlm Passkey',
          meta: 'Hardware CAP-51 · id.xlm.domains',
          badgeText: 'CAP-51',
          onClick: () => (onSelectPasskey ? onSelectPasskey() : onSelectWallet?.('passkey')),
        }));
      }

      for (const net of NETWORK_CATALOG) {
        if (net.payOnly && !includeBitcoin) continue;
        list.appendChild(buildRowButton({
          icon: net.icon,
          name: net.name,
          meta: net.meta,
          arrow: '→',
          onClick: () => {
            state.selectedNetwork = net.id;
            state.view = 'wallets';
            draw();
          },
        }));
      }
      root.appendChild(list);
      container.appendChild(root);
      return;
    }

    // state.view === 'wallets'
    const net = NETWORK_CATALOG.find((n) => n.id === state.selectedNetwork) || NETWORK_CATALOG[0];
    const hdr = makeEl('div', 'xwk-header-row');
    hdr.appendChild(makeEl('h3', 'xwk-title', `${net.name} Wallets`));
    const backBtn = makeEl('button', 'xwk-back-btn', '← Networks');
    backBtn.type = 'button';
    backBtn.addEventListener('click', () => {
      state.view = 'networks';
      draw();
    });
    hdr.appendChild(backBtn);
    root.appendChild(hdr);

    const list = makeEl('div', 'xwk-list');
    list.setAttribute('role', 'list');
    for (const w of net.wallets) {
      if (w.payOnly && mode !== 'wallet_first') continue;
      if (isMobile && w.id === 'ledger') continue;
      list.appendChild(buildRowButton({
        icon: w.icon,
        name: w.name,
        meta: w.meta,
        badgeText: w.badgeText,
        arrow: w.badgeText ? '' : '→',
        onClick: () => onSelectWallet?.(w.id),
      }));
    }
    root.appendChild(list);
    container.appendChild(root);
  }

  draw();
  const unsub = subscribeWalletDiscovery(() => draw());
  return {
    refresh: draw,
    destroy: () => unsub(),
  };
}
