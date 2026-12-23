/**
 * Official self-hosted wallet, network, and token icon catalog (`/icons/*`).
 * Keeps strict `img-src 'self' data:` CSP compatibility across all origins.
 */

export const WALLET_ICONS = Object.freeze({
  metamask: '/icons/metamask.svg',
  coinbase: '/icons/coinbase.svg',
  phantom: '/icons/phantom.svg',
  lobstr: '/icons/lobstr.png',
  lobstr_ext: '/icons/lobstr.png',
  lobstr_mobile: '/icons/lobstr.png',
  varial: '/icons/varial.svg',
  varial_ext: '/icons/varial.svg',
  varial_mobile: '/icons/varial.svg',
  freighter: '/icons/varial.svg',
  xbull: '/icons/xbull.svg',
  hot: '/icons/hot.svg',
  hotwallet: '/icons/hot.svg',
  scopuly: '/icons/scopuly.png',
  albedo: '/icons/albedo.svg',
  ledger: '/icons/ledger.svg',
  walletconnect: '/icons/walletconnect.svg',
  sep0007: '/icons/qr.svg',
  qr: '/icons/qr.svg',
  seeker: '/icons/seeker.svg',
  'solana-seeker': '/icons/seeker.svg',
  solflare: '/icons/solflare.svg',
  bitcoin: '/icons/bitcoin.svg',
  unisat: '/icons/bitcoin.svg',
  xverse: '/icons/bitcoin.svg',
  leather: '/icons/bitcoin.svg',
  hashpack: '/icons/hashpack.svg',
  'internet-identity': '/icons/icp.svg',
  icp: '/icons/icp.svg',
  oisy: '/icons/oisy.svg',
  vault: '/icons/vault.svg',
  passkey: '/icons/xlm.svg',
  agent: '/icons/xlm.svg',
});

export const NETWORK_ICONS = Object.freeze({
  passkey: '/icons/xlm.svg',
  stellar: '/icons/stellar.svg',
  evm: '/icons/eth.svg',
  ethereum: '/icons/eth.svg',
  solana: '/icons/sol.svg',
  bitcoin: '/icons/bitcoin.svg',
  hedera: '/icons/hbar.png',
  icp: '/icons/icp.svg',
});

export const TOKEN_ICONS = Object.freeze({
  XLM: '/icons/stellar.svg',
  USDC: '/icons/usdc.svg',
  ETH: '/icons/eth.svg',
  SOL: '/icons/sol.svg',
  BTC: '/icons/bitcoin.svg',
  EURC: '/icons/eurc.png',
  XLD: '/icons/xlm.svg',
  AQUA: '/icons/aqua.png',
  SODA: '/icons/soda-cherry.png',
  USDT: '/icons/usdt.png',
  USDT0: '/icons/usdt.png',
  HBAR: '/icons/hbar.png',
  ICP: '/icons/icp.svg',
});

export function getWalletIcon(walletId, fallback = '/icons/xlm.svg') {
  const key = String(walletId || '').trim().toLowerCase();
  return WALLET_ICONS[key] || fallback;
}
