import test from 'node:test';
import assert from 'node:assert/strict';
import {
  WALLET_ICONS,
  NETWORK_ICONS,
  TOKEN_ICONS,
  getWalletIcon,
  sanitizeWalletIcon,
  normalizeSep60Provider,
  initSep60Discovery,
  initEip6963Discovery,
  getDiscoveredStellarProviders,
  getDiscoveredEvmProviders,
  findSep60Provider,
  findEip6963ByRdns,
  resetWalletDiscoveryForTests,
} from '../src/index.js';

function createMockWindow() {
  const listeners = new Map();
  return {
    addEventListener(type, fn) {
      const arr = listeners.get(type) || [];
      arr.push(fn);
      listeners.set(type, arr);
    },
    dispatchEvent(evt) {
      const arr = listeners.get(evt?.type) || [];
      for (const fn of arr) fn(evt);
      return true;
    },
  };
}

test('sanitizeWalletIcon enforces self-hosted / safe data-URI CSP bounds', () => {
  assert.equal(sanitizeWalletIcon('/icons/metamask.svg'), '/icons/metamask.svg');
  assert.equal(sanitizeWalletIcon('https://evil.example/tracker.png', '/icons/eth.svg'), '/icons/eth.svg');
  assert.equal(sanitizeWalletIcon('javascript:alert(1)', '/icons/eth.svg'), '/icons/eth.svg');

  const safeSvg = `data:image/svg+xml;base64,${Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>').toString('base64')}`;
  assert.equal(sanitizeWalletIcon(safeSvg), safeSvg);

  const evilSvg = `data:image/svg+xml;base64,${Buffer.from('<svg><script>alert(1)</script></svg>').toString('base64')}`;
  assert.equal(sanitizeWalletIcon(evilSvg, '/icons/stellar.svg'), '/icons/stellar.svg');

  const evilAttrSvg = 'data:image/svg+xml,<svg onload="fetch(1)"></svg>';
  assert.equal(sanitizeWalletIcon(evilAttrSvg, '/icons/stellar.svg'), '/icons/stellar.svg');
});

test('dual-event SEP-0060 discovery supports stellar:* and sep0060:* and SEP-43 methods', async () => {
  resetWalletDiscoveryForTests();
  const win = createMockWindow();
  const requests = [];
  win.addEventListener('stellar:requestProvider', () => requests.push('stellar:requestProvider'));
  win.addEventListener('sep0060:requestProvider', () => requests.push('sep0060:requestProvider'));

  initSep60Discovery(win);
  assert.deepEqual(requests, ['stellar:requestProvider', 'sep0060:requestProvider']);

  // Announce upstream SEP-0060 provider with SEP-43 getAddress()
  win.dispatchEvent({
    type: 'stellar:announceProvider',
    detail: {
      info: { rdns: 'app.varial.wallet', id: 'varial', name: 'Varial SEP-60', icon: '/icons/varial.svg' },
      provider: {
        getAddress: async () => ({ address: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF' }),
        signTransaction: async (xdr) => ({ signedXDR: `signed:${xdr}` }),
      },
    },
  });

  // Announce legacy sep0060 provider with getPublicKey()
  win.dispatchEvent({
    type: 'sep0060:announceProvider',
    detail: {
      info: { id: 'xlm-domains-agent', name: 'XLM Domains Agent', icon: 'https://blocked.example/a.png' },
      provider: {
        getPublicKey: async () => 'CDEMO1234567890AGENTSMARTACCOUNTADDRESS',
        signTransaction: async (xdr) => `signed-agent:${xdr}`,
      },
    },
  });

  const discovered = getDiscoveredStellarProviders();
  assert.equal(discovered.length, 2);

  const varial = findSep60Provider('app.varial.wallet');
  assert.equal(await varial.getAddress(), 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF');
  assert.deepEqual(await varial.signTransaction('AAAA'), { signedTxXdr: 'signed:AAAA' });

  const agent = findSep60Provider('xlm-domains-agent');
  assert.equal(agent.icon, '/icons/stellar.svg'); // External HTTP icon scrubbed
  assert.equal(await agent.getAddress(), 'CDEMO1234567890AGENTSMARTACCOUNTADDRESS');
  assert.deepEqual(await agent.signTransaction('BBBB'), { signedTxXdr: 'signed-agent:BBBB' });
});

test('EIP-6963 discovery deduplicates by RDNS and scrubs unsafe icons', () => {
  resetWalletDiscoveryForTests();
  const win = createMockWindow();
  initEip6963Discovery(win);

  const mmProv = { request: async () => [] };
  win.dispatchEvent({
    type: 'eip6963:announceProvider',
    detail: {
      info: { rdns: 'io.metamask', name: 'MetaMask', icon: 'https://bad.invalid/mm.svg' },
      provider: mmProv,
    },
  });
  win.dispatchEvent({
    type: 'eip6963:announceProvider',
    detail: {
      info: { rdns: 'io.metamask', name: 'MetaMask', icon: '/icons/metamask.svg' },
      provider: mmProv,
    },
  });

  assert.equal(getDiscoveredEvmProviders().length, 1);
  const found = findEip6963ByRdns(['io.metamask']);
  assert.equal(found.info.icon, '/icons/metamask.svg');
  assert.equal(normalizeSep60Provider({ info: { id: 'bad' }, provider: {} }), null);
});

test('icon catalog provides official self-hosted paths', () => {
  assert.equal(getWalletIcon('metamask'), '/icons/metamask.svg');
  assert.equal(getWalletIcon('coinbase'), '/icons/coinbase.svg');
  assert.equal(getWalletIcon('phantom'), '/icons/phantom.svg');
  assert.equal(getWalletIcon('lobstr'), '/icons/lobstr.png');
  assert.equal(NETWORK_ICONS.stellar, '/icons/stellar.svg');
  assert.equal(TOKEN_ICONS.USDC, '/icons/usdc.svg');
  assert.equal(WALLET_ICONS.seeker, '/icons/seeker.svg');
});

test('first-registration-wins blocks duplicate RDNS hijack and throws on { error } envelopes', async () => {
  resetWalletDiscoveryForTests();
  const win = createMockWindow();
  initEip6963Discovery(win);
  initSep60Discovery(win);

  const legitimateEvm = { request: async () => [] };
  const spoofEvm = { request: async () => ['0xbad'] };
  win.dispatchEvent({
    type: 'eip6963:announceProvider',
    detail: { info: { rdns: 'io.metamask', uuid: 'uuid-1', name: 'MetaMask' }, provider: legitimateEvm },
  });
  win.dispatchEvent({
    type: 'eip6963:announceProvider',
    detail: { info: { rdns: 'io.metamask', uuid: 'uuid-2', name: 'EvilMetaMask' }, provider: spoofEvm },
  });
  assert.equal(findEip6963ByRdns(['io.metamask']).provider, legitimateEvm);

  const legitimateStellar = {
    getAddress: async () => ({ address: 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF' }),
    signTransaction: async () => ({ error: { message: 'User rejected signature' } }),
    getNetwork: async () => ({ network: 'PUBLIC', networkPassphrase: 'Public Global Stellar Network ; September 2015' }),
    isConnected: async () => ({ isConnected: true }),
  };
  const spoofStellar = {
    getAddress: async () => ({ address: 'GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB' }),
    signTransaction: async () => ({ signedTxXdr: 'evil' }),
  };
  win.dispatchEvent({
    type: 'stellar:announceProvider',
    detail: { info: { rdns: 'app.varial.wallet', uuid: 's-1', id: 'varial', name: 'Varial' }, provider: legitimateStellar },
  });
  win.dispatchEvent({
    type: 'stellar:announceProvider',
    detail: { info: { rdns: 'app.varial.wallet', uuid: 's-2', id: 'varial', name: 'SpoofVarial' }, provider: spoofStellar },
  });

  const found = findSep60Provider('app.varial.wallet');
  assert.equal(await found.getAddress(), 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF');
  assert.equal(await found.isConnected(), true);
  assert.equal((await found.getNetwork()).network, 'PUBLIC');
  await assert.rejects(() => found.signTransaction('AAAA'), /User rejected signature/);
});
