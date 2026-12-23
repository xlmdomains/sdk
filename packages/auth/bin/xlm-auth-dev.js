#!/usr/bin/env node
/**
 * Local Development Airlock (`npx --no-install xlm-auth dev`).
 * Enables testing Sign in with .xlm locally on `http://localhost:*` or `http://127.0.0.1:*`
 * while production `https://auth.xlm.domains` strictly blocks `http://` and `localhost`.
 */
import http from 'http';
import {
  DEFAULT_RPC_URLS,
  MAINNET_PASSPHRASE,
  REGISTRY_CONTRACT_ID,
  buildManageDataOpName,
  computeCanonicalChallengeDigest,
  matchRedirectUriAgainstAuthOrigin,
  normalizeDomainInput,
} from '../src/shared.js';
import { createSorobanRpcClient, decodeDomainRecordEntry, buildDomainRecordKeyB64 } from '../src/server.js';
import { computeNodeAsync } from '../src/shared.js';

const cmd = process.argv[2] || 'dev';
if (cmd !== 'dev') {
  console.error('Usage: xlm-auth dev [--port 4173]');
  process.exit(1);
}

const portArgIdx = process.argv.indexOf('--port');
const port = portArgIdx !== -1 ? Number(process.argv[portArgIdx + 1]) || 4173 : 4173;

const HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sign in with .xlm — Local Dev Airlock</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0b0e14; color: #f4f4f5; margin: 0; padding: 24px; display: grid; place-items: center; min-height: 100vh; }
    main { max-width: 480px; width: 100%; background: #141923; border: 1px solid #273042; border-radius: 16px; padding: 24px; }
    h1 { font-size: 1.25rem; margin: 0 0 8px; }
    p, label, small { color: #a1a1aa; font-size: 0.9rem; line-height: 1.5; }
    .box { background: #0f141d; border: 1px solid #273042; border-radius: 10px; padding: 12px; margin: 14px 0; font-family: monospace; font-size: 0.82rem; word-break: break-all; }
    input, button { width: 100%; box-sizing: border-box; min-height: 44px; border-radius: 10px; font-size: 0.95rem; margin-top: 8px; }
    input { background: #0b0e14; color: #fff; border: 1px solid #334155; padding: 10px 12px; }
    button { background: #0284c7; color: #fff; border: none; font-weight: 700; cursor: pointer; }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    .err { color: #f87171; }
  </style>
</head>
<body>
  <main>
    <h1>Local Dev Airlock (127.0.0.1:${port})</h1>
    <p>Development-only simulator allowing <code>http://localhost</code> &amp; <code>http://127.0.0.1</code> callbacks. Never run in production.</p>
    <div id="info" class="box">Parsing fragment parameters...</div>
    <label for="secret">Test Stellar Secret Key (S...) — ephemeral dev keypair only</label>
    <input id="secret" type="password" placeholder="S..." autocomplete="off" />
    <label for="subject">Subject .xlm Domain (optional in any_wallet)</label>
    <input id="subject" type="text" placeholder="alice.xlm" />
    <button id="sign-btn" type="button">Sign Dev Challenge &amp; Return</button>
    <p id="err" class="err" role="alert"></p>
  </main>
  <script>
    const hash = window.location.hash.replace(/^#/, '');
    const params = new URLSearchParams(hash || window.location.search);
    const client = params.get('client') || '';
    const mode = params.get('mode') || 'owner';
    const redirectUri = params.get('redirect_uri') || '';
    const nonce = params.get('nonce') || '';
    const state = params.get('state') || '';
    document.getElementById('info').textContent = JSON.stringify({ client, mode, redirectUri, noncePrefix: nonce.slice(0, 12) + '...' }, null, 2);
    if (mode === 'owner' && client) document.getElementById('subject').value = client;
    document.getElementById('sign-btn').addEventListener('click', async () => {
      const errEl = document.getElementById('err');
      errEl.textContent = '';
      try {
        const res = await fetch('/api/dev-sign', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            secret: document.getElementById('secret').value.trim(),
            subjectDomain: document.getElementById('subject').value.trim(),
            client, mode, redirectUri, nonce, state
          })
        });
        const data = await res.json();
        if (!res.ok || !data.ok) throw new Error(data.error || 'Signing failed');
        const ret = new URLSearchParams({
          signed_xdr: data.signedXdr,
          state,
          domain: data.domain,
          address: data.address
        });
        window.location.replace(data.redirectUri + '#' + ret.toString());
      } catch (e) {
        errEl.textContent = e.message;
      }
    });
  </script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  if (req.method === 'GET' && (req.url === '/' || req.url.startsWith('/?'))) {
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'X-Frame-Options': 'DENY',
      'Cache-Control': 'no-store',
    });
    res.end(HTML);
    return;
  }

  if (req.method === 'POST' && req.url === '/api/dev-sign') {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    try {
      const body = JSON.parse(raw || '{}');
      const { Keypair, TransactionBuilder, Account, Operation, Memo } = await import('@stellar/stellar-sdk/base');
      const kp = Keypair.fromSecret(String(body.secret || ''));
      const signerG = kp.publicKey();
      const normClient = normalizeDomainInput(body.client);
      const clientNode = await computeNodeAsync(normClient.fullDomain);
      const rpc = createSorobanRpcClient({ rpcUrls: DEFAULT_RPC_URLS });
      const rpcRes = await rpc.getLedgerEntries([buildDomainRecordKeyB64(clientNode, REGISTRY_CONTRACT_ID)]);
      const record = decodeDomainRecordEntry(rpcRes?.entries?.[0]);
      if (!record) {
        throw new Error(`On-chain record not found for ${normClient.fullDomain}`);
      }
      const match = matchRedirectUriAgainstAuthOrigin(body.redirectUri, record.records?.auth_origin || '', { allowLocalhost: true });
      if (!match.ok) {
        throw new Error(match.reason);
      }

      const issuedAt = Math.floor(Date.now() / 1000) - 5;
      const expiresAt = issuedAt + 300;
      const stateHash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(body.state || '')));
      const stateHashHex = Array.from(new Uint8Array(stateHash), (b) => b.toString(16).padStart(2, '0')).join('');
      const digestHex64 = await computeCanonicalChallengeDigest({
        networkPassphrase: MAINNET_PASSPHRASE,
        mode: body.mode || 'owner',
        clientDomain: normClient.fullDomain,
        expectedOrigin: match.origin,
        expectedRedirectUri: match.normalizedRedirectUri,
        subjectDomain: body.subjectDomain ? normalizeDomainInput(body.subjectDomain).fullDomain : '',
        signerG,
        nonce: body.nonce,
        stateHashHex,
        issuedAt,
        expiresAt,
      });

      const tx = new TransactionBuilder(new Account(signerG, '-1'), {
        fee: '100',
        networkPassphrase: MAINNET_PASSPHRASE,
      })
        .addOperation(Operation.manageData({ name: buildManageDataOpName(match.origin), value: new TextEncoder().encode(digestHex64) }))
        .addMemo(Memo.none())
        .setTimebounds(issuedAt, expiresAt)
        .build();
      tx.sign(kp);

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        signedXdr: tx.toXDR(),
        address: signerG,
        domain: body.subjectDomain ? normalizeDomainInput(body.subjectDomain).fullDomain : '',
        redirectUri: match.normalizedRedirectUri,
      }));
    } catch (err) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: err?.message || String(err) }));
    }
    return;
  }

  res.writeHead(404);
  res.end('Not found');
});

server.listen(port, '127.0.0.1', () => {
  console.log(`Sign in with .xlm Local Dev Airlock listening at http://127.0.0.1:${port}`);
});
