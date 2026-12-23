#!/usr/bin/env node
/**
 * Local Development Airlock (`npx --no-install xlm-pay dev`).
 * Enables testing Pay with .xlm locally on `http://localhost:*` or `http://127.0.0.1:*`
 * while production `https://pay.xlm.domains` strictly blocks `http://` and `localhost`.
 */
import http from 'node:http';
import { formatOrderMemo, parseAmountToStroops, SETTLEMENT_ASSETS } from '../src/shared.js';

const cmd = process.argv[2] || 'dev';
if (cmd !== 'dev') {
  console.error('Usage: xlm-pay dev [--port 4175]');
  process.exit(1);
}

const portIdx = process.argv.indexOf('--port');
const port = portIdx !== -1 ? Number(process.argv[portIdx + 1]) || 4175 : 4175;

const HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Pay with .xlm — Local Dev Airlock</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0b0e14; color: #f4f4f5; margin: 0; padding: 24px; display: grid; place-items: center; min-height: 100vh; }
    main { max-width: 500px; width: 100%; background: #141923; border: 1px solid #273042; border-radius: 16px; padding: 24px; }
    h1 { font-size: 1.25rem; margin: 0 0 8px; }
    p, small { color: #a1a1aa; font-size: 0.9rem; line-height: 1.5; }
    .box { background: #0f141d; border: 1px solid #273042; border-radius: 10px; padding: 12px; margin: 14px 0; font-family: monospace; font-size: 0.82rem; word-break: break-all; }
    input, button { width: 100%; box-sizing: border-box; min-height: 44px; border-radius: 10px; font-size: 0.95rem; margin-top: 8px; }
    input { background: #0b0e14; color: #fff; border: 1px solid #334155; padding: 10px 12px; }
    button { background: #10b981; color: #04101a; border: none; font-weight: 800; cursor: pointer; }
  </style>
</head>
<body>
  <main>
    <h1>Pay with .xlm — Local Dev Airlock</h1>
    <p>Localhost test simulator for merchant checkout integrations (<code>http://localhost:${port}</code>).</p>
    <div id="info" class="box">Reading URL fragment...</div>
    <label for="txHash">Simulated Mainnet / Testnet Tx Hash (64 hex chars)</label>
    <input id="txHash" value="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" />
    <button id="approveBtn">Simulate Paid Redirect (#fragment)</button>
    <button id="cancelBtn" style="background:#334155;color:#fff;">Simulate Cancel</button>
  </main>
  <script>
    const params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    const infoEl = document.getElementById('info');
    infoEl.textContent = JSON.stringify(Object.fromEntries(params.entries()), null, 2);
    const redirectUri = params.get('redirect_uri') || '';
    const state = params.get('state') || '';
    const orderId = params.get('order_id') || '';
    document.getElementById('approveBtn').onclick = () => {
      if (!redirectUri) return alert('Missing redirect_uri in fragment');
      const txHash = document.getElementById('txHash').value.trim();
      const out = new URLSearchParams({ tx_hash: txHash, state, order_id: orderId, rail: 'stellar_direct' });
      window.location.assign(redirectUri + '#' + out.toString());
    };
    document.getElementById('cancelBtn').onclick = () => {
      if (!redirectUri) return alert('Missing redirect_uri in fragment');
      const out = new URLSearchParams({ error: 'Cancelled', error_code: 'PAYMENT_CANCELLED', state, order_id: orderId });
      window.location.assign(redirectUri + '#' + out.toString());
    };
  </script>
</body>
</html>`;

const server = http.createServer((req, res) => {
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      ok: true,
      assets: Object.keys(SETTLEMENT_ASSETS),
      memoSample: formatOrderMemo('dev-order-1'),
      stroopsSample: parseAmountToStroops('1.0', 7).toString(),
    }));
    return;
  }
  res.writeHead(200, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(HTML);
});

server.listen(port, '127.0.0.1', () => {
  console.log(`XLM Pay Local Dev Airlock listening on http://127.0.0.1:${port}`);
});
