# `@xlmdomains/checkout`

Stateless, non-custodial Pay with `.xlm` browser client, Soroban-RPC CAP-0067 / SODAX server settlement verifier, HTTP `x402` v2 middleware, and localhost Airlock CLI for `https://pay.xlm.domains`.

## Design & Security Boundaries

1. **Zero-PII Architecture**: Never send shipping addresses, emails, phone numbers, or customer PII to `pay.xlm.domains`. Keep customer fulfillment data strictly on your own storefront/backend and pass only opaque `orderId`, `amount`, and `asset`.
2. **Top-Level Redirect Only (No `<iframe allow="payment">`)**: `startXlmCheckout` uses `window.location.assign` (`frame-ancestors 'none'`) so mobile wallet app switching, WebAuthn Smart Vault handoffs (`/vault-pay`), and amount integrity cannot be clickjacked.
3. **Soroban-RPC-First CAP-0067 Verifier**:
   - Flattens 2D `events.contractEventsXdr` (`string[][]`), unwraps `FeeBumpTransaction`, enforces canonical Circle `USDC`, `XLM`, `EURC`, or `XLD` SAC contract IDs, and computes **net `BigInt` received by the merchant** (blocking atomic send-then-clawback attacks).
   - Consumes atomic single-use `tx:<hash>` and `intent:<intentHash>` replay nullifiers and resolves verified `payerXlmDomain` via `ReverseRecord`.
   - Keeps SODAX destinations strictly un-muxed `G...` (never passing CAP-0027 `M...` or CAP-0084 `W...` into `@sodax/sdk`) and correlates SODAX relay packets via Sonic Hub `chainId = '146'`.
   - Supports **single-domain dual-rail settlement** via optional `records.pay_vault_address` (`C...` only) alongside classic `pay_address` / `owner` (`G...`): direct Stellar `CAP-0084` `W...` SAC transfers verify strictly by per-`to_muxed_id` `CAP-0067` net `BigInt` amounts, while SODAX cross-network checkouts and `SEP-0007` QR resolve strictly to the un-muxed `G...` address (without requiring a second `.xlm` domain). Note: Protocol 30 outer L1 fee-payer envelopes remain Ed25519; `mux204` contracts are unaudited prototypes.

## Quick Start

```bash
npm install https://xlm.domains/pkg/xlmdomains-checkout-0.1.0-beta.14.tgz @stellar/stellar-sdk
```

### Browser Redirect & Fragment Scrub
```js
import { buildXlmCheckoutUrl, startXlmCheckout, handleXlmCheckoutCallback } from '@xlmdomains/checkout/client';

// 1. Redirect shopper top-level to https://pay.xlm.domains
startXlmCheckout({
  merchantDomain: 'yourstore.xlm',
  orderId: 'ord-1042',
  amount: '24.50',
  asset: 'USDC',
  redirectUri: 'https://yourstore.com/checkout/callback',
  state: crypto.randomUUID().replace(/-/g, ''),
});

// 2. On callback page: scrub URL fragment & verify server-side
const settled = await handleXlmCheckoutCallback({ verifyEndpoint: '/api/checkout/verify' });
```

### Edge / Node Server Verification
`createEdgeCheckoutHandlers` binds each checkout session in an `HttpOnly; Secure; SameSite=Lax` `__Host-xlm_pay` cookie, enforces `Origin` / `Sec-Fetch-Site` / `X-XLM-Pay-Client` CSRF headers, derives authoritative amounts from the signed session or `resolveOrder`, and recommends **Cloudflare D1 (`UNIQUE` atomic `INSERT`)** or **SQLite Durable Objects** (avoid Workers KV for atomic nullifiers):

```js
import { createEdgeCheckoutHandlers, createMemoryNullifierStore } from '@xlmdomains/checkout/middleware';

const handlers = createEdgeCheckoutHandlers({
  merchantDomain: 'yourstore.xlm',
  redirectUri: 'https://yourstore.com/checkout/callback',
  sessionSecret: process.env.CHECKOUT_SESSION_SECRET,
  resolveOrder: async (orderId) => loadOrderFromD1(orderId),
  nullifierStore: createMemoryNullifierStore(), // Pass D1 / DO store in prod
});
```

### Multi-Chain `x402 v2` + `@stellar/mpp`, Discovery & Canister Telemetry
- `@xlmdomains/checkout/discovery`: auto-serves Zero-PII `/.well-known/x402.json` (with optional `capabilities` & `loyaltyTiers`), `/llms.txt`, and optional stateless read-only `/mcp` (`list_catalog`, `quote_shipping`, `create_order_challenge` with Zero-PII `promoCode`, `referralCode`, and `agentDomain` inputs), keeping buyer shipping PII strictly on your own Worker/backend and establishing the merchant as sole seller of record.
- `resolveAgentDomainPayers` + `handleX402Protected({ resolveChallenge, expectedPayers })`: cryptographically binds `.xlm` agent loyalty discounts and promo metadata to verified Stellar `G...`/`C...` payers in signed x402 challenges.
- `@xlmdomains/checkout/telemetry`: `getCanisterHealth({ target, canisterId, useBlackhole })` combines public IC Dashboard API v3, Soroban-direct Vault V4 yield-backing telemetry, deterministic CMC deposit account derivation, and opt-in IC Blackhole (`e3mmv-5qaaa-aaaah-aadma-cai`) status queries — zero controller private keys in Edge Workers.
- `openXlmRefuelSheet({ target, mode, fiat })`: opens `https://xlm.domains/host` as a centered desktop popup sheet for one-click cycle top-ups or Vault V4 endowments.

### Optional Merchant-BYOG Fee-Bump (`sponsorMerchantFeeBump`)
`sponsorMerchantFeeBump` enforces single-op settlement, `op.source === innerTx.source`, strict preconditions, Ed25519 signature verification, signed Soroban `op.auth` for non-source payers, and a hard total-fee cap (`maxOuterFeeStroops` including Soroban `resourceFee` + `maxResourceFeeHeadroomStroops`). Operational warning: always run it with a dedicated low-balance gas-only `feePayer` keypair (never a merchant treasury/owner key), rate-limit caller access, and submit the signed `feeBumpXdr` server-side immediately.

### Local Dev Airlock
```bash
npx --no-install xlm-pay dev --port 4175
```

## Legal & Risk Disclosures

- **Non-Custodial Interface:** `@xlmdomains/checkout` and `https://pay.xlm.domains` are non-custodial client-side software interfaces and verification libraries. XLM Domains never holds merchant funds, buyer credentials, or customer shipping PII.
- **Vault Receipt Nature of `XLD`:** When shoppers opt into `Vault V4` (`XLD`) settlement on `/vault-pay`, `XLD` is minted as a proportional vault receipt token backed by `USTRY`—not a security, bank deposit, stablecoin, or FDIC/SIPC-insured product. Variable reserve rates are non-guaranteed estimates, and protocol policy actions on `.xlm` domain NFTs never seize, freeze, or impair `XLD` held independently in a user's wallet.
- **Cross-Network Solver Finality:** Cross-network execution and native Bitcoin `USER` settlements are routed through independent decentralized solvers (`XLM Domains x SODAX`); users must review quote parameters and may cancel stalled or expired intents from the **Recover / Cancel Intent** tab on `pay.xlm.domains`.
