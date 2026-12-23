# @xlmdomains/card-adapter

Open-source, client-side **Bring-Your-Own-Key (BYOK)** adapter bridging autonomous AI agents with legacy Web2 card checkout forms while enforcing strict PCI & secret hygiene:

- **Zero PAN/CVV or Issuer Keys in LLM Context**: All cardholder PAN/CVV numbers live exclusively in host RAM (`Buffer`) behind an opaque `cardHandleId` (`card_hdl_...`) and are wiped via `Buffer.fill(0)` immediately after injection, expiry, or revocation.
- **Recursive Output Scrubber**: `scrubCardData()` strips Luhn-valid 13–19 digit PANs, CVV/CVC values, issuer API keys (`sk_*`, `rk_*`, `whsec_*`), and Stellar `S...` seeds from logs and errors.
- **AP2 Purchase Mandates & Shadow Spend Ledger**: RFC 8785 deterministic JSON Canonicalization (`canonicalizeJcs`) signed with Ed25519 keys, single-use `mandateId` nullifiers, and rolling 24-hour `ShadowFiatSpendLedger` caps.
- **Host-Only Playwright PCI Iframe Injector**: Verifies frame origins strictly against an explicit PCI iframe allowlist (Stripe Elements, Adyen, Braintree, Shopify) before typing card fields — blocking arbitrary top-frame scripts.
- **Modular BYOK Issuer Plugins**: Built-in adapters for Stripe Issuing, Privacy.com, Lithic, Rain, and Wirex/Navoka using the developer's own third-party issuer credentials.

## Non-Custodial Notice

XLM Domains is open-source protocol software only — not a card issuer, BIN sponsor, program manager, bank, money transmitter, or PCI-DSS payment processor. All cardholder accounts, KYC/KYB compliance, funding, limits, and Regulation E/Z dispute handling remain strictly between the developer/end-user and their chosen third-party card issuer.

## Quick Start

```js
import { ByokCardBridge, StripeIssuingPlugin } from '@xlmdomains/card-adapter';

const bridge = new ByokCardBridge({
  plugin: new StripeIssuingPlugin({
    apiKey: process.env.STRIPE_ISSUING_KEY,
    cardholderId: 'ich_example',
  }),
  dailyCapCents: 25_000,
});

// Mandate signed by the user's Ed25519 master key
const issued = await bridge.issueScopedHandle({
  mandate,
  publicKeyPem,
  amountCents: 1999,
  merchantName: 'yourstore.xlm',
  merchantOrigin: 'https://checkout.shopifycs.com',
});

// Agent sees only `{ cardHandleId, last4, expMonth, expYear }` — never PAN/CVV
```
