# `@xlmdomains/auth` — Sign in with `.xlm`

Zero-wallet-bloat, stateless, mobile-first authentication for Stellar `.xlm` domains across both **admin-only consoles** and **public consumer web apps**.

## Install (Self-Hosted Beta)

```bash
npm install https://xlm.domains/pkg/xlmdomains-auth-0.1.0-beta.7.tgz @stellar/stellar-sdk
```

Checksums are published at `https://xlm.domains/pkg/SHA256SUMS.txt`.

## Why Stateless Airlock?

- **0 bytes of Stellar Wallets Kit / WalletConnect SDK** in your storefront or merchant login page.
- **Mobile LOBSTR, Varial, xBull, Albedo, Ledger (`nonBlindTx: true`), and MetaMask Desktop** handled reliably on `https://auth.xlm.domains`.
- **$0 gas, unsubmittable `seq = "0"` `ManageData` challenge** (`xlm-auth:<rpHost>`) bound to a canonical length-prefixed SHA-256 commitment.
- **Direct live Soroban RPC verification** against `CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U` (never cached SEP-0002 federation).
- **Edge-native:** Runs directly in Node 22+, Netlify Functions, Deno Edge Functions, and Cloudflare Workers.

## Supported Modes

| Mode | Who Can Sign In | Typical Use Case |
|---|---|---|
| `owner` | Live owner of `clientDomain` (with optional `pinnedOwner`) | Single-owner Admin & Fulfillment consoles |
| `subdomain` | Holder of `<staff>.merchant.xlm` under active parent `merchant.xlm` | Multi-staff / department RBAC |
| `any_xlm` | Any visitor holding an active `.xlm` domain | Public `.xlm` login & community apps |
| `any_wallet` | Any Stellar `G...` wallet (auto-enriches `.xlm` name if owned) | Zero-friction public onboarding |
| `minXldShares` | Any `.xlm` / Stellar `G...` or CAP-51 `C...` holder meeting an atomic `XLD` threshold | Token-gated perks & member tiers |

Use `fetchMemberPerks({ address, merchantDomain, subdomain, minXldShares })` (`@xlmdomains/auth/server`) for unified `.xlm` + `*.merchant.xlm` + `XLD` tier resolution, and `namespace` / standalone `userId` options in `createPasskeyRegistrationOptions` (`@xlmdomains/auth/passkey`) plus distinct `cookieName`s when hosting admin and member portals on the same domain.

*(Note: `XLD` is a proportional protocol vault receipt token backed by `USTRY`, not a security, bank deposit, stablecoin, or FDIC/SIPC-insured product.)*

## 3-Step Quickstart

### 1. Anchor `auth_origin` On-Chain (Once)

Set `auth_origin` on `merchant.xlm` (e.g. `https://merchant.example/auth/callback`) via `Registry::set_records`, or run the MCP tool `set_auth_origin`. Enable `Production` transfer lock on your domain for admin consoles.

### 2. Server Endpoints (Edge / Netlify / Cloudflare / Node)

```js
import { createEdgeAuthHandlers, createMemoryChallengeStore } from '@xlmdomains/auth/middleware';

const { handleStart, handleVerify } = createEdgeAuthHandlers({
  clientDomain: 'merchant.xlm',
  mode: 'owner', // or 'subdomain', 'any_xlm', 'any_wallet', 'minXldShares'
  expectedOrigin: 'https://merchant.example',
  expectedRedirectUri: 'https://merchant.example/auth/callback',
  pinnedOwner: process.env.ADMIN_STELLAR_ADDRESS, // recommended in owner mode
  store: challengeStore, // atomic store in production (Cloudflare D1 UNIQUE INSERT, SQLite Durable Objects, or Netlify Blobs { onlyIfMatch } — never eventually-consistent Workers KV)
  onVerified: async (auth) => {
    // Key admin or user accounts by immutable `auth.sub` (or `auth.address`)
    // Pair with a local WebAuthn Passkey backup on your own domain!
    return { ok: true, sub: auth.sub, domain: auth.domain };
  },
});
```

### 3. Browser Redirect & Callback (`0 KB` Wallet SDK)

```js
import { startXlmSignIn, handleXlmAuthCallback } from '@xlmdomains/auth/client';

// On login button click:
const { authorizeUrl } = await fetch('/api/auth/xlm/start', { method: 'POST' }).then((r) => r.json());
window.location.assign(authorizeUrl);

// On /auth/callback page load (scrubs #fragment before 3P scripts run):
const session = await handleXlmAuthCallback({ verifyEndpoint: '/api/auth/xlm/verify' });
```

## Local Development (`localhost`)

Production `https://auth.xlm.domains` strictly blocks `http://` and `localhost` origins. Run the bundled local simulator during development:

```bash
npx --no-install xlm-auth dev --port 4173
```
