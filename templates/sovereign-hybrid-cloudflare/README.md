# Sovereign Hybrid Template (v1.0.7) — ICP Yield Asset Canister + Cloudflare Workers

Deploy your public static storefront permanently onto a **non-custodial Internet Computer (ICP) Certified Asset Canister** backed by [`xlm.domains/host`](https://xlm.domains/host) XLD Treasury Yield, while keeping private Web2 secrets (`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `CHECKOUT_SESSION_SECRET`, `ADMIN_SESSION_SECRET`), D1 relational state, WebAuthn Passkeys, `x402 v2` machine commerce, and your edge-gated `/admin` portal on **Cloudflare Workers**.

## What Is New in v1.0.7

- **`x402 v2` Agent & API Commerce (`GET /.well-known/x402.json` + `POST /api/x402/order`)**: Zero-PII HTTP `402 PAYMENT-REQUIRED` challenge & `PAYMENT-SIGNATURE` settlement flow via `handleX402Protected` + `fetchWithX402`, backed by D1 atomic nullifiers.
- **Unified Multichain Auth & Checkout (`@xlmdomains/auth@0.1.0-beta.7` + `@xlmdomains/checkout@0.1.0-beta.14`)**: Dual-event SEP-0060 browser discovery (`stellar:*` + `sep0060:*`), `any_wallet` SIWE/SIWS multichain verification, atomic Stellar **Pay with Any Token** (`pathPaymentStrictReceive`), and official self-hosted wallet/token brand icons on `auth.xlm.domains` and `pay.xlm.domains`.
- **Post-Login Passkey Enrollment (`@xlmdomains/auth/passkey` + D1 `admin_passkeys`)**: Authenticate at `/admin` via **Sign in with `.xlm`**, then bind Face ID / Touch ID / hardware Passkeys directly inside `/admin` (automatically revoked on-chain via `verifyOnChainDomainOwner` if the `.xlm` NFT transfers or locks). Enforces a 15-minute idle timeout and 2-hour hard cap.
- **Zero-PII Crypto Checkout (`@xlmdomains/checkout/middleware`)**: Server-derived SKU pricing and Zero-PII itemized order summaries via `POST /api/checkout/crypto/session` + `POST /api/checkout/crypto/verify`.
- **Automated 2-Minute Cron Reconciliation (`@xlmdomains/checkout/reconciler`)**: Handles async Bitcoin / cross-network `PENDING_SETTLEMENT` intents in `scheduled()` even if the shopper closes their mobile browser tab before returning to `/checkout/callback`.
- **Single-Run D1 Migration (`worker/migrations/0001_sovereign_merchant.sql`)**: Provisions `processed_events`, `auth_challenges`, `admin_passkeys`, `checkout_nullifiers`, `orders`, and `pending_crypto_orders`.

---

## Architecture Options

### Architecture B (Recommended for Unified Storefronts): Same-Origin Cloudflare Reverse Proxy
- **How it works**: Cloudflare DNS points your custom `.com` domain (`@` and `www`) with **Orange Cloud (Proxied)** enabled to this Worker (`worker/src/index.js`).
- **Routing**:
  - `GET / HEAD` public paths → Reverse-proxied directly from `https://<ASSET_CANISTER_ID>.icp0.io` (with `Host` header rewritten cleanly and upstream `Set-Cookie` stripped).
  - `/api/*` → Handled on-edge by Cloudflare Workers (`.xlm` Auth, WebAuthn Passkeys, Crypto Checkout verification, Stripe Checkout, webhooks).
  - `/admin`, `/console`, `/ops*` (plus `PROTECTED_PATH_PREFIXES`) → Edge-gated using `__Host-merchant_admin` (`HttpOnly; Secure; SameSite=Strict` HMAC-SHA256 cookie with 15m idle / 2h hard cap) verified via `@xlmdomains/auth/middleware` and `@xlmdomains/auth/passkey`.

### Architecture A: Native ICP Custom Domain SSL + Separate `api.` Worker
- Point apex / `www` DNS directly at ICP boundary nodes (`icp1.io` / `icp2.io`) with **Cloudflare Grey Cloud (DNS Only)** strictly enforced, upload `/.well-known/ic-domains` via `xlm.domains/host`, and deploy this Worker at `https://api.yourstore.com` with `ARCH_MODE = "arch-a"`.

---

## Quick Start

### 1. Provision Your Sovereign Canister
Open [https://xlm.domains/host](https://xlm.domains/host), mint your Asset Canister for your `.xlm` domain, configure `auth_origin` (`https://yourstore.com/admin/callback`) and `pay_origin` (`https://yourstore.com/checkout/callback`), and record your `ASSET_CANISTER_ID`.

### 2. Install Worker Packages & Initialize Cloudflare D1
```bash
cd worker
npm install
# Or install directly from self-hosted tarballs on xlm.domains/pkg/:
# npm install https://xlm.domains/pkg/xlmdomains-auth-0.1.0-beta.7.tgz https://xlm.domains/pkg/xlmdomains-checkout-0.1.0-beta.14.tgz

wrangler d1 create merchant-store-db
wrangler d1 execute merchant-store-db --remote --file=./migrations/0001_sovereign_merchant.sql
```

### 3. Configure Worker Secrets & Deploy
```bash
wrangler secret put ADMIN_SESSION_SECRET
wrangler secret put CHECKOUT_SESSION_SECRET
wrangler secret put STRIPE_SECRET_KEY
wrangler secret put STRIPE_WEBHOOK_SECRET
wrangler secret put ALLOWED_ORIGINS # optional comma-separated origins for Arch A
```

Update `worker/wrangler.toml` with your `ASSET_CANISTER_ID`, `MERCHANT_XLM_DOMAIN`, `MERCHANT_ORIGIN`, `PASSKEY_RP_ID`, and `database_id`, then deploy:
```bash
npm run check
wrangler deploy
```

---

## License & Disclaimer

Provided under the Apache License, Version 2.0 (see `LICENSE`, `NOTICE`, `TRADEMARK.md`, and `DISCLAIMER.md`), **AS IS**, without warranty of any kind. Merchants are solely responsible for securing their Cloudflare Worker secrets (`wrangler secret put`), validating webhook signatures, complying with applicable commerce/privacy laws (GDPR/CCPA), and maintaining canister cycle reserves.
