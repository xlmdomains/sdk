# @xlmdomains/sdk

The official SDK for interacting with the XLM Domains ecosystem on Stellar.

## Overview

`@xlmdomains/sdk` provides programmatic access to registering, managing, and trading decentralized domain identities on the Stellar network. It provides direct helper functions to encode XDR payloads for our Smart Contracts (Soroban) so that partners, autonomous solvers, and AI agents can seamlessly interact with the platform.

### For AI Agents & Cross-Network Execution (e.g. SODAX Integrations)
This SDK is explicitly designed to be consumable by AI agents and independent solvers on the SODAX network. We use the **Atomic Revert** security model. This means cross-network execution routes can safely invoke our routers (like the `CrossChainActionRouter`) without escrowing funds.

If any sub-condition (like slippage, expiration, or authorization) fails during the domain registration, the entire transaction atomically reverts on-chain. This keeps your users' funds secure.

## Quickstart: Wallet Integration in 60 Seconds (SEP-0002)

For wallet developers (Scopuly, LOBSTR, xBull, etc.) adding `.xlm` recipient support to your send/transfer screens: **no SDK or external library is required**. 

XLM Domains operates a high-speed, 100% on-chain federation resolver on the Internet Computer (ICP) declared in `https://xlm.domains/.well-known/stellar.toml`. You can resolve any `.xlm` handle directly in 5 lines of code:

```javascript
/**
 * Hardened SEP-0002 resolver for Stellar Wallets
 * @param {string} rawInput - e.g. "scopuly.xlm" or "scopuly*xlm.domains"
 * @returns {Promise<{ address: string, isContract: boolean, memoType?: string, memo?: string }>}
 */
async function resolveXlmRecipient(rawInput) {
  if (!rawInput || typeof rawInput !== 'string') {
    throw new Error('Recipient address is required');
  }

  // 1. Strict normalization & input sanitization
  const clean = rawInput.trim().toLowerCase();
  const handle = clean.replace(/\.xlm$/i, '').replace(/\*xlm\.domains$/i, '');
  
  // Enforce valid RFC 1035 characters (alphanumeric and hyphens, 1-63 chars)
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(handle)) {
    throw new Error('Invalid .xlm domain format');
  }

  // 2. Query certified on-chain federation endpoint (sub-second response)
  const fedAddress = `${handle}*xlm.domains`;
  const url = `https://api.xlm.domains/federation?type=name&q=${encodeURIComponent(fedAddress)}`;
  
  const res = await fetch(url, {
    headers: { 'Accept': 'application/json' },
    cache: 'no-store' // Strict RFC 9111 proxy bypass
  });

  if (!res.ok) {
    if (res.status === 404) {
      const err = await res.json().catch(() => ({}));
      const msg = (err.error || '').toLowerCase();
      if (msg.includes('expired')) {
        throw new Error(`Domain '${handle}.xlm' is expired (past 30-day grace period)`);
      }
      throw new Error(`Domain '${handle}.xlm' not found`);
    }
    throw new Error(`Federation lookup failed (HTTP ${res.status})`);
  }

  const data = await res.json();
  const address = data?.account_id;

  // 3. Assert valid Stellar address format (G... classic account or C... Soroban contract)
  const isAccount = address && typeof address === 'string' && address.startsWith('G') && address.length === 56;
  const isContract = address && typeof address === 'string' && address.startsWith('C') && address.length === 56;

  if (!isAccount && !isContract) {
    throw new Error('Malformed federation response: invalid Stellar address');
  }

  return {
    address,
    isContract,
    memoType: data.memo_type,
    memo: data.memo
  };
}
```

> **Security Rule (Anti-Phishing Dual Display):**  
> To protect users against visual homoglyph attacks (e.g. Cyrillic `а` vs Latin `a`), your transaction approval sheet **must always display the resolved address alongside the domain** (e.g. `scopuly.xlm (GAMEV...TQZQ)`). Never hide the cryptographic public key.

> **⚠️ Critical Soroban Send Flow Branching:**  
> Classic Stellar `Operation.payment` fails when recipient is a Soroban contract (`C...`). If `isContract` is true, route the payment via Soroban SAC `transfer` (`invokeHostFunction`) or alert the user.

---

### Using Built-in `resolveFederation`

The SDK provides a lightweight helper that implements full RFC-1035 validation, reverse lookups, and error differentiation out of the box:

```javascript
import { resolveFederation } from '@xlmdomains/sdk';

// Forward lookup
const res = await resolveFederation('scopuly.xlm');
if (res.ok) {
  console.log('Address:', res.address);       // "GAMEVCFWHK5GKXLFIZ5D7CY46ILZQJM4LUU6YDXNSUDJYOUVRSFGTQZQ"
  console.log('Is Contract:', res.isContract); // false
} else if (res.status === 'expired') {
  console.log('Domain expired past 30-day grace period');
} else if (res.status === 'not_found') {
  console.log('Domain does not exist on-chain');
}

// Reverse lookup
const reverse = await resolveFederation('GAMEVCFWHK5GKXLFIZ5D7CY46ILZQJM4LUU6YDXNSUDJYOUVRSFGTQZQ');
console.log('Domain:', reverse.stellarAddress); // "scopuly*xlm.domains"

// Parsing Memos for StellarSdk Transactions
import { formatFederationMemo } from '@xlmdomains/sdk';

// Automatically handles standard Base64 decoding for 'hash' memos and prevents string ID overflow
const stellarMemo = formatFederationMemo(res.memoType, res.memo);
```

#### Authoritative Payment Destination Rule (`account_id` vs. `record.owner`)

In all SEP-0002 federation responses (`https://api.xlm.domains/federation`), **`account_id` is ALWAYS the authoritative payment destination.** 

* **Domain Owner (`record.owner`):** The administrative account (`G...`) that owns and controls the domain.
* **Custom Payment Destination (`record.records`):** Owners can configure decoupled payment destinations (such as `stellar:address` or `payment_address`) and default memos.
* **Precedence:** The federation server checks for configured payment targets first and only falls back to `record.owner` if none are set. Wallets should always transfer funds to `account_id`.

#### Static Mock Fixtures for Unit & Integration Testing

| Fixture Name | Federation Query Parameter | HTTP Status | Response Payload |
| :--- | :--- | :--- | :--- |
| **Standard Mock Account** | `q=mock-user*xlm.domains` | `200 OK` | `{"stellar_address":"mock-user*xlm.domains","account_id":"GB3GZ6OTCNDRBC2QC5QETRWSANT7H6TI67UMDVKQR4XGNEV27PNBJRY5"}` |
| **Custodial / Exchange** | `q=mock-exchange*xlm.domains` | `200 OK` | `{"stellar_address":"mock-exchange*xlm.domains","account_id":"GBQCY56MEPTQZXENOMRQIV7MEXDJFF2PRBJBM22ZLHFYQUUTDODUEAAQ","memo_type":"id","memo":"9876543210123"}` |
| **Staking / Bridge** | `q=mock-bridge*xlm.domains` | `200 OK` | `{"stellar_address":"mock-bridge*xlm.domains","account_id":"GAJMWLSJXUDX37F3FQXU7QPTPUJJ4MGLZ6SDKOCSTGDU3BIX5RTIQXMY","memo_type":"hash","memo":"47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}` |
| **Decoupled Payment Target** | `q=mock-merchant*xlm.domains` | `200 OK` | `{"stellar_address":"mock-merchant*xlm.domains","account_id":"GBXU6J2AMF6M2X4ERFSIDTQWPRSATKSZSVDAM7VUSQZBCQ43ZI4PGTBH"}` |
| **Subdomain** | `q=pay.scopuly*xlm.domains` | `200 OK` | `{"stellar_address":"pay.scopuly*xlm.domains","account_id":"GAMEVCFWHK5GKXLFIZ5D7CY46ILZQJM4LUU6YDXNSUDJYOUVRSFGTQZQ"}` |
| **Smart Contract** | `q=vault*xlm.domains` | `200 OK` | `{"stellar_address":"vault*xlm.domains","account_id":"CBMUXOGMG724UVTP54JGR447IDGA47NSRASBXQIWSEFEYB45YC4BIRIT"}` |
| **30-Day Grace Period** | `q=mock-grace*xlm.domains` | `200 OK` | `{"stellar_address":"mock-grace*xlm.domains","account_id":"GCAGQDIKB5XY3OWFL3ZBUF7AMVSNNM4IXT2D6RXW6F6QNKUEQWYZLC7T"}` |
| **Expired Domain** | `q=mock-expired*xlm.domains` | `404 Not Found` | `{"error":"Domain has expired.","detail":"Domain 'mock-expired' is expired past the 30-day grace period."}` |
| **Unregistered Domain** | `q=nonexistent-check*xlm.domains` | `404 Not Found` | `{"error":"Domain not found.","detail":"Domain 'nonexistent-check' is not registered on-chain."}` |

#### Operational Recommendations
* **Rate Limits:** No fixed per-key quota on standard public federation queries (subject to automated abuse protection; no uptime SLA).
* **Client Timeout:** 5000ms (5 seconds).
* **Negative Caching:** Cache HTTP 404 responses for 60 seconds to protect against real-time typing sweeps.
* **Retry Strategy:** Retry 1-2 times with exponential backoff on HTTP 502/503 only. Never retry HTTP 400 or 404.

#### Authoritative HTTP Status & Error Matrix

| HTTP Status | Condition | Example Response Body | Client Handling |
| :--- | :--- | :--- | :--- |
| **`200 OK`** | Active domain (or within 30-day grace period) | `{"stellar_address":"...","account_id":"..."}` | Proceed to send / dual-display |
| **`400 Bad Request`** | Missing parameters or unsupported type | `{"error":"Missing query parameter 'q' or 'type'"}` | Report malformed request. Do not retry. |
| **`404 Not Found`** | Domain unregistered | `{"error":"Domain 'alice' not found.","detail":"Domain 'alice' not found."}` | Inform user domain does not exist. Negative cache 60s. |
| **`404 Not Found`** | Domain expired past 30-day grace | `{"error":"Domain 'alice' is expired.","detail":"Domain 'alice' is expired."}` | Inform user domain has expired. Negative cache 60s. |
| **`502 / 503`** | Upstream Soroban RPC network timeout | `{"error":"RPC timeout.","detail":"RPC timeout."}` | Display temporary network retry prompt. Exponential backoff. |

---

## Sovereign Integration Options (Zero Centralized Registries)

In accordance with our decentralized ethos, XLM Domains does not require centralized public package registries. Choose the pattern that best fits your environment:

### Option A: Certified On-Chain ESM Import (Browser / Deno / Modern JS)
Import the pre-bundled, cryptographically certified SDK directly from our decentralized ICP asset canister:
```javascript
import { XLMDomainsClient, resolveFederation } from 'https://xlm.domains/sdk.js';

const client = new XLMDomainsClient({
  registryId: 'CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U'
});
```

### Option B: Direct Soroban Smart Contract Simulation (Pure Web3)
Query the Soroban smart contract directly using `@stellar/stellar-sdk` without any intermediate API:
```javascript
import * as StellarSdk from '@stellar/stellar-sdk';

const REGISTRY_ID = 'CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U';
const server = new StellarSdk.rpc.Server('https://mainnet.sorobanrpc.com');
const contract = new StellarSdk.Contract(REGISTRY_ID);

const tx = new StellarSdk.TransactionBuilder(
  new StellarSdk.Account('GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF', '0'),
  { fee: '100', networkPassphrase: StellarSdk.Networks.PUBLIC }
)
  .addOperation(contract.call(
    'resolve',
    StellarSdk.nativeToScVal('scopuly', { type: 'string' }),
    StellarSdk.nativeToScVal('xlm', { type: 'string' })
  ))
  .setTimeout(30)
  .build();

const sim = await server.simulateTransaction(tx);
const record = StellarSdk.scValToNative(sim.result.retval);

// Authoritative payment address precedence:
// 1. Check custom payment target in record.records (e.g. 'stellar:address' or 'payment_address')
// 2. Fall back to domain registrant owner (record.owner)
const paymentAddress = record?.records?.['stellar:address'] || record?.records?.['payment_address'] || record?.owner;
console.log(`Payment Destination: ${paymentAddress}`);
console.log(`Domain Admin Owner: ${record?.owner}`);
```

## Partner Integrations / Hooks

Partners providing cross-network execution or liquidity (e.g., independent solvers on the SODAX network) can route actions directly into XLM Domains via our hooks. 

### Building an Intent Payload

Instead of manually constructing Soroban XDR bytes, use our helper functions:

```javascript
import { hooks } from '@xlmdomains/sdk';

// Construct the exact Soroban contract call needed by our CrossChainActionRouter
const intentPayload = hooks.buildRegisterDomainIntent({
  domain: 'sodax',
  tld: 'xlm',
  durationYears: 1,
  swapsChainToUsdc: [ /* SwapStep objects */ ],
  swapsChainToUstry: [ /* SwapStep objects */ ],
  minUstryOut: 50000000n, // 5 USTRY
  recipient: 'G...useraddress...'
});
```

This returns a fully constructed Soroban operation that your solver can wrap into a Stellar transaction, sign, and submit.

## Domain Resolution & Decentralized Web Gateway

XLM Domains maps domain records on Stellar/Soroban directly to decentralized web canisters on the Internet Computer (ICP).

```javascript
import { XLMDomainsClient } from '@xlmdomains/sdk';

const client = new XLMDomainsClient({
  registryId: 'CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U'
});

// Resolve domain records (canister ID, avatar endpoint, owner)
const records = await client.resolveDomain('john', 'xlm');

// Multichain Domain Resolution (Base, Sonic, Hedera, Solana, ICP, Bitcoin)
// Supports CAIP-2 identifiers (e.g. '0x2105.base', '0x127.hedera', '0xa4b1.arbitrum')
const multiRes = await client.resolveDomainMultichain('alice', '0x2105.base');
// => {
//      owner: "GB3GZ6...",
//      domain: "alice.xlm",
//      resolvedAddresses: {
//        stellar: "GB3GZ6...",
//        base: "0x71C...89A",
//        "0x2105.base": "0x71C...89A",
//        sonic: "0x71C...89A",
//        ...
//      },
//      activeTargetAddress: "0x71C...89A"
//    }

// Compute canonical decentralized gateway URL
const websiteUrl = client.getGatewayUrl('john'); 
// => "https://john.xlm.domains"

// Compute raw boundary node URL for direct multi-chunk streaming
const rawUrl = client.getCanisterRawUrl('<target-asset-canister-id>', '/icon.png');
// => "https://<target-asset-canister-id>.raw.icp0.io/icon.png"

// ── Reverse Resolution (Bidirectional Forward Confirmed) ──
// Prevents profile hijacking by cryptographically verifying on-chain that:
// 1. Address maps to primary domain node in registry.
// 2. Domain owner equals queried address and is within 30-day grace period.
// 3. Forward resolution of the domain confirms the same owner address.
const primary = await client.reverseResolve('GB3GZ6OTCNDRBC2QC5QETRWSANT7H6TI67UMDVKQR4XGNEV27PNBJRY5');
if (primary) {
  console.log(`Primary Domain: ${primary.domain}`); // 'alice.xlm'
  console.log(`Owner: ${primary.owner}`);
  console.log(`Expires At: ${new Date(primary.expiresAt * 1000).toISOString()}`);
}

// ── Set Primary Domain Transaction ──
// Build transaction to set a domain as the user's primary reverse record:
const setPrimaryTx = await client.buildSetPrimaryDomainTx({
  account, // StellarSdk.Account
  domain: 'alice',
  tld: 'xlm'
});
```

### Wallet UI Security & Anti-Spoofing Guidelines

For wallet developers (Varial (formerly Freighter), LOBSTR, Scopuly, multi-chain wallets) and dApps integrating XLM Domains:

1. **Dual Display (Anti-Phishing Standard)**:
   - Wallets displaying resolved domain identities **MUST ALWAYS** display the underlying Stellar `G...` address alongside the human-readable handle (e.g., `alice.xlm (GB3G...RY5)`).
   - Never completely replace or hide the cryptographic public key on transaction approval or send sheets. This prevents homoglyph attacks (e.g. Cyrillic `а` vs Latin `a`).

2. **Mandatory Bidirectional Forward Verification**:
   - Never trust a reverse resolution result (`address -> domain`) without confirming forward resolution (`domain -> address`). An attacker who acquires an expired domain or manipulates secondary records must not be permitted to hijack a user's transaction profile.
   - `client.reverseResolve(address)` performs this bidirectional check automatically.

3. **Zero Caching / RFC 9111 HTTP Directives**:
   - SEP-0002 federation and profile endpoints return `Cache-Control: no-cache, no-store, must-revalidate, max-age=0` and `Pragma: no-cache`.
   - Wallets and resolvers must not cache reverse profile records indefinitely. In-flight deduplication must be limited to ≤ 2 seconds.

4. **30-Day Grace Period Protection**:
   - After domain expiry, an owner enters a 30-day grace period (`expires_at + 2,592,000s`).
   - Domain resolution remains valid during the grace period to avoid breaking active payment endpoints, but third-party re-registration is locked until the grace period completes.

### Gateway Asset Architecture & Multi-Chunk Streaming
1. **Direct Candid Proxying**: The decentralized HTTP Gateway Canister proxies HTTP requests directly to target asset canisters using Candid `get` queries.
2. **Safe Multi-Chunk Streaming (>1.9MB)**: Certified asset canisters cap individual query chunks to **1,900,000 bytes (1.9MB)**. When `total_length > content.len()`, the Gateway automatically returns an `HTTP 302 Found` redirect to the boundary node (`https://{canister_id}.raw.icp0.io{path}`), avoiding ICP's 2MB inter-canister transmission trap and streaming the complete file.
3. **HTML Edge Cache Sanitization**: When serving HTML, the Gateway rewrites static asset paths with versioned query strings (e.g. `/icon.png?v=c2`) and sets `Cache-Control: no-cache, no-store, must-revalidate` to prevent edge CDNs (Cloudflare) from caching partial chunks.

## Mobile Wallet Deep-Linking Support

The SDK and frontend layer provide first-class mobile wallet support tailored for both external mobile browsers (Chrome / Safari) and integrated in-app WebViews (Varial (formerly Freighter) Mobile Browser):

### Supported Deep-Link Schemes
- **Varial (formerly Freighter) WalletConnect Primary:** `freighterwallet://wc-redirect?uri=${encodeURIComponent(uri)}` (matches AndroidManifest host filter)
- **Varial (formerly Freighter) In-App Browser:** `freighterwallet://browser?url=${encodeURIComponent(targetUrl)}`
- **LOBSTR Mobile:** `lobstr://wc?uri=${encodeURIComponent(uri)}`
- **LOBSTR SEP-0007 Transaction Direct:** `web+stellar://tx?xdr=${encodeURIComponent(xdr)}`

### In-App WebView Guidelines
- **Top-Level Navigation:** Always trigger deep links using `window.location.href`. Hidden `<iframe>` elements are blocked by Android WebView kernels.
- **Relay Preservation:** Suppress external app-switch navigations (`window.location.href = "freighterwallet://"`) during transaction signing inside WebViews to prevent DOM destruction and preserve the active WalletConnect WebSocket relay.
- **Visibility-Gated Fallbacks:** Delay fallback URI schemes until verifying `!document.hidden` to avoid interrupting active native approval sheets.

## Cross-Network Adapters & Multi-Chain Support (SODAX, Hedera, Solana)

`@xlmdomains/sdk` includes dedicated adapters and helpers for cross-chain actions and multi-ecosystem verification:

```javascript
import { 
  executeCrossChainAction, 
  executeCrossChainRegistration, 
  executeCrossChainSwap,
  getIntentReceipts,
  checkHederaTokenAssociation 
} from '@xlmdomains/sdk';
```

### 1. Multi-Chain Transaction Receipts
Extract normalized transaction explorer links across Solana, Hedera, EVM chains, and Stellar:

```javascript
const receipts = getIntentReceipts(swapResult.value, 'solana');
console.log(receipts.sodaxExplorerUrl); // https://sodaxscan.com/intent/...
console.log(receipts.srcExplorerUrl);   // https://solscan.io/tx/...
```

### 2. Hedera Token Association Pre-flight
Prevent `TOKEN_NOT_ASSOCIATED_TO_ACCOUNT` reverts before executing cross-chain transfers to Hedera:

```javascript
const { isAssociated } = await checkHederaTokenAssociation('0.0.123456', '0.0.654321');
if (!isAssociated) {
  // Prompt user to associate token in HashPack or enable auto-association slots
}
```

### 3. Inbound & Outbound Composite 2-Hop Routing
For tokens not directly listed in cross-chain liquidity pools (e.g. `XLD`, tokenized stocks):
- **Inbound:** Foreign Token (SOL/HBAR/ETH) → SODAX cross-network execution to USDC on Stellar → Aquarius AMM DEX swap (USDC → XLD).
- **Outbound:** XLD → Aquarius AMM DEX swap (XLD → USDC) → SODAX cross-network execution (USDC → Target Chain).
- **Indexer Resilience:** Always call `bustHorizonCache()` and allow up to 10s of progressive polling for the intermediate USDC deposit to clear Horizon indexer lag.

### 4. Non-Custodial Cross-Chain Identity Derivation & Direct RPC Lookups
For users connected with a single wallet or Internet Identity root session, the SDK provides deterministic derivation standards across ecosystems:
- **ICP Principal:** Compute non-custodial ICP principal from Stellar Ed25519 public key. Query the ICP Ledger Canister directly via Candid/agent queries.
- **EVM Address:** Derive deterministic EVM address and query public JSON-RPC nodes (e.g., Base at `https://mainnet.base.org`) via standard `eth_call` for ERC-20 `balanceOf` without requiring browser extensions.
- **Solana & Hedera:** Derive deterministic public addresses for cross-chain receipt generation and state lookups.

### 5. Multi-Venue Native Stellar Swaps (`GlobalSwapRouter V2`) & Embeddable Widget
For swaps between native Stellar assets (`XLM, USDC, AQUA, XLD, SODA, USTRY, USDT0, EURC, PYUSD, USDE, XAUM`), **GlobalSwapRouter V2** (`CBS44EMLUR32F7AU3J4M6AOCMQYARXB4RI5PLQH56NDWS6S3LCTTCSKN`) routes and splits liquidity across `Aquarius`, `Soroswap`, `Curve`, `SushiSwap V3`, and `Classic SDEX` without cross-chain solvers:

```javascript
import { XLMDomainsClient, getOptimalPathAndQuote, getTokenDecimals } from '@xlmdomains/sdk';

const client = new XLMDomainsClient();
const feeInfo = await client.getCallerSwapFeeBps('G...'); // 10 Retail / 5 .xlm & XLD Holder / 3 Institutional
const route = await getOptimalPathAndQuote({
  fromToken: 'USDC',
  toToken: 'XAUM', // 9-decimal SEP-41 token (use getTokenDecimals)
  amountInStroops: BigInt(100 * 10 ** getTokenDecimals('USDC'))
});

const tx = await client.buildMultiVenueSwapTx({
  account,
  tokenIn: 'USDC',
  tokenOut: 'XAUM',
  amountInRaw: 100_0000000n,
  minOutRaw: 1n,
  legs: [{ weightBps: 10000, hops: [{ venueKey: 'aquarius_chained', swapsChainXdr: route.swapsChainXdr }] }],
  referrer: 'alice.xlm',   // optional atomic partner attribution
  partnerFeeBps: 25        // optional 0..=100 bps markup
});
```

Third-party sites can also drop in `<xlm-swap-widget>` via `https://xlm.domains/embed/xlm-widgets.js` with `from`, `to`, `amount`, `partner`, `partner-fee-bps` (`0–100`), and `theme` attributes—no API keys or backend servers required. (`PYUSD` and `USDE` carry **Issuer Freeze & Clawback Enabled** controls enforced by their respective third-party issuers; `XAUM` is a pure Soroban SEP-41 9-decimal token.)

### 6. SDK Error Resilience Standard (Result Unwrapping)
All cross-chain adapter and router functions in the SDK return structured result objects instead of throwing uncaught exceptions:

```javascript
const result = await client.executeSwap(params);
if (!result.ok) {
  // Handle gracefully: result.error contains code and human-readable explanation
  console.error(`Swap failed with code ${result.error.code}: ${result.error.message}`);
  return;
}
console.log(`Success! Transaction hash: ${result.value.hash}`);
```

### 7. Vault V4: 3-Tier Dynamic Mint Fee System & EIP-4626 Methods
Vault V4 (`CBMUXOGMG724UVTP54JGR447IDGA47NSRASBXQIWSEFEYB45YC4BIRIT`) implements full **EIP-4626** read/preview entrypoints and an on-chain **3-Tier Dynamic Mint Fee Schedule** (`0.25%` Public/Retail, `0.10%` `.xlm` AI Agent & CLI Bot tier — **60% off retail** — auto-resolved via `AgentFactory` `CCQHR2UUZJIKGNNMKZZIE4ZUO257WPXUUB6GG3V45FKDXEVMNMDSOLPE`, and `0.05%` Institutional/Peg Desk tier, with `0%` exit fee and a `50/50` split that retains 50% of every mint fee inside `TotalAssets` to boost the XLD exchange rate). Separately, **GlobalSwapRouter V2** (`CBS44EMLUR32F7AU3J4M6AOCMQYARXB4RI5PLQH56NDWS6S3LCTTCSKN`) charges tiered Stellar swap fees of **`0.10%` (`10 bps`) Retail**, **`0.05%` (`5 bps`) for `.xlm` Domain, `XLD` Holder, & Smart Accounts**, or **`0.03%` (`3 bps`) Institutional** (split 50/50 Operations & Vault V4 `USTRY` reserve) plus optional `0–100 bps` atomic Partner Fees across 11 Stellar assets (`XLM`, `USDC`, `AQUA`, `XLD`, `SODA`, `USTRY`, `USDT0`, `EURC`, `PYUSD`, `USDE`, `XAUM`; `USDS` routes via SODAX), and Money Market Borrows incur **0% Platform Origination Fee** *(variable protocol borrow interest APY, network gas, and automatic liquidation risk if Health Factor < 1.00 apply)*:

```javascript
// Query active 3-tier fee schedule: { humanBps: 25, agentBps: 10, companyBps: 5, maxCapBps: 500 }
const tiers = await client.getFeeTiers();

// Resolve any wallet or .xlm C-address Smart Account's exact fee tier on-chain
const myTier = await client.getUserFeeBps(account.accountId());
console.log(`${myTier.label}: ${myTier.feePct}% (${myTier.feeBps} bps)`);

// EIP-4626 Deposit & Redemption Previews
const depositQuote = await client.previewDeposit(100.0, account.accountId());
console.log(`Net XLD Minted for 100 USTRY: ${depositQuote.netSharesXld} XLD`);

const redeemQuote = await client.previewRedeem(50.0);
console.log(`USTRY Returned for 50 XLD (0% exit fee): ${redeemQuote.ustryOut} USTRY`);

// Prepare a no-account Web2 fiat (subject to third-party processor terms) or ck-USDC cycle top-up (Apple Pay, Google Pay, Card via Stripe, PayPal, ck-USDC, or icp-cli)
// Supports any .xlm domain, single Canister ID (...-cai), comma-separated Custom Canister Fleet (up to 16 canisters),
// or protocol subsystem ('frontend' | 'backend' | 'indexer' | 'smart_wallet' | 'gateway' | 'media_vault' | 'yield_host' | 'identity' | 'fleet')
const cyclesCheckout = client.buyCanisterCyclesWithFiat({
  target: 'alice.xlm',
  subsystem: 'fleet',
  amountUsd: 5,
  paymentMethod: 'ckusdc'
});
console.log('XLM Domains Checkout URL:', cyclesCheckout.xlmDomainsCheckoutUrl);
console.log('CLI Command:', cyclesCheckout.cliCommands.buyCyclesWithCard);
console.log('ck-USDC Candid Topup:', cyclesCheckout.cliCommands.topupCkUsdc);
```

### 8. Two-Tier `XLD` Omnichain Oracle & x402 Arbitrage Alpha Matrix
The SDK and MCP server expose a two-tier `XLD` oracle and arbitrage matrix across all **19 `XLD` liquidity pools on 7 networks** (`Stellar Soroban` $\times 6$, `Stellar Classic SDEX` $\times 6$, `Solana Raydium CLMM`, `Base Uniswap V3`, `Polygon Uniswap V3`, `Avalanche Uniswap V3`, `Hedera SaucerSwap CLMM`, and `ICP Spoke AMM` $\times 2$):

1. **Tier 1 (`getXldOmnichainOracle` / MCP `get_xld_omnichain_oracle`) — 100% Free Public Utility**:
   - Returns live `Vault V4` `vault_rate()`, collared `USTRY/USD` (`±150 bps`), 3-tier mint/redeem bounds (`0 / 5 / 10 / 25 bps`), Windsorized (`±200 bps`, `TVL >= $100`) Omnichain Spot VWAP, and per-pool metadata across all 19 pools.
2. **Tier 2 (`getXldExecutableArbAlpha` / MCP `get_xld_executable_arb_alpha`) — x402 / `.xlm` Smart Account Gated Alpha Matrix**:
   - Evaluates all 19 pools under the **3-Zone First-Right-of-Refusal (FROR) Spread Shield** (`60` free calls/hr for verified `.xlm` Smart Accounts via `AgentFactory.get_domain_node`, or `0.0045 XLD` [50% discount] / `$0.0100 USDC` via x402), returning net break-even `bps`, optimal sizing, and permissionless `DepositRouter` + `GlobalSwapRouter` / `SODAX` execution plans.

```javascript
// Tier 1: Free Public Canonical XLD Oracle & 19-Pool Telemetry
const oracle = await client.getXldOmnichainOracle({ includePools: true, chainFilter: 'all' });
console.log('Canonical NAV (USD):', oracle.canonicalNav.canonicalNavUsd);
console.log('Agent 10 bps Mint Ceiling:', oracle.canonicalNav.mintCeilingBandsUsd.agent10Bps);

// Tier 2: Executable Arbitrage & Alpha Matrix (with .xlm Smart Account or x402 receipt)
const arb = await client.getXldExecutableArbAlpha({
  tradeSizeUsd: 250,
  callerAddress: process.env.XLM_AGENT_CONTRACT_ID,
  agentDomain: 'trader.alice.xlm'
});
console.log('Arbitrage Status:', arb.status);
```

## Soroban & AMM Revert Codes Directory

When smart contract transactions fail or simulate errors, Soroban returns integer error discriminants (`Error(Contract, #N)`). Use this cheat sheet to decode revert codes:

### Registry Contract Errors (`CCHHGIOB...`)
Source enum: `#[contracterror] pub enum Error` in `contracts/registry/src/lib.rs`

| Code | Name | Root Cause & Resolution |
|:---:|---|---|
| **`#2`** | `AlreadyRegistered` | Domain is actively registered by another account and within lifespan or 30-day grace period. |
| **`#3`** | `DomainExpired` | Domain has completed its 30-day grace period and can be reclaimed by any account. |
| **`#4`** | `NotOwner` | The transaction sender is not the registered owner of this domain node. |
| **`#5`** | `InvalidName` | Domain name fails validation (must be lowercase alphanumeric + hyphens, 1–63 characters). |
| **`#6`** | `InvalidDuration` | Registration duration must be between 1 and 5 years (or Lifetime). |
| **`#7`** | `InsufficientPayment` | Payment amount provided to DepositRouter is less than the calculated price. |
| **`#8`** | `DomainNotFound` | The requested domain node does not exist in registry storage. |
| **`#9`** | `Unauthorized` | Caller lacks authorization for the invoked function (missing `require_auth`). |
| **`#12`** | `GracePeriodActive` | The domain is expired but currently in the 30-day grace period where only the original owner may renew. |
| **`#20`** | `RegistrationsPaused` | Emergency circuit breaker active: domain registrations are temporarily paused. |
| **`#24`** | `HostingRecordActive` | Domain is actively hosting a service; the hosting record must be cleared before transferring ownership. |

### Aquarius AMM Router Errors (`swap_chained`)
Source: Aquarius AMM Core Protocol

| Code | Name | Root Cause & Resolution |
|:---:|---|---|
| **`#2006`** | `OutMinNotSatisfied` | **Slippage Revert:** The actual output of the swap was less than the specified `out_min`. Typically happens on mobile when app-switching delay causes the AMM spot price to move. **Fix:** Re-simulate and fetch a fresh quote immediately prior to user signing; do not widen slippage beyond 1% to prevent MEV exploitation. |
| **`#2002`** | `TokensNotSorted` | Token contract addresses in `swaps_chain` must be sorted lexicographically. |

---

## Sign in with `.xlm` (`@xlmdomains/auth`)

Authenticate users or private merchant administrators via cryptographic proof of `.xlm` ownership without maintaining a custom WalletConnect Cloud project ID or exposing private federation/admin surfaces.

### 1. Anchor `auth_origin` On-Chain
Generate validated parameters for Soroban Registry (`CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U`) `set_records` so `https://auth.xlm.domains` only redirects to origins authorized by the domain owner:

```javascript
import { buildSetAuthOriginParams } from '@xlmdomains/sdk';

const params = buildSetAuthOriginParams({
  domain: 'merchant.xlm',
  origins: ['https://merchant.example/admin/callback']
});
// Submit via Registry contract `set_records(caller, node, params.key, params.value)`
```

### 2. Supported Authorization Modes (`@xlmdomains/auth`)
- **Admin / Private Modes**:
  - `owner` (default): Requires the verified active owner/authorized signer of `merchant.xlm`.
  - `subdomain`: Authorizes a delegated `sub.merchant.xlm` operator owned by the signer and linked to the active parent domain (paired with on-chain `auth_epoch` Unix timestamp / `minSubdomainRegisteredAt` revocation).
- **Public / Community Modes**:
  - `any_xlm`: Allows any caller holding any active `.xlm` domain (either classic `G...` owner or `AgentFactory`-bound CAP-51 `C...` Smart Account).
  - `any_wallet`: Allows any valid Stellar wallet (`G...`), CAP-51 Smart Account (`C...`), or SIWE/SIWS multichain signature (no `.xlm` domain required).
  - `minXldShares`: Gates entry on holding at least a configured `XLD` balance (non-negative integer 7-decimal stroop string `^\d+$` verified on-chain via Soroban trustline balance minus `sellingLiabilities` and `AUTHORIZED_FLAG`).

### 3. Relying Party Integration
- Browser login launcher: `import { startXlmSignIn, handleXlmAuthCallback } from '@xlmdomains/auth/client'` (redirects to `https://auth.xlm.domains` with state/nonce in `#fragment`, supports hardware CAP-51 passkey ceremonies via `https://id.xlm.domains`, and consumes the callback proof over same-origin `POST` before `history.replaceState` cleanup).
- Edge / Node / Deno verification: `import { createAuthChallenge, verifyXlmAuthProof, inspectAuthConfig } from '@xlmdomains/auth/server'` and `import { createEdgeAuthHandlers, createExpressAuthRouter } from '@xlmdomains/auth/middleware'` verify SEP-0010 deduplicated Ed25519 signers, CAP-51 `sep0045` Smart Account proofs, Soroban Registry `DomainRecord` (`auth_origin`, expiration, non-locked status), and optional `minXldShares` via pure Web Standards (`crypto.subtle` + `fetch`).
- Local development simulator: `npx --no-install xlm-auth dev --port 4173` serves a deterministic `localhost` Airlock simulator for offline CI and pre-deploy testing.

---

## Verifiable Test Vectors (Mainnet)

Use these deterministic targets in your automated CI/CD and manual wallet tests:

| Test Scenario | Query Target | Expected Result |
|---|---|---|
| **Active Domain (Forward)** | `GET /federation?type=name&q=scopuly*xlm.domains` | `HTTP 200 OK` → `account_id: "GAMEVCFWHK5GKXLFIZ5D7CY46ILZQJM4LUU6YDXNSUDJYOUVRSFGTQZQ"` |
| **Active Domain (Reverse)** | `GET /federation?type=id&q=GAMEVCFWHK5GKXLFIZ5D7CY46ILZQJM4LUU6YDXNSUDJYOUVRSFGTQZQ` | `HTTP 200 OK` → `stellar_address: "scopuly*xlm.domains"` |
| **Deterministic 404** | `GET /federation?type=name&q=nonexistent-test-404-verify*xlm.domains` | `HTTP 404 Not Found` → `{"error": "Domain '...' not found."}` |
| **Lifecycle Expiration Math** | Inspect `expires_at` (epoch seconds) in domain record | If `now <= expires_at`: Active. If `expires_at < now <= expires_at + 2,592,000`: Grace Period (resolves). If `now > expires_at + 2,592,000`: Expired (`HTTP 404`). |

---

## Security & Anti-Bricking Compliance

All smart contracts and canisters in the XLM Domains ecosystem enforce strict anti-bricking and audit standards:
- **Soroban Enum Preservation**: Variants in `#[contracttype] pub enum DataKey` are never reordered or deleted.
- **ICP Stable Storage Isolation**: Persistent stable-storage partitions are isolated across upgrades without overlapping schemas.
- **Pre-Flight State Snapshots**: Decentralized compute canister upgrades require verified pre-upgrade state snapshots prior to deployment.
- **Internal Pre-Deploy Reviews**: Upgrades undergo multi-angle internal security reviews; independent third-party audits are scheduled prior to Tier 2 contract publication (see `SECURITY.md`).

## Architecture

- **Zero-Escrow**: The contracts do not hold user balances.
- **Canonical Mainnet Registry**: `MAINNET_CONTRACTS` exports all live Soroban contracts (`registry`, `vault`, `depositRouter`, `globalSwapRouter`, `crossChainActionRouter`, `marketplace`, `marketplaceRouter`, `sealedBid`, `agentFactory`, `stellarPfp`, `rwaRouter`, `adminGuard`) and Stellar Token SACs (`xlm`, `usdc`, `aqua`, `xld`, `soda`, `ustry`, `usdt0`, `eurc`, `pyusd`, `usde`, `xaum`, `usds`). Note: `PYUSD` & `USDE` carry **Issuer Freeze & Clawback Enabled** issuer controls, and `XAUM` is a pure Soroban SEP-41 9-decimal asset.
- **Circuit Breakers**: We maintain on-chain pause states for security incidents.
- **Deadline Checks**: Intents have strict timestamps to prevent replay or delayed execution attacks.

Please refer to the source code (`src/actions.js`, `src/contracts.js`, and `src/adapters/sodaxAdapter.js`) for full API typing details.

---

## Legal & Risk Disclosures

- **Non-Custodial Interface & "As-Is" Software**: `@xlmdomains/sdk` and associated CLI/agent utilities are provided strictly on an "as-is" and "as-available" basis as non-custodial developer tools for interacting with public decentralized networks (Stellar/Soroban, Internet Computer, and partner chains). Users and integrators retain sole responsibility for safeguarding private keys, passkeys, and delegated session keys.
- **Legal Nature of `XLD` Vault Shares**: `XLD` is a protocol vault receipt token representing a proportional claim on tokenized reserve assets (`USTRY`) held in the Protocol Vault smart contract. **`XLD` tokens are NOT securities, bank deposits, stablecoins, equity shares, or guaranteed yield instruments, and are not insured by the FDIC, SIPC, or any government agency.**
- **Domain Policy Enforcement & Separation of Vault Principal**: The Protocol enforces registration screening and grants the Protocol Administrator on-chain authority to reserve names, pause registrations during security incidents, and blacklist, suspend, revoke, or reclaim any `.xlm` domain involved in phishing, malware, sanctions violations, or trademark infringement. Because `XLD` vault shares are independent fungible tokens held directly in self-custodial wallets, administrative reclamation of a domain NFT affects only the domain name and resolution records without seizing or impairing `XLD` tokens in the user's wallet.
- **Tokenized Real-World Assets (RWA / Tokenized Equities) Disclosure**: XLM Domains (`RwaRouter` `CBZHOCLOCVNPSBGKBOM5CNFG6JNUEZBZJUTAHHZFLGIZVTS7OGMNPVXS` and `/earn/stocks`) is a non-custodial decentralized software interface and router, **not a registered broker-dealer, securities exchange, investment adviser, or custodian**. Third-party tokenized equity and ETF representations routed via independent solvers on the SODAX network and Stellar AMMs do not confer direct shareholder voting rights, corporate governance claims, dividend entitlements from XLM Domains, or FDIC/SIPC protection, and are subject to issuer terms, jurisdictional eligibility restrictions, issuer-level freezes, and 24/7 off-market-hours liquidity spread volatility.
- **Cross-Network Routing, Money Market Liquidation & Cycle Non-Refundability**: Cross-network execution and bridges rely on independent solvers on the SODAX network and decentralized AMMs and are subject to slippage and relay latency. Borrowing in the cross-margin Money Market carries strict liquidation risk if a position's Health Factor (`HF`) falls below `1.00`. Digital assets converted into Internet Computer canister compute cycles are permanently consumed as network compute fuel and are non-refundable; runway projections are mathematical estimates, not guarantees.
- **Autonomous AI Agents, `x402` Liability & Public Blockchain Immutability**: Deploying a `.xlm` Smart Account (`AgentFactory` `CCQHR2UUZJIKGNNMKZZIE4ZUO257WPXUUB6GG3V45FKDXEVMNMDSOLPE`) or authorizing a delegated session key (`XLM_AGENT_SECRET_KEY`) grants programmatic signing authority within the configured on-chain policy limits. Users are responsible for all transactions signed by authorized session keys until revoked on-chain, and public blockchain records are permanent and immutable under GDPR/CCPA.

