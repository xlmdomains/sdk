# ICP API Proxy Canister Template (Rust / Pattern B)

A standalone, upgrade-safe Internet Computer (ICP) Rust canister for **public-subnet API proxying, secret-header injection for scoped keys, response caching, and per-caller rate limiting**.

## Security Model & Hardware Boundary Notice

> **IMPORTANT — Read Before Storing Any Key**
>
> Standard ICP application subnets execute replicated WebAssembly across decentralized subnet nodes and **do NOT provide hardware Trusted Execution Environments (TEEs)** / confidential RAM. Subnet node operators have replicated visibility into state and non-encrypted outbound HTTP calls.

Because of this architecture:
1. **Allowed Secrets**: Use this canister for **scoped, rate-capped, or merchant-budgeted API keys** (for example: public DEX aggregators, read-only price/telemetry feeds, merchant-budgeted LLM endpoints, or swap-quote partner headers).
2. **Prohibited Data**: **NEVER** store master payment-processor keys (`sk_live_...`), Stripe webhook secrets, custodial private keys, or unencrypted customer shipping PII inside standard canister state. Use the **Sovereign Hybrid Template (`templates/sovereign-hybrid-cloudflare`)** for Stripe/Shippo/Web2 PII, or client-side **VetKD (`ic-vetkeys`)** threshold encryption when user-owned encrypted blobs must persist on-chain.
3. **Never Leak Plaintext Back Out**: `list_secrets()` returns masked prefixes only (`mask_secret_value`); values with `<= 8` chars always mask completely as `********`.

---

## Key Architecture Safeguards

- **Strictly Isolated `MemoryId` Partitions** (zero `#[pre_upgrade]` / `#[post_upgrade]` heap serialization traps):
  - `MemoryId(0)`: `ProxyConfig` (`StableCell`)
  - `MemoryId(1)`: `SECRETS` (`StableBTreeMap`)
  - `MemoryId(10)`: `UPSTREAMS` (`StableBTreeMap`)
  - `MemoryId(20)`: `RESPONSE_CACHE` (`StableBTreeMap`)
  - `MemoryId(30)`: `RATE_LIMITS` (`StableBTreeMap`, reserving `31`–`32` for audit/future growth)
- **Single-Node HTTPS Outcalls by Default (`is_replicated = false`)**: Eliminates multi-replica outcall duplication and reduces cycles burn on non-idempotent/high-throughput reads while keeping consensus mode (`replicated: true`) opt-in per upstream rule.
- **2 MB Hard Response Cap & Anti-SSRF / Anti-Redirect Guards**:
  - `max_response_bytes` is strictly clamped to `<= 2_000_000` bytes.
  - Upstream base URLs must use `https://`, contain no URL userinfo (`@`), and reject localhost, `.local`, `.internal`, link-local (`169.254.*`), and RFC1918/ULA private IPs.
  - All HTTP `300..=399` redirects are rejected rather than followed automatically.
  - Response transforms deterministically strip volatile headers (`Date`, `CF-Ray`, `X-Request-Id`, `Set-Cookie`, `Authorization`) and sort headers canonically.
- **Controller-Only Management + Non-Anonymous Execution**: Management methods enforce `ic_cdk::api::is_controller(&msg_caller())`. Standard `proxy_request` calls reject anonymous callers unless the target upstream explicitly sets `allow_public: true`.

---

## Build & Offline Test

```bash
# Run unit tests (SSRF checks, secret masking, 3xx rejection, 2MB cap, CBOR Storable, rate limits)
cargo test --offline

# Compile WebAssembly canister
cargo build --target wasm32-unknown-unknown --release
```

### Online Pricing V2 Upgrade Path
This starter pins `ic-cdk = "0.19.0"` and `ic-stable-structures = "0.7.2"` for offline compatibility. When upgrading online for DFINITY **Pricing V2**, migrate management canister outcall bindings to **`ic-cdk = "0.20.3"`** + **`ic-cdk-management-canister = "0.3"`**.

---

## License & Disclaimer

Provided under the **Apache License, Version 2.0** (see `LICENSE`, `NOTICE`, `TRADEMARK.md`, and `DISCLAIMER.md`), **AS IS**, without warranty of any kind. You are solely responsible for upstream API compliance, cycle management, and ensuring only appropriate scoped secrets are loaded into canister memory.
