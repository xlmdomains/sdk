# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in XLM Domains software or deployed public endpoints, please report it privately so we can investigate and remediate before public disclosure.

- **Email:** security@xlm.domains
- **GitHub:** Use **Private Vulnerability Reporting** on the affected repository under `github.com/xlmdomains` (when enabled)

Please include:
- A clear description of the vulnerability and affected component
- Minimal steps to reproduce (prefer testnet or local reproduction)
- Estimated impact and affected assets or flows
- Suggested remediation (if available)

**Response targets:** We aim to acknowledge receipt within **48 hours** and provide an initial triage assessment within **7 days**. (Targets are good-faith operational goals, not a contractual SLA.)

## Scope

### In Scope (Tier 1 Public Open-Source Repositories)

| Repository | Description | License |
| --- | --- | --- |
| `xlmdomains/sdk` | Client SDKs (`@xlmdomains/sdk`, `@xlmdomains/auth`, `@xlmdomains/checkout`, `@xlmdomains/card-adapter`, `@xlmdomains/agent-sdk`, `@xlmdomains/agent-provider`, `@xlmdomains/wallet-kit`) and reference templates | Apache-2.0 |
| `xlmdomains/mcp` | Non-custodial Model Context Protocol (MCP) server | Apache-2.0 |
| `xlmdomains/id-airlock` | Isolated pure-WebAuthn CAP-51 passkey ceremony origin (`https://id.xlm.domains`) | Apache-2.0 |
| `xlmdomains/docs` | Public protocol documentation, `llms.txt`, and sanitized mainnet contract addresses | Apache-2.0 |

### Staged Tier 2 (Pending Third-Party External Audits)

Core Soroban smart contracts (`agent-account`, `agent-factory`, `vault`, `registry`, and subsequent waves) are scheduled for clean-room publication **only after** independent third-party security audits are completed, findings are remediated, and a formal bug bounty program is funded. Public contract interfaces and deployed mainnet addresses are documented in `xlmdomains/docs/mainnet-addresses.json`.

### Out of Scope

- Closed-source frontend application, backend compute infrastructure, indexers, edge workers, and automated liquidity keepers
- Any local developer tooling or private repositories
- Third-party protocols, wallets, and infrastructure (including Stellar network validators, Internet Computer subnet nodes, SODAX, Etherfuse / `USTRY`, Aquarius, Zenex, Cloudflare, Stripe, and external wallet extensions)
- Paused or deprecated contracts holding zero user funds (`privacy_pool` — paused pending migration off BN254)
- Automated vulnerability scanners that cause degraded availability, volumetric DoS/DDoS, phishing, social engineering, or physical attacks

## Key Security Architecture Principles

1. **Non-Custodial Execution:** XLM Domains never takes custody of user funds, private keys, seed phrases, passkeys, or biometric templates. All transaction-preparing SDK and MCP tools produce unsigned payloads for user confirmation.
2. **Isolated CAP-51 Passkey Origin (`id.xlm.domains`):** Hardware WebAuthn passkeys are pinned to `rpId = id.xlm.domains` on a dedicated, zero-cookie, `connect-src 'none'` origin separated from third-party wallet SDKs.
3. **Least-Privilege Agent Session Keys:** Autonomous agent workflows use scoped on-chain session keys with enforceable spend caps and revocation rather than root wallet keys.
4. **Upgrade & Administrative Roadmap:** Administrative controls are being hardened toward audited multisig and timelock governance alongside third-party contract audits. Final audit reports will be published in `xlmdomains/docs/audits/` upon completion.
5. **On-Chain Policy Boundaries:** Acceptable-use enforcement on `.xlm` domain records applies to domain NFTs only and cannot seize, freeze, or impair `XLD` vault receipt tokens held independently in a user's wallet.

## Good-Faith Security Research Safe Harbor

Consistent with the Security Alliance (SEAL) Safe Harbor framework, we will not initiate civil or criminal legal action against security researchers who:
- Act in good faith to identify and privately report vulnerabilities rather than exploit or extort
- Avoid accessing, modifying, exfiltrating, or destroying user data or funds (if mainnet impact is possible, stop immediately upon proof of concept)
- Avoid DoS, spam, phishing, social engineering, or testing against third-party systems
- Give us a reasonable window to remediate and verify a fix before public disclosure

## Bug Bounty & Compliance Prerequisites

A formal funded bug bounty program will be announced alongside Tier 2 external smart-contract audits and publication. Any future monetary bounty award is strictly subject to:
- Eligibility under applicable laws, including **OFAC sanctions screening**
- Completed tax documentation (**IRS Form W-9** for U.S. persons or **Form W-8BEN / W-8BEN-E** for non-U.S. persons)
- First valid, reproducible report of a previously unknown in-scope vulnerability
