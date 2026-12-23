# `@xlmdomains/agent-sdk`

Non-custodial Stellar / Soroban SDK helpers for AI agents interacting with `.xlm` domains, `x402` HTTP 402 payment challenges, and scoped Protocol 27 `AgentAccount` session keys.

## Installation (Self-Hosted Distribution)

Install directly from this repository workspace or from the verified tarball published at `https://xlm.domains/pkg/manifest.json` (verify SHA-256 against `https://xlm.domains/pkg/SHA256SUMS.txt`):

```bash
# From a local workspace clone
npm test --workspace=@xlmdomains/agent-sdk
```

## Security Notes

- Always use least-privilege scoped session keys (`XLM_AGENT_SECRET_KEY`), never root wallet keys.
- Never log plaintext secret keys to stdout.
- Transactions and payment challenges remain subject to user-configured on-chain spend caps and revocation.
- See `LICENSE`, `NOTICE`, `DISCLAIMER.md`, and `SECURITY.md` for full licensing and risk notices.
