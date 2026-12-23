# `@xlmdomains/agent-provider`

Non-custodial provider adapter connecting AI agent runtimes and frameworks to XLM Domains resolution, policy-bounded signing, and Soroban RPC endpoints.

## Installation (Self-Hosted Distribution)

Install directly from this repository workspace or from the verified tarball published at `https://xlm.domains/pkg/manifest.json` (verify SHA-256 against `https://xlm.domains/pkg/SHA256SUMS.txt`):

```bash
# From a local workspace clone
npm test --workspace=@xlmdomains/agent-provider
```

## Security Notes

- Provider helpers never custody private keys and fail closed when a domain or target-chain record does not exist.
- See `LICENSE`, `NOTICE`, `DISCLAIMER.md`, and `SECURITY.md` for full licensing and risk notices.
