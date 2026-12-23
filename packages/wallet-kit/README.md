# `@xlmdomains/wallet-kit`

Lightweight wallet discovery and isolated CAP-51 WebAuthn passkey ceremony client helpers for integrating Stellar wallets (including SEP-0060 / EIP-6963 discovery) with XLM Domains.

## Usage (Workspace Package)

```bash
npm test --workspace=@xlmdomains/wallet-kit
```

## Security Notes

- Hardware passkey ceremonies delegate strictly to the isolated `https://id.xlm.domains` origin (`rpId = id.xlm.domains`).
- Never calls `window.ethereum` on non-EVM wallet sessions.
- See `LICENSE`, `NOTICE`, `DISCLAIMER.md`, and `SECURITY.md` for full licensing and risk notices.
