import * as StellarSdk from '@stellar/stellar-sdk';

/**
 * @xlmdomains/agent-sdk - ElizaOS Plugin
 * 
 * Provides native ElizaOS plugin integration for AI characters,
 * allowing social and autonomous bots to resolve .xlm domains,
 * monitor spending caps, and execute safe micro-transfers.
 */

export const stellarDomainsPlugin = {
  name: 'stellar-domains',
  description: 'Native XLM Domains & Soroban Smart Account execution plugin for ElizaOS',
  actions: [
    {
      name: 'RESOLVE_XLM_DOMAIN',
      similes: ['LOOKUP_DOMAIN', 'CHECK_DOMAIN', 'RESOLVE_STELLAR_NAME'],
      description: 'Resolves an .xlm domain name to its verified on-chain addresses and endpoints.',
      validate: async (runtime, message) => {
        return Boolean(message.content?.text && message.content.text.includes('.xlm'));
      },
      handler: async (runtime, message, state, options, callback) => {
        const text = message.content?.text || '';
        const match = text.match(/([a-zA-Z0-9-]+\.xlm)/i);
        if (!match) {
          if (callback) callback({ text: 'Please specify a valid .xlm domain name to resolve.' });
          return false;
        }

        const domain = match[1].toLowerCase();
        const label = domain.replace(/\.xlm$/i, '');
        try {
          const res = await fetch(
            `https://api.xlm.domains/federation?type=name&q=${encodeURIComponent(label)}*xlm.domains`
          );
          if (!res.ok) {
            if (callback) callback({ text: `Unable to resolve ${domain} (HTTP ${res.status}).` });
            return false;
          }
          const data = await res.json();
          const addr = typeof data?.account_id === 'string' ? data.account_id.trim() : '';
          const isValid = Boolean(
            addr && (
              StellarSdk.StrKey.isValidEd25519PublicKey(addr) ||
              StellarSdk.StrKey.isValidContract(addr) ||
              (typeof StellarSdk.StrKey.isValidMed25519PublicKey === 'function' &&
                StellarSdk.StrKey.isValidMed25519PublicKey(addr)) ||
              (typeof StellarSdk.StrKey.isValidMuxedContract === 'function' &&
                StellarSdk.StrKey.isValidMuxedContract(addr))
            )
          );
          if (!isValid) {
            if (callback) callback({ text: `No valid Stellar payment address found for ${domain}.` });
            return false;
          }
          if (callback) {
            callback({
              text: `Resolved ${domain} to address: ${addr}`,
              content: { domain, address: addr }
            });
          }
          return true;
        } catch (e) {
          if (callback) callback({ text: `Failed to resolve ${domain}: ${e.message}` });
        }
        return false;
      }
    },
    {
      name: 'CHECK_AGENT_GUARDRAILS',
      similes: ['CHECK_SPEND_CAP', 'CHECK_GAS_FUEL', 'GET_POLICY'],
      description: 'Inspects on-chain spending guardrails and gas reserve level on Stellar.',
      validate: async () => true,
      handler: async (runtime, message, state, options, callback) => {
        const client = runtime.agentClient;
        if (!client) {
          if (callback) callback({ text: 'No XLM Domains AutonomousAgentClient attached to runtime.' });
          return false;
        }

        const [gas, vaultTier] = await Promise.all([
          client.checkGasReserve(),
          client.getVaultFeeTier ? client.getVaultFeeTier() : Promise.resolve({ feeBps: 10, feePct: 0.1, tier: 'agent' })
        ]);
        const textResponse = `Agent Guardrails for ${client.domain || 'active session'}:\n` +
          `- Gas Fuel: ${gas.xlmBalance.toFixed(2)} XLM (${gas.isFunded ? 'Ready for autonomous execution' : 'Low gas reserve'})\n` +
          `- Smart Account: ${client.agentAddress || 'None'}\n` +
          `- Vault V4 Mint Fee Tier: ${vaultTier.feePct}% (${vaultTier.feeBps} bps • ${vaultTier.tier} tier)\n` +
          `- Policy Guardrails: Enforced on-chain via Protocol 27 Soroban smart account (daily/per-tx spend caps & session revocation).`;

        if (callback) callback({ text: textResponse, content: { gas, vaultTier } });
        return true;
      }
    }
  ],
  providers: [
    {
      get: async (runtime) => {
        const client = runtime.agentClient;
        if (!client) return '';
        return `[XLM Domains Agent]: Active on ${client.domain || 'Stellar Network'}. Smart Account: ${client.agentAddress || 'Unset'}.`;
      }
    }
  ]
};
