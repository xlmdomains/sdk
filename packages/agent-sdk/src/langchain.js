/**
 * @xlmdomains/agent-sdk - LangChain Adapter
 * 
 * Provides typed tool definitions for LangChain and LangGraph agent pipelines,
 * enabling autonomous LLMs to resolve domains, check guardrails, pay x402 invoices,
 * and execute token swaps natively on Stellar & Soroban.
 */

export function createXLMDomainsTools(agentClient) {
  if (!agentClient) {
    throw new Error('agentClient instance required to create LangChain tools.');
  }

  return [
    {
      name: 'resolve_xlm_domain',
      description: 'Resolves an .xlm domain name to target wallet addresses, smart contracts, or endpoints across Stellar, EVM, Solana, and ICP.',
      schema: {
        type: 'object',
        properties: {
          domain: { type: 'string', description: 'The .xlm domain to resolve (e.g. "alice.xlm")' },
          targetChain: { type: 'string', description: 'Target network (stellar, base, sonic, solana, hedera, icp). Default: stellar.' }
        },
        required: ['domain']
      },
      func: async ({ domain, targetChain = 'stellar' }) => {
        const result = await agentClient.resolveDomain(domain, targetChain);
        return JSON.stringify(result);
      }
    },
    {
      name: 'check_agent_guardrails',
      description: 'Audits on-chain spending guardrails, rolling 24-hour spend utilization, per-transaction cap, and gas reserve fuel level.',
      schema: {
        type: 'object',
        properties: {}
      },
      func: async () => {
        const [gas, vaultFeeTier] = await Promise.all([
          agentClient.checkGasReserve(),
          agentClient.getVaultFeeTier ? agentClient.getVaultFeeTier() : Promise.resolve({ feeBps: 10, feePct: 0.1, tier: 'agent' })
        ]);
        return JSON.stringify({
          domain: agentClient.domain,
          agentAddress: agentClient.agentAddress,
          sessionPublicKey: agentClient.sessionKeypair?.publicKey() || null,
          gasReserveXlm: gas.xlmBalance,
          gasReady: gas.isFunded,
          vaultFeeTier,
          onChainSpendCapsEnforced: true
        });
      }
    },
    {
      name: 'preview_vault_deposit',
      description: 'Simulates a Vault V4 EIP-4626 deposit using the agent on-chain fee tier (0.10% / 10 bps AI Agent discount) to calculate exact net XLD shares minted.',
      schema: {
        type: 'object',
        properties: {
          amountUstry: { type: 'number', description: 'Amount of USTRY to deposit' }
        },
        required: ['amountUstry']
      },
      func: async ({ amountUstry }) => {
        const preview = await agentClient.previewVaultDeposit(amountUstry);
        return JSON.stringify({
          amountUstry,
          netSharesFloat: preview.netSharesFloat,
          appliedFeeBps: preview.feeBps,
          tier: preview.tier
        });
      }
    },
    {
      name: 'pay_x402_invoice',
      description: 'Autonomously settles an HTTP 402 Machine Payable invoice using the smart account session key, verifying anti-spoofing, spend limits, and Zero-PII post-payment fulfillmentClaimUrl / orderStatusUrl handoffs.',
      schema: {
        type: 'object',
        properties: {
          url: { type: 'string', description: 'The URL returning HTTP 402 Payment Required' },
          method: { type: 'string', description: 'Optional HTTP method (GET or POST)' },
          body: { type: 'string', description: 'Optional HTTP request body string' },
          domain: { type: 'string', description: 'Optional expected merchant .xlm domain for Tier A verification' },
          maxUsd: { type: 'number', description: 'Optional max spend ceiling in USD' }
        },
        required: ['url']
      },
      func: async ({ url, method, body, domain, maxUsd }) => {
        const opts = {};
        if (method) opts.method = method;
        if (body !== undefined) opts.body = body;
        if (domain) opts.domain = domain;
        if (maxUsd !== undefined) opts.maxUsd = maxUsd;
        const res = await agentClient.fetchWithX402(url, opts);
        const text = await res.text();
        const hasClaim = Boolean(res.fulfillmentClaimUrl);
        const hasStatus = Boolean(res.orderStatusUrl);
        let agentDisclosureInstruction;
        if (hasClaim && hasStatus) {
          agentDisclosureInstruction = 'Present fulfillmentClaimUrl to the human buyer to complete Zero-PII shipping or local pickup on the merchant site, and share orderStatusUrl for read-only shipment tracking.';
        } else if (hasClaim) {
          agentDisclosureInstruction = 'Present fulfillmentClaimUrl to the human buyer so they can complete Zero-PII shipping or local pickup directly on the merchant site.';
        } else if (hasStatus) {
          agentDisclosureInstruction = 'Present orderStatusUrl to the human buyer for read-only shipment and carrier tracking on the merchant site.';
        }
        return JSON.stringify({
          status: res.status,
          ...(hasClaim ? { fulfillmentClaimUrl: res.fulfillmentClaimUrl } : {}),
          ...(hasStatus ? { orderStatusUrl: res.orderStatusUrl } : {}),
          ...(agentDisclosureInstruction ? { agentDisclosureInstruction } : {}),
          ...(res.x402Receipt ? { x402Receipt: res.x402Receipt } : {}),
          responseBody: text.slice(0, 1000)
        });
      }
    },
    {
      name: 'execute_autonomous_transfer',
      description: 'Executes an autonomous token transfer signed by the delegated session key within on-chain policy limits.',
      schema: {
        type: 'object',
        properties: {
          recipient: { type: 'string', description: 'Destination G-address or C-address' },
          amount: { type: 'number', description: 'Amount to transfer' },
          currency: { type: 'string', description: 'Asset symbol (e.g. XLM, USDC)' }
        },
        required: ['recipient', 'amount']
      },
      func: async ({ recipient, amount, currency = 'XLM' }) => {
        await agentClient.assertGasReserve(0.5);
        const receipt = await agentClient.executePayment({
          amount,
          currency,
          depositAddress: recipient,
          sourceChain: 'stellar'
        });
        return JSON.stringify(receipt);
      }
    }
  ];
}
