/**
 * @xlmdomains/card-adapter/plugins/rain
 * Non-custodial BYOK adapter slot for Rain (USDC-backed corporate/agent virtual cards).
 */
import { byokPluginFetchJson } from './_http.js';

export class RainPlugin {
  constructor({ apiKey, companyId, userId, apiBaseUrl = 'https://api.raincards.com', fetchImpl = globalThis.fetch } = {}) {
    if (!apiKey) throw new Error('RainPlugin requires caller apiKey');
    if (!companyId || !userId) throw new Error('RainPlugin requires companyId and userId');
    this.name = 'rain';
    this._apiKey = String(apiKey).trim();
    this.companyId = String(companyId).trim();
    this.userId = String(userId).trim();
    this.apiBaseUrl = String(apiBaseUrl).replace(/\/+$/, '');
    this.fetchImpl = fetchImpl;
  }

  async issueSingleUseCard({ amountCents, memo = 'xlm-agent-checkout' } = {}) {
    const card = await byokPluginFetchJson(`${this.apiBaseUrl}/v1/issuing/companies/${encodeURIComponent(this.companyId)}/cards`, {
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        'Api-Key': this._apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        userId: this.userId,
        type: 'virtual',
        limit: { amount: Math.trunc(Number(amountCents)), frequency: 'allTime' },
        displayName: String(memo).slice(0, 32),
      }),
    });

    return {
      pan: card.number || card.pan,
      cvv: card.cvc || card.cvv,
      expMonth: card.expirationMonth || card.exp_month,
      expYear: card.expirationYear || card.exp_year,
      brand: card.brand || 'visa',
      externalCardId: card.id,
    };
  }

  async cancelCard(externalCardId) {
    return byokPluginFetchJson(`${this.apiBaseUrl}/v1/issuing/cards/${encodeURIComponent(String(externalCardId))}`, {
      method: 'PATCH',
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        'Api-Key': this._apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ status: 'canceled' }),
    });
  }
}
