/**
 * @xlmdomains/card-adapter/plugins/privacy
 * Non-custodial BYOK adapter for Privacy.com single-use virtual cards.
 */
import { byokPluginFetchJson } from './_http.js';

export class PrivacyPlugin {
  constructor({ apiKey, fundingAccountToken = '', apiBaseUrl = 'https://api.privacy.com', fetchImpl = globalThis.fetch } = {}) {
    if (!apiKey) throw new Error('PrivacyPlugin requires caller apiKey');
    this.name = 'privacy';
    this._apiKey = String(apiKey).trim();
    this.fundingAccountToken = String(fundingAccountToken || '').trim();
    this.apiBaseUrl = String(apiBaseUrl).replace(/\/+$/, '');
    this.fetchImpl = fetchImpl;
  }

  async issueSingleUseCard({ amountCents, memo = 'xlm-agent-checkout' } = {}) {
    const body = {
      type: 'SINGLE_USE',
      spend_limit: Math.trunc(Number(amountCents)),
      spend_limit_duration: 'TRANSACTION',
      memo: String(memo).slice(0, 64),
      state: 'OPEN',
      ...(this.fundingAccountToken ? { funding_token: this.fundingAccountToken } : {}),
    };

    const card = await byokPluginFetchJson(`${this.apiBaseUrl}/v1/card`, {
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        Authorization: `api-key ${this._apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });

    return {
      pan: card.pan,
      cvv: card.cvv,
      expMonth: card.exp_month,
      expYear: card.exp_year,
      brand: 'visa',
      externalCardId: card.token || card.id,
    };
  }

  async cancelCard(externalCardId) {
    return byokPluginFetchJson(`${this.apiBaseUrl}/v1/card`, {
      method: 'PATCH',
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        Authorization: `api-key ${this._apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ card_token: String(externalCardId), state: 'CLOSED' }),
    });
  }
}
