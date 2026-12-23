/**
 * @xlmdomains/card-adapter/plugins/lithic
 * Non-custodial BYOK adapter for Lithic single-use virtual cards.
 */
import { byokPluginFetchJson } from './_http.js';

export class LithicPlugin {
  constructor({ apiKey, accountToken = '', apiBaseUrl = 'https://api.lithic.com', fetchImpl = globalThis.fetch } = {}) {
    if (!apiKey) throw new Error('LithicPlugin requires caller apiKey');
    this.name = 'lithic';
    this._apiKey = String(apiKey).trim();
    this.accountToken = String(accountToken || '').trim();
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
      ...(this.accountToken ? { account_token: this.accountToken } : {}),
    };

    const card = await byokPluginFetchJson(`${this.apiBaseUrl}/v1/cards`, {
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        Authorization: this._apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
    });

    return {
      pan: card.pan,
      cvv: card.cvv,
      expMonth: card.exp_month,
      expYear: card.exp_year,
      brand: card.brand || 'visa',
      externalCardId: card.token || card.id,
    };
  }

  async cancelCard(externalCardId) {
    return byokPluginFetchJson(`${this.apiBaseUrl}/v1/cards/${encodeURIComponent(String(externalCardId))}`, {
      method: 'PATCH',
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        Authorization: this._apiKey,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ state: 'CLOSED' }),
    });
  }
}
