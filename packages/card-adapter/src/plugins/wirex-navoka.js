/**
 * @xlmdomains/card-adapter/plugins/wirex-navoka
 * Non-custodial BYOK adapter slot for Wirex Pay / Navoka programmatic virtual cards.
 */
import { byokPluginFetchJson } from './_http.js';

export class WirexNavokaPlugin {
  constructor({ apiKey, accountId, apiBaseUrl = 'https://api.wirexapp.com', fetchImpl = globalThis.fetch } = {}) {
    if (!apiKey) throw new Error('WirexNavokaPlugin requires caller apiKey');
    if (!accountId) throw new Error('WirexNavokaPlugin requires accountId');
    this.name = 'wirex-navoka';
    this._apiKey = String(apiKey).trim();
    this.accountId = String(accountId).trim();
    this.apiBaseUrl = String(apiBaseUrl).replace(/\/+$/, '');
    this.fetchImpl = fetchImpl;
  }

  async issueSingleUseCard({ amountCents, currency = 'USD', memo = 'xlm-agent-checkout' } = {}) {
    const card = await byokPluginFetchJson(`${this.apiBaseUrl}/v1/cards/virtual`, {
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        Authorization: `Bearer ${this._apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        accountId: this.accountId,
        singleUse: true,
        limitCents: Math.trunc(Number(amountCents)),
        currency: String(currency || 'USD').toUpperCase(),
        label: String(memo).slice(0, 48),
      }),
    });

    return {
      pan: card.pan || card.cardNumber,
      cvv: card.cvv || card.cvc,
      expMonth: card.expMonth || card.exp_month,
      expYear: card.expYear || card.exp_year,
      brand: card.network || 'visa',
      externalCardId: card.cardId || card.id,
    };
  }

  async cancelCard(externalCardId) {
    return byokPluginFetchJson(`${this.apiBaseUrl}/v1/cards/${encodeURIComponent(String(externalCardId))}/cancel`, {
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        Authorization: `Bearer ${this._apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ status: 'CANCELED' }),
    });
  }
}
