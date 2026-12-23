/**
 * @xlmdomains/card-adapter/plugins/stripe-issuing
 * Non-custodial BYOK adapter for Stripe Issuing Virtual Cards.
 */
import { byokPluginFetchJson } from './_http.js';

export class StripeIssuingPlugin {
  constructor({ apiKey, cardholderId, apiBaseUrl = 'https://api.stripe.com', fetchImpl = globalThis.fetch } = {}) {
    if (!apiKey) throw new Error('StripeIssuingPlugin requires caller apiKey');
    if (!cardholderId) throw new Error('StripeIssuingPlugin requires cardholderId');
    this.name = 'stripe-issuing';
    this._apiKey = String(apiKey).trim();
    this.cardholderId = String(cardholderId).trim();
    this.apiBaseUrl = String(apiBaseUrl).replace(/\/+$/, '');
    this.fetchImpl = fetchImpl;
  }

  async issueSingleUseCard({ amountCents, currency = 'usd', merchantName = 'Merchant', memo = '' } = {}) {
    const form = new URLSearchParams({
      cardholder: this.cardholderId,
      currency: String(currency || 'usd').toLowerCase(),
      type: 'virtual',
      status: 'active',
      'spending_controls[spending_limits][0][amount]': String(Math.trunc(Number(amountCents))),
      'spending_controls[spending_limits][0][interval]': 'all_time',
      'metadata[merchant]': String(merchantName).slice(0, 64),
      'metadata[memo]': String(memo).slice(0, 64),
    });
    form.append('expand[]', 'number');
    form.append('expand[]', 'cvc');

    const card = await byokPluginFetchJson(`${this.apiBaseUrl}/v1/issuing/cards`, {
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        Authorization: `Bearer ${this._apiKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
    });

    return {
      pan: card.number,
      cvv: card.cvc,
      expMonth: card.exp_month,
      expYear: card.exp_year,
      brand: card.brand || 'visa',
      externalCardId: card.id,
    };
  }

  async cancelCard(externalCardId) {
    return byokPluginFetchJson(`${this.apiBaseUrl}/v1/issuing/cards/${encodeURIComponent(String(externalCardId))}`, {
      pluginName: this.name,
      fetchImpl: this.fetchImpl,
      headers: {
        Authorization: `Bearer ${this._apiKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ status: 'canceled' }).toString(),
    });
  }
}
