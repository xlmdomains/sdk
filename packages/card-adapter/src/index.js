/**
 * @xlmdomains/card-adapter
 * Main BYOK Web2 Card Bridge facade connecting Ed25519 AP2 purchase mandates,
 * ShadowFiatSpendLedger daily caps, single-use Buffer-zeroizing EphemeralCardVault,
 * host-only Playwright PCI iframe injector, and modular BYOK issuer plugins.
 */
import { scrubCardData } from './scrubber.js';
import { verifyPurchaseMandate, ShadowFiatSpendLedger } from './mandate.js';
import { EphemeralCardVault } from './vault.js';
import { injectCardIntoPciIframe } from './injector.js';

export * from './scrubber.js';
export * from './mandate.js';
export * from './vault.js';
export * from './injector.js';
export { StripeIssuingPlugin } from './plugins/stripe-issuing.js';
export { PrivacyPlugin } from './plugins/privacy.js';
export { LithicPlugin } from './plugins/lithic.js';
export { RainPlugin } from './plugins/rain.js';
export { WirexNavokaPlugin } from './plugins/wirex-navoka.js';

export class ByokCardBridge {
  constructor({
    plugin,
    dailyCapCents = 25_000,
    vaultTtlMs = 5 * 60 * 1000,
  } = {}) {
    if (!plugin || typeof plugin.issueSingleUseCard !== 'function') {
      throw new Error('ByokCardBridge requires an issuer plugin implementing issueSingleUseCard()');
    }
    this.plugin = plugin;
    this.ledger = new ShadowFiatSpendLedger({ dailyCapCents });
    this.vault = new EphemeralCardVault({ defaultTtlMs: vaultTtlMs });
    this.nullifiers = new Set();
  }

  /**
   * Verify Ed25519 AP2 Purchase Mandate + Shadow Ledger cap, issue a single-use virtual card
   * strictly into EphemeralCardVault RAM, and return ONLY opaque metadata (zero PAN/CVV).
   */
  async issueScopedHandle({
    mandate,
    publicKey,
    amountCents,
    currency = 'USD',
    merchantName = 'Merchant',
    merchantOrigin = '',
    merchantDomain = '',
    memo = '',
    nowMs = Date.now(),
  } = {}) {
    verifyPurchaseMandate(mandate, publicKey, {
      amountCents,
      merchantOrigin,
      merchantDomain,
      nullifierSet: this.nullifiers,
      consume: true,
      nowMs,
    });

    const mandateId = mandate.payload.mandateId;
    const ledgerState = this.ledger.reserve(amountCents, mandateId, nowMs);
    let rawIssued = null;
    try {
      rawIssued = await this.plugin.issueSingleUseCard({
        amountCents,
        currency,
        merchantName,
        memo: memo || mandateId,
      });
      const summary = this.vault.store({
        pan: rawIssued.pan,
        cvv: rawIssued.cvv,
        expMonth: rawIssued.expMonth,
        expYear: rawIssued.expYear,
        brand: rawIssued.brand,
        externalCardId: rawIssued.externalCardId,
        merchantOrigin: mandate.payload.merchantOrigin || merchantOrigin || '',
        nowMs,
      });
      return scrubCardData({
        ...summary,
        issuerPlugin: this.plugin.name,
        remainingDailyCents: ledgerState.remainingDailyCents,
        spentDailyCents: ledgerState.spentCents,
      });
    } catch (err) {
      this.ledger.release(mandateId);
      this.nullifiers.delete(mandateId);
      if (rawIssued?.externalCardId && typeof this.plugin.cancelCard === 'function') {
        try { await this.plugin.cancelCard(rawIssued.externalCardId); } catch {}
      }
      throw err;
    } finally {
      if (rawIssued && typeof rawIssued === 'object') {
        rawIssued.pan = '';
        rawIssued.cvv = '';
      }
    }
  }

  /**
   * Inject an active opaque cardHandleId strictly inside an allowlisted Playwright PCI iframe,
   * zeroizing sensitive RAM buffers immediately on completion or failure.
   */
  async injectCardIntoCheckout({ page, cardHandleId, expectedMerchantOrigin = '', allowedIframeOrigins, fieldSelectors } = {}) {
    return injectCardIntoPciIframe({
      page,
      vault: this.vault,
      cardHandleId,
      expectedMerchantOrigin,
      allowedIframeOrigins,
      fieldSelectors,
    });
  }

  async revokeHandle(cardHandleId) {
    const summary = this.vault.getSummary(cardHandleId);
    this.vault.revoke(cardHandleId);
    if (summary?.externalCardId && typeof this.plugin.cancelCard === 'function') {
      await this.plugin.cancelCard(summary.externalCardId);
    }
    return { revoked: Boolean(summary), cardHandleId };
  }

  dispose() {
    this.vault.dispose();
  }
}
