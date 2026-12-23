/**
 * @xlmdomains/card-adapter/injector
 * Host-only Playwright PCI iframe injector. Enforces an explicit HTTPS origin allowlist
 * over every target frame before typing sensitive card fields, and guarantees
 * EphemeralCardVault zeroization in `finally`.
 */
import { scrubCardData } from './scrubber.js';

export const DEFAULT_PCI_IFRAME_ORIGINS = Object.freeze([
  'https://js.stripe.com',
  'https://elements.stripe.com',
  'https://checkout.stripe.com',
  'https://checkoutshopper-live.adyen.com',
  'https://assets.braintreegateway.com',
  'https://pay.shopify.com',
  'https://checkout.shopifycs.com',
]);

function normalizeOrigin(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    return u.protocol === 'https:' ? u.origin : '';
  } catch {
    return '';
  }
}

/**
 * Locate matching PCI iframe by allowlisted origin + selector, fill card number/expiry/CVV
 * strictly inside verified host RAM, and return scrubbed status metadata only.
 */
export async function injectCardIntoPciIframe({
  page,
  vault,
  cardHandleId,
  expectedMerchantOrigin = '',
  allowedIframeOrigins = DEFAULT_PCI_IFRAME_ORIGINS,
  fieldSelectors = {
    pan: 'input[name="cardnumber"], input[autocomplete="cc-number"], input[data-elements-stable-field-name="cardNumber"]',
    expiry: 'input[name="exp-date"], input[autocomplete="cc-exp"], input[data-elements-stable-field-name="cardExpiry"]',
    cvv: 'input[name="cvc"], input[autocomplete="cc-csc"], input[data-elements-stable-field-name="cardCvc"]',
  },
} = {}) {
  if (!page || typeof page.frames !== 'function') {
    throw new Error('Playwright page instance with .frames() is required');
  }
  if (!vault || typeof vault.withSensitiveFieldsOnce !== 'function') {
    throw new Error('EphemeralCardVault instance is required');
  }
  const allowSet = new Set(
    (Array.isArray(allowedIframeOrigins) ? allowedIframeOrigins : [])
      .map(normalizeOrigin)
      .filter(Boolean)
  );
  if (allowSet.size === 0) {
    throw new Error('Refusing PCI injection: empty allowedIframeOrigins');
  }

  return vault.withSensitiveFieldsOnce(cardHandleId, async (fields) => {
    const requiredOriginRaw = expectedMerchantOrigin || fields.merchantOrigin || '';
    if (requiredOriginRaw) {
      const expectedTopOrigin = normalizeOrigin(requiredOriginRaw);
      const topRaw = typeof page.url === 'function' ? page.url() : page.url;
      const actualTopOrigin = normalizeOrigin(topRaw);
      if (!expectedTopOrigin || !actualTopOrigin || actualTopOrigin !== expectedTopOrigin) {
        throw new Error(
          `SECURITY HALT: Top-frame page origin '${actualTopOrigin || 'missing'}' does not match mandate merchantOrigin '${expectedTopOrigin || requiredOriginRaw}'.`
        );
      }
    }

    const frames = page.frames();
    const trustedFrames = frames.filter((frame) => {
      const origin = normalizeOrigin(typeof frame.url === 'function' ? frame.url() : frame.url);
      return Boolean(origin && allowSet.has(origin));
    });
    if (trustedFrames.length === 0) {
      throw new Error(
        `SECURITY HALT: No frame matched allowlisted PCI iframe origins (${Array.from(allowSet).join(', ')}). Refusing top-frame PAN injection.`
      );
    }

    const expCombined = `${fields.expMonth}/${String(fields.expYear).slice(-2)}`;
    const filledFields = [];

    for (const frame of trustedFrames) {
      const frameOrigin = normalizeOrigin(typeof frame.url === 'function' ? frame.url() : frame.url);
      try {
        const panLoc = await frame.$(fieldSelectors.pan);
        if (panLoc) {
          await panLoc.fill(fields.pan);
          filledFields.push({ field: 'pan', frameOrigin });
        }
        const expLoc = await frame.$(fieldSelectors.expiry);
        if (expLoc) {
          await expLoc.fill(expCombined);
          filledFields.push({ field: 'expiry', frameOrigin });
        }
        const cvvLoc = await frame.$(fieldSelectors.cvv);
        if (cvvLoc) {
          await cvvLoc.fill(fields.cvv);
          filledFields.push({ field: 'cvv', frameOrigin });
        }
      } catch (err) {
        throw new Error(`PCI iframe fill failed cleanly: ${scrubCardData(err?.message || String(err))}`);
      }
    }

    if (filledFields.length === 0) {
      throw new Error('No card input selectors matched inside allowlisted PCI iframes');
    }

    return scrubCardData({
      injected: true,
      last4: fields.last4,
      filledCount: filledFields.length,
      frames: Array.from(new Set(filledFields.map((f) => f.frameOrigin))),
    });
  });
}
