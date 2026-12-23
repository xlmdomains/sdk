/**
 * @xlmdomains/card-adapter/scrubber
 * Recursive secret, Luhn PAN, CVV/CVC, issuer API key, and Stellar S-seed scrubber.
 */

const SENSITIVE_PAN_KEYS = /^(?:pan|card_?number|primary_?account_?number|account_?number)$/i;
const SENSITIVE_CVV_KEYS = /^(?:cvv|cvc|cvv2|cid|security_?code|card_?pin)$/i;
const SENSITIVE_KEY_NAMES = /^(?:api[_-]?key|client[_-]?secret|webhook[_-]?secret|authorization|secret[_-]?key|bearer|private[_-]?key)$/i;

/**
 * Validate digit string using Luhn checksum.
 * @param {string} rawDigits
 * @returns {boolean}
 */
export function passesLuhn(rawDigits) {
  const digits = String(rawDigits || '').replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (dbl) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

/**
 * Scrub secrets, Luhn PANs, and CVVs from a plain string.
 * @param {string} text
 * @returns {string}
 */
export function scrubString(text) {
  return String(text)
    .replace(/\bS[A-Z2-7]{55}\b/g, '[REDACTED_STELLAR_SECRET]')
    .replace(/\b(?:sk|rk|pk|whsec)_(?:live|test)_[A-Za-z0-9_-]{12,}\b/g, '[REDACTED_ISSUER_KEY]')
    .replace(/\b(?:whsec|lithic|rain|privacy|wirex|navoka|marqeta)_[A-Za-z0-9_-]{16,}\b/gi, '[REDACTED_ISSUER_KEY]')
    .replace(/(["']?(?:pan|card_?number|primary_?account_?number)["']?\s*[:=]\s*["']?)(\d[\d\s-]{11,21}\d)(["']?)/gi, '$1[REDACTED_CARD_PAN]$3')
    .replace(/(["']?(?:cvv|cvc|cvv2|cid|security_?code|card_?pin)["']?\s*[:=]\s*["']?)\d{3,4}(["']?)/gi, '$1[REDACTED_CVV]$2')
    .replace(
      /\b(?:\d[\d\s-]{11,21}\d)\b/g,
      (match) => (passesLuhn(match) ? '[REDACTED_CARD_PAN]' : match)
    );
}

/**
 * Recursively scrub PANs, CVVs, issuer API keys, and Stellar S... secrets from arbitrary values.
 * @param {unknown} input
 * @param {WeakSet<object>} [seen]
 * @returns {unknown}
 */
export function scrubCardData(input, seen = new WeakSet()) {
  if (input === null || input === undefined) return input;
  if (typeof input === 'string') return scrubString(input);
  if (typeof input !== 'object') return input;
  if (Buffer.isBuffer(input) || ArrayBuffer.isView(input) || input instanceof ArrayBuffer) return '[REDACTED_BUFFER]';
  if (input instanceof Error) {
    return {
      name: input.name,
      message: scrubString(input.message || ''),
    };
  }
  if (seen.has(input)) return '[CIRCULAR]';
  seen.add(input);

  if (Array.isArray(input)) {
    return input.map((item) => scrubCardData(item, seen));
  }

  const out = {};
  for (const [k, v] of Object.entries(input)) {
    if (SENSITIVE_PAN_KEYS.test(k)) {
      out[k] = '[REDACTED_CARD_PAN]';
    } else if (SENSITIVE_CVV_KEYS.test(k)) {
      out[k] = '[REDACTED_CVV]';
    } else if (SENSITIVE_KEY_NAMES.test(k)) {
      out[k] = '[REDACTED_ISSUER_KEY]';
    } else {
      out[k] = scrubCardData(v, seen);
    }
  }
  return out;
}
