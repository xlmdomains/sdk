/**
 * @xlmdomains/card-adapter/mandate
 * RFC 8785 JSON Canonicalization (JCS), Ed25519 Purchase Mandate signing/verification,
 * single-use mandateId nullifier tracking, and rolling 24h ShadowFiatSpendLedger.
 */
import crypto from 'node:crypto';

/**
 * RFC 8785 deterministic JSON Canonicalization Scheme (JCS).
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJcs(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      throw new Error('Non-finite numbers are invalid in RFC 8785 JCS');
    }
    return JSON.stringify(value);
  }
  if (typeof value === 'bigint') {
    return JSON.stringify(value.toString());
  }
  if (Array.isArray(value)) {
    return `[${value.map((el) => (el === undefined ? 'null' : canonicalizeJcs(el))).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined && typeof value[k] !== 'function' && typeof value[k] !== 'symbol')
      .sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(value[k])}`);
    return `{${parts.join(',')}}`;
  }
  return 'null';
}

/**
 * Sign an AP2-style off-chain card Purchase Mandate using an Ed25519 private key.
 * @param {Object} mandateBody
 * @param {crypto.KeyObject|string} privateKey
 * @returns {Object}
 */
export function signPurchaseMandate(mandateBody, privateKey) {
  if (!mandateBody || typeof mandateBody !== 'object') {
    throw new Error('Mandate payload object is required');
  }
  const cleanPayload = {
    mandateId: String(mandateBody.mandateId || crypto.randomUUID()),
    agentDomain: String(mandateBody.agentDomain || '').trim(),
    merchantDomain: String(mandateBody.merchantDomain || '').trim(),
    merchantOrigin: String(mandateBody.merchantOrigin || '').trim(),
    currency: String(mandateBody.currency || 'USD').toUpperCase(),
    maxAmountCents: Math.trunc(Number(mandateBody.maxAmountCents)),
    expiresAtMs: Number(mandateBody.expiresAtMs),
    issuedAtMs: Number(mandateBody.issuedAtMs || Date.now()),
  };
  if (!Number.isInteger(cleanPayload.maxAmountCents) || cleanPayload.maxAmountCents <= 0) {
    throw new Error('Mandate maxAmountCents must be a positive integer');
  }
  if (!Number.isFinite(cleanPayload.expiresAtMs) || cleanPayload.expiresAtMs <= cleanPayload.issuedAtMs) {
    throw new Error('Mandate expiresAtMs must be after issuedAtMs');
  }

  const canonical = canonicalizeJcs(cleanPayload);
  const signature = crypto.sign(null, Buffer.from(canonical, 'utf8'), privateKey).toString('base64');
  return { payload: cleanPayload, signature };
}

/**
 * Verify a signed Purchase Mandate against expiry, merchant origin/domain, amount, and single-use nullifier.
 */
export function verifyPurchaseMandate(
  signedMandate,
  publicKey,
  {
    amountCents,
    merchantOrigin = '',
    merchantDomain = '',
    nullifierSet = null,
    consume = true,
    nowMs = Date.now(),
  } = {}
) {
  if (!signedMandate?.payload || !signedMandate?.signature) {
    throw new Error('Malformed Purchase Mandate: missing payload or signature');
  }
  const { payload, signature } = signedMandate;
  if (!payload.mandateId || typeof payload.mandateId !== 'string') {
    throw new Error('Malformed Purchase Mandate: missing mandateId');
  }

  const canonical = canonicalizeJcs(payload);
  const sigBytes = Buffer.from(String(signature), 'base64');
  const validSig = crypto.verify(null, Buffer.from(canonical, 'utf8'), publicKey, sigBytes);
  if (!validSig) {
    throw new Error('SECURITY HALT: Purchase Mandate Ed25519 signature verification failed');
  }

  if (Number(nowMs) > Number(payload.expiresAtMs)) {
    throw new Error('Purchase Mandate has expired');
  }

  if (nullifierSet && nullifierSet.has(payload.mandateId)) {
    throw new Error(`SECURITY HALT: Purchase Mandate replay rejected (mandateId=${payload.mandateId})`);
  }

  const reqCents = Math.trunc(Number(amountCents));
  if (!Number.isInteger(reqCents) || reqCents <= 0 || reqCents > Number(payload.maxAmountCents)) {
    throw new Error(
      `Purchase Mandate cap exceeded: requested ${reqCents} cents > limit ${payload.maxAmountCents} cents`
    );
  }

  if (payload.merchantOrigin) {
    if (!merchantOrigin) {
      throw new Error('SECURITY HALT: Mandate requires merchantOrigin context for verification');
    }
    const expectedOrigin = new URL(payload.merchantOrigin).origin;
    const actualOrigin = new URL(merchantOrigin).origin;
    if (expectedOrigin !== actualOrigin) {
      throw new Error(`Purchase Mandate merchantOrigin mismatch: ${actualOrigin} != ${expectedOrigin}`);
    }
  }
  if (payload.merchantDomain) {
    if (!merchantDomain) {
      throw new Error('SECURITY HALT: Mandate requires merchantDomain context for verification');
    }
    if (payload.merchantDomain !== merchantDomain) {
      throw new Error(`Purchase Mandate merchantDomain mismatch: ${merchantDomain} != ${payload.merchantDomain}`);
    }
  }

  if (consume && nullifierSet) {
    nullifierSet.add(payload.mandateId);
  }
  return { verified: true, payload };
}

/**
 * Rolling 24-hour non-custodial shadow ledger enforcing hard fiat spend ceilings across cards.
 */
export class ShadowFiatSpendLedger {
  constructor({ dailyCapCents = 25_000, windowMs = 24 * 60 * 60 * 1000 } = {}) {
    this.dailyCapCents = Math.trunc(Number(dailyCapCents));
    if (!Number.isInteger(this.dailyCapCents) || this.dailyCapCents <= 0) {
      throw new Error('dailyCapCents must be a positive integer');
    }
    this.windowMs = Number(windowMs);
    this._entries = [];
  }

  _prune(nowMs) {
    const cutoff = nowMs - this.windowMs;
    this._entries = this._entries.filter((e) => e.tsMs > cutoff);
  }

  getSpentCents(nowMs = Date.now()) {
    this._prune(nowMs);
    return this._entries.reduce((acc, e) => acc + e.cents, 0);
  }

  getRemainingCents(nowMs = Date.now()) {
    const spent = this.getSpentCents(nowMs);
    return Math.max(0, this.dailyCapCents - spent);
  }

  reserve(cents, refId, nowMs = Date.now()) {
    const amt = Math.trunc(Number(cents));
    if (!Number.isInteger(amt) || amt <= 0) {
      throw new Error('Spend reservation cents must be a positive integer');
    }
    const spent = this.getSpentCents(nowMs);
    if (spent + amt > this.dailyCapCents) {
      throw new Error(
        `ShadowFiatSpendLedger cap exceeded: spent=${spent} + req=${amt} > dailyCapCents=${this.dailyCapCents}`
      );
    }
    const entryRefId = String(refId || '');
    this._entries.push({ cents: amt, refId: entryRefId, tsMs: nowMs });
    return { spentCents: spent + amt, remainingDailyCents: this.dailyCapCents - (spent + amt) };
  }

  release(refId) {
    const targetRefId = String(refId || '');
    if (!targetRefId) return false;
    const idx = this._entries.findLastIndex((e) => e.refId === targetRefId);
    if (idx === -1) return false;
    this._entries.splice(idx, 1);
    return true;
  }
}
