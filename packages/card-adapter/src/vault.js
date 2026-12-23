/**
 * @xlmdomains/card-adapter/vault
 * Ephemeral in-RAM Buffer vault holding raw cardholder PAN/CVV strictly behind
 * opaque cardHandleIds with mandatory Buffer.fill(0) zeroization on consume/expire/dispose.
 */
import crypto from 'node:crypto';

export class EphemeralCardVault {
  constructor({ defaultTtlMs = 5 * 60 * 1000 } = {}) {
    this.defaultTtlMs = Number(defaultTtlMs);
    const _store = new Map();

    const _zeroRecord = (rec) => {
      if (!rec) return;
      if (Buffer.isBuffer(rec.panBuf)) rec.panBuf.fill(0);
      if (Buffer.isBuffer(rec.cvvBuf)) rec.cvvBuf.fill(0);
      rec.consumed = true;
    };

    this.store = ({
      pan,
      cvv,
      expMonth,
      expYear,
      brand = 'unknown',
      externalCardId = '',
      merchantOrigin = '',
      ttlMs = this.defaultTtlMs,
      nowMs = Date.now(),
    }) => {
      const cleanPan = String(pan || '').replace(/\D/g, '');
      const cleanCvv = String(cvv || '').replace(/\D/g, '');
      if (cleanPan.length < 13 || cleanPan.length > 19) {
        throw new Error('Invalid PAN stored into EphemeralCardVault');
      }
      if (cleanCvv.length < 3 || cleanCvv.length > 4) {
        throw new Error('Invalid CVV stored into EphemeralCardVault');
      }
      const handleId = `card_hdl_${crypto.randomBytes(16).toString('hex')}`;
      const record = {
        handleId,
        panBuf: Buffer.from(cleanPan, 'utf8'),
        cvvBuf: Buffer.from(cleanCvv, 'utf8'),
        last4: cleanPan.slice(-4),
        expMonth: String(expMonth || '').padStart(2, '0'),
        expYear: String(expYear || ''),
        brand: String(brand || 'card'),
        externalCardId: String(externalCardId || ''),
        merchantOrigin: String(merchantOrigin || ''),
        expiresAtMs: Number(nowMs) + Number(ttlMs),
        consumed: false,
      };
      _store.set(handleId, record);
      return this.getSummary(handleId, nowMs);
    };

    this.getSummary = (handleId, nowMs = Date.now()) => {
      const rec = _store.get(handleId);
      if (!rec) return null;
      if (Number(nowMs) > rec.expiresAtMs) {
        _zeroRecord(rec);
        _store.delete(handleId);
        return null;
      }
      return {
        cardHandleId: rec.handleId,
        last4: rec.last4,
        expMonth: rec.expMonth,
        expYear: rec.expYear,
        brand: rec.brand,
        externalCardId: rec.externalCardId || null,
        expiresAtMs: rec.expiresAtMs,
        consumed: rec.consumed,
      };
    };

    /**
     * Strictly for host-side PCI iframe injection; caller receives an internal callback
     * and the Buffer is zeroized inside `finally`. Never return raw strings outside the host.
     */
    this.withSensitiveFieldsOnce = async (handleId, fn, nowMs = Date.now()) => {
      const rec = _store.get(handleId);
      if (!rec) {
        throw new Error(`Unknown or expired cardHandleId '${handleId}'`);
      }
      if (rec.consumed) {
        throw new Error(`cardHandleId '${handleId}' has already been consumed/zeroized`);
      }
      if (Number(nowMs) > rec.expiresAtMs) {
        _zeroRecord(rec);
        _store.delete(handleId);
        throw new Error(`cardHandleId '${handleId}' has expired`);
      }
      try {
        return await fn({
          pan: rec.panBuf.toString('utf8'),
          cvv: rec.cvvBuf.toString('utf8'),
          expMonth: rec.expMonth,
          expYear: rec.expYear,
          last4: rec.last4,
          brand: rec.brand,
          merchantOrigin: rec.merchantOrigin,
        });
      } finally {
        _zeroRecord(rec);
        _store.delete(handleId);
      }
    };

    this.revoke = (handleId) => {
      const rec = _store.get(handleId);
      if (!rec) return false;
      _zeroRecord(rec);
      _store.delete(handleId);
      return true;
    };

    this.dispose = () => {
      for (const rec of _store.values()) {
        _zeroRecord(rec);
      }
      _store.clear();
    };

    this._inspectBufferZeroedForTest = (handleId) => {
      const rec = _store.get(handleId);
      if (!rec) return true;
      return rec.panBuf.every((b) => b === 0) && rec.cvvBuf.every((b) => b === 0);
    };
  }
}
