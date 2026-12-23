/**
 * Zero-Trust Canister Health Telemetry (`@xlmdomains/checkout/telemetry`).
 * Combines:
 *   1. Public IC Dashboard API v3 (zero controller auth),
 *   2. Soroban-Direct Vault V4 Yield Backing (`Registry` -> `XLD_SAC` -> `Vault::convert_to_assets`,
 *      with ZERO internal platform canister IDs and ZERO backend canister cycle burn),
 *   3. Opt-in IC Blackhole Canister (`e3mmv-5qaaa-aaaah-aadma-cai::canister_status`) via a
 *      zero-dependency Edge-safe pure-JS CBOR/Candid client (or caller-supplied `icpAgent`),
 *   4. Deterministic CMC cycles minting account identifier (`deriveCmcDepositAccount`).
 */
import { Address, nativeToScVal, scValToNative, TransactionBuilder, Contract, Account, xdr } from '@stellar/stellar-sdk/base';
import {
  DEFAULT_HOST_URL,
  DEFAULT_RPC_URLS,
  IC_BLACKHOLE_CANISTER_ID,
  MAINNET_PASSPHRASE,
  REGISTRY_CONTRACT_ID,
  VAULT_CONTRACT_ID,
  XLD_SAC_ID,
  XlmCheckoutError,
  computeNodeAsync,
  formatUnitsToDecimal,
  normalizeDomainInput,
} from './shared.js';
import { createSorobanRpcClient } from './server.js';

const CANISTER_PRINCIPAL_RE = /^[a-z0-9]{5}(?:-[a-z0-9]{5}){3,4}-cai$/;
const CYCLES_MINTING_CANISTER_ID = 'rkp4c-7iaaa-aaaaa-aaaca-cai';
const IC_API_V3_BASE = 'https://ic-api.internetcomputer.org/api/v3/canisters';
const IC_BOUNDARY_BASE = 'https://icp-api.io';

// Pure-JS Base32 decoder & Principal text -> raw bytes (RFC 4648 lowercase no-padding + CRC32 verify)
const B32_ALPHA = 'abcdefghijklmnopqrstuvwxyz234567';
const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function principalTextToBytes(text) {
  const clean = String(text || '').trim().toLowerCase().replace(/-/g, '');
  if (!clean) throw new XlmCheckoutError('INVALID_CANISTER_ID', 'Empty IC principal');
  let bits = 0;
  let val = 0;
  const raw = [];
  for (let i = 0; i < clean.length; i++) {
    const idx = B32_ALPHA.indexOf(clean[i]);
    if (idx < 0) throw new XlmCheckoutError('INVALID_CANISTER_ID', `Malformed IC principal character '${clean[i]}'`);
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      raw.push((val >>> bits) & 0xff);
    }
  }
  if (raw.length < 4) throw new XlmCheckoutError('INVALID_CANISTER_ID', 'IC principal too short');
  const bytes = new Uint8Array(raw);
  const checksum = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  const body = bytes.subarray(4);
  if (crc32(body) !== checksum) {
    throw new XlmCheckoutError('INVALID_CANISTER_ID', `Invalid IC principal CRC32 checksum: ${text}`);
  }
  return body;
}

export function principalBytesToText(bytes) {
  const body = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const cs = crc32(body);
  const full = new Uint8Array(4 + body.length);
  full[0] = (cs >>> 24) & 0xff;
  full[1] = (cs >>> 16) & 0xff;
  full[2] = (cs >>> 8) & 0xff;
  full[3] = cs & 0xff;
  full.set(body, 4);
  let out = '';
  let bits = 0;
  let val = 0;
  for (let i = 0; i < full.length; i++) {
    val = (val << 8) | full[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32_ALPHA[(val >>> bits) & 0x1f];
    }
  }
  if (bits > 0) out += B32_ALPHA[(val << (5 - bits)) & 0x1f];
  return out.match(/.{1,5}/g).join('-');
}

// Pure-JS FIPS 180-4 SHA-224 (required for ICP AccountIdentifier in Workers/browsers without WebCrypto SHA-224)
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha224(inputBytes) {
  const bytes = inputBytes instanceof Uint8Array ? inputBytes : new Uint8Array(inputBytes);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes, 0);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0xc1059ed8, h1 = 0x367cd507, h2 = 0x3070dd17, h3 = 0xf70e5939;
  let h4 = 0xffc00b31, h5 = 0x68581511, h6 = 0x64f98fa7, h7 = 0xbefa4fa4;
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ ((~e) & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(28);
  const outDv = new DataView(out.buffer);
  outDv.setUint32(0, h0, false); outDv.setUint32(4, h1, false); outDv.setUint32(8, h2, false); outDv.setUint32(12, h3, false);
  outDv.setUint32(16, h4, false); outDv.setUint32(20, h5, false); outDv.setUint32(24, h6, false);
  return out;
}

/**
 * Derive the deterministic Cycles Minting Canister (CMC) ICP deposit AccountIdentifier hex
 * for refueling any target canister via ICP -> cycles conversion (`memo = 0x50555054`).
 */
export function deriveCmcDepositAccount(canisterId) {
  const cleanId = String(canisterId || '').trim().toLowerCase();
  if (!CANISTER_PRINCIPAL_RE.test(cleanId)) {
    throw new XlmCheckoutError('INVALID_CANISTER_ID', `Invalid ICP canister principal: '${canisterId}'`);
  }
  const cmcBytes = principalTextToBytes(CYCLES_MINTING_CANISTER_ID);
  const targetBytes = principalTextToBytes(cleanId);
  const subaccount = new Uint8Array(32);
  subaccount[0] = targetBytes.length;
  subaccount.set(targetBytes.subarray(0, Math.min(targetBytes.length, 31)), 1);

  const prefix = new TextEncoder().encode('\x0Aaccount-id');
  const preimage = new Uint8Array(prefix.length + cmcBytes.length + subaccount.length);
  preimage.set(prefix, 0);
  preimage.set(cmcBytes, prefix.length);
  preimage.set(subaccount, prefix.length + cmcBytes.length);

  const hash28 = sha224(preimage);
  const cs = crc32(hash28);
  const accountId = new Uint8Array(32);
  accountId[0] = (cs >>> 24) & 0xff;
  accountId[1] = (cs >>> 16) & 0xff;
  accountId[2] = (cs >>> 8) & 0xff;
  accountId[3] = cs & 0xff;
  accountId.set(hash28, 4);
  return Array.from(accountId, (b) => b.toString(16).padStart(2, '0')).join('');
}

// ── Lightweight Edge CBOR Encoder/Decoder + Candid CanisterStatus Codec ────────

function cborPushHeader(out, major, len) {
  const m = major << 5;
  const n = typeof len === 'bigint' ? len : BigInt(len);
  if (n < 24n) {
    out.push(m | Number(n));
  } else if (n < 0x100n) {
    out.push(m | 24, Number(n));
  } else if (n < 0x10000n) {
    out.push(m | 25, Number((n >> 8n) & 0xffn), Number(n & 0xffn));
  } else if (n < 0x100000000n) {
    out.push(m | 26, Number((n >> 24n) & 0xffn), Number((n >> 16n) & 0xffn), Number((n >> 8n) & 0xffn), Number(n & 0xffn));
  } else {
    out.push(
      m | 27,
      Number((n >> 56n) & 0xffn), Number((n >> 48n) & 0xffn), Number((n >> 40n) & 0xffn), Number((n >> 32n) & 0xffn),
      Number((n >> 24n) & 0xffn), Number((n >> 16n) & 0xffn), Number((n >> 8n) & 0xffn), Number(n & 0xffn)
    );
  }
}

function encodeCborValue(val, out = [], wrapSelfDescribe = false) {
  if (wrapSelfDescribe) out.push(0xd9, 0xd9, 0xf7);
  if (typeof val === 'string') {
    const b = new TextEncoder().encode(val);
    cborPushHeader(out, 3, b.length);
    for (let i = 0; i < b.length; i++) out.push(b[i]);
  } else if (typeof val === 'number' || typeof val === 'bigint') {
    cborPushHeader(out, 0, val);
  } else if (val instanceof Uint8Array) {
    cborPushHeader(out, 2, val.length);
    for (let i = 0; i < val.length; i++) out.push(val[i]);
  } else if (Array.isArray(val)) {
    cborPushHeader(out, 4, val.length);
    for (const item of val) encodeCborValue(item, out);
  } else if (val && typeof val === 'object') {
    const entries = Object.entries(val).filter(([, v]) => v !== undefined);
    cborPushHeader(out, 5, entries.length);
    for (const [k, v] of entries) {
      encodeCborValue(k, out);
      encodeCborValue(v, out);
    }
  }
  return out instanceof Uint8Array ? out : new Uint8Array(out);
}

function decodeCbor(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let pos = 0;
  function readLen(ai) {
    if (ai < 24) return ai;
    if (ai === 24) return b[pos++];
    if (ai === 25) { const v = dv.getUint16(pos, false); pos += 2; return v; }
    if (ai === 26) { const v = dv.getUint32(pos, false); pos += 4; return v; }
    if (ai === 27) { const v = dv.getBigUint64(pos, false); pos += 8; return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v; }
    if (ai === 31) return Infinity;
    throw new Error(`Unsupported CBOR additional info ${ai}`);
  }
  function next() {
    const hdr = b[pos++];
    const major = hdr >> 5;
    const ai = hdr & 0x1f;
    if (major === 6) { readLen(ai); return next(); }
    if (major === 0) return readLen(ai);
    if (major === 1) { const n = readLen(ai); return typeof n === 'bigint' ? -1n - n : -1 - n; }
    if (major === 2) {
      const len = readLen(ai);
      if (len === Infinity) {
        const chunks = [];
        while (b[pos] !== 0xff) chunks.push(next());
        pos++;
        const total = chunks.reduce((s, c) => s + c.length, 0);
        const merged = new Uint8Array(total);
        let o = 0;
        for (const c of chunks) { merged.set(c, o); o += c.length; }
        return merged;
      }
      const slice = b.subarray(pos, pos + Number(len));
      pos += Number(len);
      return slice;
    }
    if (major === 3) {
      const len = Number(readLen(ai));
      const str = new TextDecoder().decode(b.subarray(pos, pos + len));
      pos += len;
      return str;
    }
    if (major === 4) {
      const len = readLen(ai);
      const arr = [];
      if (len === Infinity) { while (b[pos] !== 0xff) arr.push(next()); pos++; }
      else { for (let i = 0; i < Number(len); i++) arr.push(next()); }
      return arr;
    }
    if (major === 5) {
      const len = readLen(ai);
      const obj = {};
      if (len === Infinity) { while (b[pos] !== 0xff) { const k = next(); obj[String(k)] = next(); } pos++; }
      else { for (let i = 0; i < Number(len); i++) { const k = next(); obj[String(k)] = next(); } }
      return obj;
    }
    if (major === 7) {
      if (ai === 20) return false;
      if (ai === 21) return true;
      if (ai === 22 || ai === 23) return null;
    }
    throw new Error(`Unsupported CBOR major ${major}`);
  }
  return next();
}

function hashTreeLookup(node, pathSegments) {
  if (!Array.isArray(node) || node.length === 0) return null;
  const tag = Number(node[0]);
  if (tag === 0 || tag === 4) return null; // Empty or Pruned
  if (tag === 3) return pathSegments.length === 0 ? node[1] : null; // Leaf
  if (tag === 1) { // Fork
    return hashTreeLookup(node[1], pathSegments) ?? hashTreeLookup(node[2], pathSegments);
  }
  if (tag === 2) { // Labeled
    if (pathSegments.length === 0) return null;
    const labelBytes = node[1] instanceof Uint8Array ? node[1] : new Uint8Array(node[1]);
    const target = pathSegments[0];
    if (labelBytes.length !== target.length) return null;
    for (let i = 0; i < target.length; i++) if (labelBytes[i] !== target[i]) return null;
    return hashTreeLookup(node[2], pathSegments.slice(1));
  }
  return null;
}

function encodeUnsignedLeb128(n) {
  let v = BigInt(n);
  const out = [];
  do {
    let byte = Number(v & 0x7fn);
    v >>= 7n;
    if (v !== 0n) byte |= 0x80;
    out.push(byte);
  } while (v !== 0n);
  return new Uint8Array(out);
}

function idlHash(name) {
  let h = 0n;
  for (const byte of new TextEncoder().encode(name)) {
    h = (h * 223n + BigInt(byte)) % 0x100000000n;
  }
  return Number(h);
}

function encodeBlackholeStatusArg(canisterId) {
  const pBytes = principalTextToBytes(canisterId);
  const out = [0x44, 0x49, 0x44, 0x4c, 0x01, 0x6c, 0x01]; // DIDL, 1 type: record(0x6c), 1 field
  out.push(...encodeUnsignedLeb128(idlHash('canister_id')));
  out.push(0x6e); // principal
  out.push(0x01, 0x00); // 1 arg of type index 0
  out.push(0x01); // principal present
  out.push(...encodeUnsignedLeb128(pBytes.length));
  out.push(...pBytes);
  return new Uint8Array(out);
}

async function computeIcRequestId(content) {
  async function sha256(bytes) {
    return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
  }
  async function hashVal(v) {
    if (typeof v === 'string') return sha256(new TextEncoder().encode(v));
    if (v instanceof Uint8Array) return sha256(v);
    if (typeof v === 'number' || typeof v === 'bigint') return sha256(encodeUnsignedLeb128(v));
    throw new Error('Unsupported IC request field');
  }
  const pairs = [];
  for (const [k, v] of Object.entries(content)) {
    if (v === undefined) continue;
    pairs.push([await hashVal(k), await hashVal(v)]);
  }
  pairs.sort((a, b) => {
    for (let i = 0; i < 32; i++) if (a[0][i] !== b[0][i]) return a[0][i] - b[0][i];
    return 0;
  });
  const concat = new Uint8Array(pairs.length * 64);
  for (let i = 0; i < pairs.length; i++) {
    concat.set(pairs[i][0], i * 64);
    concat.set(pairs[i][1], i * 64 + 32);
  }
  return sha256(concat);
}

// Candid DIDL decoder sufficient for `canister_status` reply record
export function decodeBlackholeCanisterStatus(replyBytesOrObj) {
  if (replyBytesOrObj && !(replyBytesOrObj instanceof Uint8Array) && !ArrayBuffer.isView(replyBytesOrObj) && typeof replyBytesOrObj === 'object') {
    const r = replyBytesOrObj;
    const rawCycles = r.cycles !== undefined ? BigInt(r.cycles) : null;
    const burnRate = r.idle_cycles_burned_per_day !== undefined
      ? BigInt(r.idle_cycles_burned_per_day)
      : (r.idleCyclesBurnedPerDay !== undefined ? BigInt(r.idleCyclesBurnedPerDay) : null);
    const statusKey = typeof r.status === 'string' ? r.status : Object.keys(r.status || { running: null })[0];
    return {
      status: statusKey || 'running',
      cycles: rawCycles !== null ? rawCycles.toString() : null,
      cyclesTC: rawCycles !== null ? Number(rawCycles) / 1e12 : null,
      memorySizeBytes: r.memory_size !== undefined ? Number(r.memory_size) : (r.memorySizeBytes ?? null),
      idleCyclesBurnedPerDay: burnRate !== null ? burnRate.toString() : null,
      freezingThresholdSec: r.settings?.freezing_threshold !== undefined ? Number(r.settings.freezing_threshold) : (r.freezingThresholdSec ?? null),
      controllers: Array.isArray(r.settings?.controllers) ? r.settings.controllers.map((c) => (typeof c === 'string' ? c : c?.toText?.() || String(c))) : (r.controllers || []),
      moduleHash: typeof r.module_hash === 'string' ? r.module_hash : (r.moduleHash || null),
    };
  }

  const b = replyBytesOrObj instanceof Uint8Array ? replyBytesOrObj : new Uint8Array(replyBytesOrObj);
  if (b.length < 6 || b[0] !== 0x44 || b[1] !== 0x49 || b[2] !== 0x44 || b[3] !== 0x4c) {
    throw new XlmCheckoutError('INVALID_CANDID_REPLY', 'Missing DIDL magic header in Blackhole reply');
  }
  let pos = 4;
  function readUleb() {
    let res = 0n, shift = 0n;
    while (true) {
      const byte = b[pos++];
      res |= BigInt(byte & 0x7f) << shift;
      if ((byte & 0x80) === 0) break;
      shift += 7n;
    }
    return res;
  }
  function readSlebNum() {
    let res = 0, shift = 0, byte;
    do {
      byte = b[pos++];
      res |= (byte & 0x7f) << shift;
      shift += 7;
    } while ((byte & 0x80) !== 0);
    if (shift < 32 && (byte & 0x40) !== 0) res |= (~0 << shift);
    return res;
  }
  const typeCount = Number(readUleb());
  const types = [];
  for (let i = 0; i < typeCount; i++) {
    const opcode = readSlebNum();
    if (opcode === -18 || opcode === -19 || opcode === -20 || opcode === -21) {
      if (opcode === -18) types.push({ kind: 'opt', inner: readSlebNum() });
      else if (opcode === -19) types.push({ kind: 'vec', inner: readSlebNum() });
      else {
        const fc = Number(readUleb());
        const fields = [];
        for (let j = 0; j < fc; j++) fields.push({ hash: Number(readUleb()), type: readSlebNum() });
        types.push({ kind: opcode === -20 ? 'record' : 'variant', fields });
      }
    } else if (opcode === -22) {
      const ac = Number(readUleb()); for (let j = 0; j < ac; j++) readSlebNum();
      const rc = Number(readUleb()); for (let j = 0; j < rc; j++) readSlebNum();
      const mc = Number(readUleb()); for (let j = 0; j < mc; j++) readUleb();
      types.push({ kind: 'func' });
    } else if (opcode === -23) {
      const mc = Number(readUleb());
      for (let j = 0; j < mc; j++) { const ml = Number(readUleb()); pos += ml; readSlebNum(); }
      types.push({ kind: 'service' });
    } else {
      throw new XlmCheckoutError('INVALID_CANDID_REPLY', `Unsupported Candid type opcode ${opcode}`);
    }
  }
  const argCount = Number(readUleb());
  const argTypes = [];
  for (let i = 0; i < argCount; i++) argTypes.push(readSlebNum());

  function readVal(t) {
    if (t >= 0) {
      const def = types[t];
      if (!def) throw new Error(`Missing type ${t}`);
      if (def.kind === 'opt') {
        const present = b[pos++];
        return present === 1 ? readVal(def.inner) : null;
      }
      if (def.kind === 'vec') {
        const len = Number(readUleb());
        if (def.inner === -5) { // blob (vec nat8)
          const slice = b.subarray(pos, pos + len);
          pos += len;
          return slice;
        }
        const arr = [];
        for (let i = 0; i < len; i++) arr.push(readVal(def.inner));
        return arr;
      }
      if (def.kind === 'record') {
        const map = {};
        for (const f of def.fields) map[f.hash] = readVal(f.type);
        return map;
      }
      if (def.kind === 'variant') {
        const idx = Number(readUleb());
        const field = def.fields[idx];
        return { variantHash: field?.hash, value: field ? readVal(field.type) : null };
      }
      return null;
    }
    if (t === -1) return null; // null
    if (t === -2) return b[pos++] === 1; // bool
    if (t === -3) return readUleb(); // nat
    if (t === -5) return b[pos++]; // nat8
    if (t === -6) { const v = b[pos] | (b[pos + 1] << 8); pos += 2; return v; }
    if (t === -7 || t === -8) { const v = new DataView(b.buffer, b.byteOffset + pos, t === -7 ? 4 : 8); pos += (t === -7 ? 4 : 8); return t === -7 ? v.getUint32(0, true) : v.getBigUint64(0, true); }
    if (t === -15) { const l = Number(readUleb()); const s = new TextDecoder().decode(b.subarray(pos, pos + l)); pos += l; return s; }
    if (t === -16) { pos += Number(readUleb()); return null; } // reserved
    if (t === -24) {
      const pres = b[pos++];
      if (pres !== 1) return '';
      const l = Number(readUleb());
      const pb = b.subarray(pos, pos + l);
      pos += l;
      return principalBytesToText(pb);
    }
    throw new XlmCheckoutError('INVALID_CANDID_REPLY', `Unsupported Candid prim opcode ${t}`);
  }

  const root = readVal(argTypes[0]);
  const hStatus = idlHash('status');
  const hMem = idlHash('memory_size');
  const hCycles = idlHash('cycles');
  const hIdle = idlHash('idle_cycles_burned_per_day');
  const hMod = idlHash('module_hash');
  const hSettings = idlHash('settings');
  const hCtrl = idlHash('controllers');
  const hFreeze = idlHash('freezing_threshold');

  const statusHash = root[hStatus]?.variantHash;
  const statusStr = statusHash === idlHash('stopped') ? 'stopped' : statusHash === idlHash('stopping') ? 'stopping' : 'running';
  const rawCycles = root[hCycles] !== undefined ? BigInt(root[hCycles]) : null;
  const burnRate = root[hIdle] !== undefined ? BigInt(root[hIdle]) : null;
  const modBlob = root[hMod];
  const modHex = modBlob instanceof Uint8Array ? Array.from(modBlob, (x) => x.toString(16).padStart(2, '0')).join('') : null;
  const settings = root[hSettings] || {};
  return {
    status: statusStr,
    cycles: rawCycles !== null ? rawCycles.toString() : null,
    cyclesTC: rawCycles !== null ? Number(rawCycles) / 1e12 : null,
    memorySizeBytes: root[hMem] !== undefined ? Number(root[hMem]) : null,
    idleCyclesBurnedPerDay: burnRate !== null ? burnRate.toString() : null,
    freezingThresholdSec: settings[hFreeze] !== undefined ? Number(settings[hFreeze]) : null,
    controllers: Array.isArray(settings[hCtrl]) ? settings[hCtrl] : [],
    moduleHash: modHex,
  };
}

export async function queryBlackholeCanisterStatus(
  canisterId,
  {
    icpAgent = null,
    boundaryHost = IC_BOUNDARY_BASE,
    fetchImpl = globalThis.fetch,
    timeoutMs = 8000,
  } = {}
) {
  const cleanId = String(canisterId || '').trim().toLowerCase();
  if (!CANISTER_PRINCIPAL_RE.test(cleanId)) {
    throw new XlmCheckoutError('INVALID_CANISTER_ID', `Invalid ICP canister principal: '${canisterId}'`);
  }
  const arg = encodeBlackholeStatusArg(cleanId);

  if (icpAgent && typeof icpAgent.call === 'function') {
    const res = await icpAgent.call(IC_BLACKHOLE_CANISTER_ID, {
      methodName: 'canister_status',
      arg,
    });
    const decoded = decodeBlackholeCanisterStatus(res?.reply || res);
    return { ...decoded, certification: 'bls12-381-agent' };
  }

  const content = {
    request_type: 'call',
    sender: new Uint8Array([4]),
    ingress_expiry: BigInt(Date.now() + 240_000) * 1_000_000n,
    canister_id: principalTextToBytes(IC_BLACKHOLE_CANISTER_ID),
    method_name: 'canister_status',
    arg,
  };
  const requestId = await computeIcRequestId(content);
  const envelopeBytes = encodeCborValue({ content }, [], true);
  const v4Url = `${String(boundaryHost).replace(/\/+$/, '')}/api/v4/canister/${IC_BLACKHOLE_CANISTER_ID}/call`;
  const callRes = await fetchImpl(v4Url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/cbor' },
    body: envelopeBytes,
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!callRes.ok && callRes.status !== 202) {
    throw new XlmCheckoutError('BLACKHOLE_HTTP_ERROR', `Blackhole call returned HTTP ${callRes.status}`);
  }
  const buf = new Uint8Array(await callRes.arrayBuffer());
  const body = buf.length > 0 ? decodeCbor(buf) : null;
  let tree = body?.certificate ? decodeCbor(body.certificate)?.tree : null;

  if (!tree && (callRes.status === 202 || !body?.certificate)) {
    // Poll v3/read_state once/twice if boundary returned 202 async
    const readContent = {
      request_type: 'read_state',
      sender: new Uint8Array([4]),
      ingress_expiry: BigInt(Date.now() + 240_000) * 1_000_000n,
      paths: [[new TextEncoder().encode('request_status'), requestId]],
    };
    const readBytes = encodeCborValue({ content: readContent }, [], true);
    const rsUrl = `${String(boundaryHost).replace(/\/+$/, '')}/api/v3/canister/${IC_BLACKHOLE_CANISTER_ID}/read_state`;
    for (let i = 0; i < 3; i++) {
      await new Promise((r) => setTimeout(r, 900));
      const rsRes = await fetchImpl(rsUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/cbor' },
        body: readBytes,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!rsRes.ok) continue;
      const rsObj = decodeCbor(new Uint8Array(await rsRes.arrayBuffer()));
      const candTree = rsObj?.certificate ? decodeCbor(rsObj.certificate)?.tree : null;
      const stBuf = candTree ? hashTreeLookup(candTree, [new TextEncoder().encode('request_status'), requestId, new TextEncoder().encode('status')]) : null;
      const st = stBuf ? new TextDecoder().decode(stBuf) : '';
      if (st === 'replied' || st === 'rejected') {
        tree = candTree;
        break;
      }
    }
  }

  if (!tree) {
    throw new XlmCheckoutError('BLACKHOLE_NO_CERTIFICATE', 'IC Blackhole call did not return a certified reply tree');
  }
  const stBuf = hashTreeLookup(tree, [new TextEncoder().encode('request_status'), requestId, new TextEncoder().encode('status')]);
  const st = stBuf ? new TextDecoder().decode(stBuf) : '';
  if (st === 'rejected') {
    const rejBuf = hashTreeLookup(tree, [new TextEncoder().encode('request_status'), requestId, new TextEncoder().encode('reject_message')]);
    throw new XlmCheckoutError('BLACKHOLE_REJECTED', rejBuf ? new TextDecoder().decode(rejBuf) : 'Blackhole rejected canister_status');
  }
  const replyBytes = hashTreeLookup(tree, [new TextEncoder().encode('request_status'), requestId, new TextEncoder().encode('reply')]);
  if (!replyBytes) {
    throw new XlmCheckoutError('BLACKHOLE_NO_REPLY', 'Blackhole certificate missing reply bytes');
  }
  return { ...decodeBlackholeCanisterStatus(replyBytes), certification: 'boundary-tls' };
}

async function resolveSorobanTargetAndYieldBacking({
  targetDomain,
  canisterId,
  rpcUrls,
  registryId = REGISTRY_CONTRACT_ID,
  vaultId = VAULT_CONTRACT_ID,
  xldSacId = XLD_SAC_ID,
  networkPassphrase = MAINNET_PASSPHRASE,
  fetchImpl,
  estimatedApyPct = 4.2,
  usdPerTc = 1.37,
}) {
  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  let resolvedDomain = null;
  let ownerAddress = null;
  let boundCanisterId = canisterId || null;

  if (targetDomain) {
    const norm = normalizeDomainInput(targetDomain);
    resolvedDomain = norm.fullDomain;
    const node = await computeNodeAsync(norm.fullDomain);
    const ledgerKey = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({
        contract: new Address(registryId).toScAddress(),
        key: xdr.ScVal.scvVec([xdr.ScVal.scvSymbol('DomainRecord'), xdr.ScVal.scvBytes(node)]),
        durability: xdr.ContractDataDurability.persistent,
      })
    ).toXDR('base64');
    const res = await rpc.getLedgerEntries([ledgerKey]);
    const entryXdr = res?.entries?.[0]?.xdr;
    if (entryXdr) {
      const entry = xdr.LedgerEntryData.fromXDR(entryXdr, 'base64');
      const contractData = typeof entry.contractData === 'function' ? entry.contractData() : entry.contractData;
      const rawScVal = typeof contractData?.val === 'function' ? contractData.val() : contractData?.val;
      const val = rawScVal ? scValToNative(rawScVal) : null;
      ownerAddress = String(val?.owner || '').trim() || null;
      const recs = val?.records || {};
      const recObj = recs instanceof Map ? Object.fromEntries(recs.entries()) : recs;
      if (!boundCanisterId) {
        const cand = String(recObj?.canister_id || recObj?.icp || '').trim().toLowerCase();
        if (CANISTER_PRINCIPAL_RE.test(cand)) boundCanisterId = cand;
      }
    }
  }

  let yieldBacking = null;
  if (ownerAddress) {
    try {
      const dummy = new Account('GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF', '0');
      const balTx = new TransactionBuilder(dummy, { fee: '100', networkPassphrase })
        .addOperation(new Contract(xldSacId).call('balance', new Address(ownerAddress).toScVal()))
        .setTimeout(30)
        .build()
        .toXDR();
      const balSim = await rpc.simulateTransaction(balTx);
      const rawBalRetval = balSim?.results?.[0]?.xdr || balSim?.result?.retval;
      const xldRaw = rawBalRetval
        ? BigInt(scValToNative(typeof rawBalRetval === 'string' ? xdr.ScVal.fromXDR(rawBalRetval, 'base64') : rawBalRetval))
        : 0n;
      let ustryRaw = xldRaw;
      if (xldRaw > 0n) {
        const assetTx = new TransactionBuilder(dummy, { fee: '100', networkPassphrase })
          .addOperation(new Contract(vaultId).call('convert_to_assets', nativeToScVal(xldRaw, { type: 'i128' })))
          .setTimeout(30)
          .build()
          .toXDR();
        const assetSim = await rpc.simulateTransaction(assetTx);
        const rawAssetRetval = assetSim?.results?.[0]?.xdr || assetSim?.result?.retval;
        if (rawAssetRetval) {
          ustryRaw = BigInt(scValToNative(typeof rawAssetRetval === 'string' ? xdr.ScVal.fromXDR(rawAssetRetval, 'base64') : rawAssetRetval));
        }
      }
      const ustryUsd = Number(formatUnitsToDecimal(ustryRaw, 7));
      const estAnnualYieldUsd = ustryUsd * (estimatedApyPct / 100);
      const estAnnualTcCapacity = ustryUsd > 0 ? estAnnualYieldUsd / usdPerTc : 0;
      yieldBacking = {
        ownerAddress,
        xldShares: formatUnitsToDecimal(xldRaw, 7),
        ustryBackingUsd: ustryUsd.toFixed(2),
        estimatedAnnualYieldUsd: Number(estAnnualYieldUsd.toFixed(2)),
        estimatedAnnualTcCapacity: Number(estAnnualTcCapacity.toFixed(2)),
        note: 'Estimated from on-chain XLD balance and Vault V4 rate; variable yields are non-guaranteed.',
      };
    } catch {
      yieldBacking = { ownerAddress, note: 'On-chain Vault telemetry unavailable' };
    }
  }

  return { resolvedDomain, ownerAddress, canisterId: boundCanisterId, yieldBacking };
}

/**
 * Zero-trust ICP canister health & Vault yield-backing inspector.
 */
export async function getCanisterHealth({
  target = '',
  canisterId = '',
  useBlackhole = false,
  icpAgent = null,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  timeoutMs = 8000,
} = {}) {
  const cleanTarget = String(target || '').trim();
  const targetIsCid = CANISTER_PRINCIPAL_RE.test(cleanTarget.toLowerCase());
  const explicitCid = String(canisterId || (targetIsCid ? cleanTarget : '')).trim().toLowerCase();
  const targetDomain = !targetIsCid && cleanTarget ? cleanTarget : '';

  const sorobanInfo = await resolveSorobanTargetAndYieldBacking({
    targetDomain,
    canisterId: explicitCid,
    rpcUrls,
    fetchImpl,
  });
  const resolvedCid = sorobanInfo.canisterId;
  if (!resolvedCid || !CANISTER_PRINCIPAL_RE.test(resolvedCid)) {
    throw new XlmCheckoutError('MISSING_CANISTER_ID', `Could not resolve a valid ICP canister ID for '${target || canisterId}'`);
  }

  let dashboard = null;
  try {
    const res = await fetchImpl(`${IC_API_V3_BASE}/${encodeURIComponent(resolvedCid)}`, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.ok) dashboard = await res.json();
  } catch {
    dashboard = null;
  }

  const controllers = Array.isArray(dashboard?.controllers) ? dashboard.controllers : [];
  const blackholeOptInAvailable = controllers.includes(IC_BLACKHOLE_CANISTER_ID);
  let status = typeof dashboard?.enabled === 'boolean' ? (dashboard.enabled ? 'running' : 'stopped') : 'unknown';
  let moduleHash = dashboard?.module_hash || null;
  let cycles = null;
  let cyclesTC = null;
  let memorySizeBytes = null;
  let idleCyclesBurnedPerDay = null;
  let freezingThresholdSec = null;
  let estimatedRunwayDays = null;
  let certification = 'dashboard-v3';

  if (useBlackhole && (blackholeOptInAvailable || icpAgent)) {
    const bh = await queryBlackholeCanisterStatus(resolvedCid, { icpAgent, fetchImpl, timeoutMs });
    status = bh.status || status;
    moduleHash = bh.moduleHash || moduleHash;
    cycles = bh.cycles;
    cyclesTC = bh.cyclesTC;
    memorySizeBytes = bh.memorySizeBytes;
    idleCyclesBurnedPerDay = bh.idleCyclesBurnedPerDay;
    freezingThresholdSec = bh.freezingThresholdSec;
    certification = bh.certification;
    if (cycles && idleCyclesBurnedPerDay && BigInt(idleCyclesBurnedPerDay) > 0n) {
      estimatedRunwayDays = Math.floor(Number(BigInt(cycles) / BigInt(idleCyclesBurnedPerDay)));
    }
  }

  const cmcDepositAccount = deriveCmcDepositAccount(resolvedCid);
  const refuelTarget = sorobanInfo.resolvedDomain || resolvedCid;

  return {
    canisterId: resolvedCid,
    domain: sorobanInfo.resolvedDomain,
    status,
    subnetId: dashboard?.subnet_id || null,
    moduleHash,
    controllers,
    blackholeOptInAvailable,
    blackholeCanisterId: IC_BLACKHOLE_CANISTER_ID,
    cycles,
    cyclesTC,
    memorySizeBytes,
    idleCyclesBurnedPerDay,
    freezingThresholdSec,
    estimatedRunwayDays,
    certification,
    yieldBacking: sorobanInfo.yieldBacking,
    cmcDepositAccount,
    cmcMemoHex: '0x50555054',
    refuelUrl: `${DEFAULT_HOST_URL}?refuel=${encodeURIComponent(refuelTarget)}`,
    fiatRefuelUrl: `${DEFAULT_HOST_URL}?refuel=${encodeURIComponent(refuelTarget)}&fiat=cycles`,
    disclaimer: 'Runway and yield-backing projections are mathematical estimates, not guarantees; cycles converted for compute are permanently consumed.',
  };
}
