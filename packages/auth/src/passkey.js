/**
 * Zero-dependency WebAuthn Passkey verification & domain-ownership enforcement (`@xlmdomains/auth/passkey`).
 * Uses WebCrypto (`crypto.subtle` ES256 P-256 & RS256) and works natively on Cloudflare Workers, Node 22+, and browsers.
 */
import { xdr } from '@stellar/stellar-sdk/base';
import {
  DEFAULT_RPC_URLS,
  DOMAIN_STATUS_EXPIRED,
  DOMAIN_STATUS_LOCKED,
  GRACE_PERIOD_SEC,
  MAINNET_PASSPHRASE,
  REGISTRY_CONTRACT_ID,
  SUBDOMAIN_COMMITMENT_TIER,
  XlmAuthError,
  base64UrlDecode,
  base64UrlEncode,
  bytesToHex,
  computeNodeAsync,
  concatBytes,
  constantTimeEqual,
  normalizeDomainInput,
  sha256Bytes,
} from './shared.js';
import {
  buildDomainRecordKeyB64,
  createSorobanRpcClient,
  decodeDomainRecordEntry,
} from './server.js';

const textEncoder = new TextEncoder();
const textDecoderUtf8 = new TextDecoder('utf-8', { fatal: true });
const MAX_CBOR_DEPTH = 8;
const MAX_CBOR_COLLECTION = 256;

function toBytes(input, label = 'bytes') {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  if (ArrayBuffer.isView(input)) {
    return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  }
  if (typeof input === 'string' && input.trim()) {
    return base64UrlDecode(input.trim());
  }
  throw new XlmAuthError('INVALID_WEBAUTHN_INPUT', `${label} must be a Uint8Array, ArrayBuffer, or base64url string`);
}

/**
 * Minimal strict CBOR decoder for WebAuthn attestationObject & COSE public keys.
 * Supports major types 0 (uint), 1 (negint), 2 (bstr), 3 (tstr), 4 (array), 5 (map -> Map), 7 (bool/null).
 * Rejects indefinite-length items and excessive nesting depth.
 * @param {Uint8Array} bytes
 * @param {number} [offset=0]
 * @param {number} [depth=0]
 * @returns {{ value: any, offset: number }}
 */
export function decodeCbor(bytes, offset = 0, depth = 0) {
  if (!(bytes instanceof Uint8Array)) {
    throw new XlmAuthError('INVALID_CBOR', 'CBOR input must be a Uint8Array');
  }
  if (depth > MAX_CBOR_DEPTH) {
    throw new XlmAuthError('INVALID_CBOR', 'CBOR nesting depth exceeds limit');
  }
  if (offset >= bytes.length) {
    throw new XlmAuthError('INVALID_CBOR', 'Unexpected end of CBOR input');
  }

  const initial = bytes[offset++];
  const major = initial >> 5;
  const ai = initial & 0x1f;
  if (ai === 31) {
    throw new XlmAuthError('INVALID_CBOR', 'Indefinite-length CBOR items are not permitted');
  }

  let val;
  if (ai < 24) {
    val = ai;
  } else if (ai === 24) {
    if (offset + 1 > bytes.length) throw new XlmAuthError('INVALID_CBOR', 'Truncated CBOR uint8');
    val = bytes[offset++];
    if (val < 24) throw new XlmAuthError('INVALID_CBOR', 'Non-canonical CBOR uint8 encoding');
  } else if (ai === 25) {
    if (offset + 2 > bytes.length) throw new XlmAuthError('INVALID_CBOR', 'Truncated CBOR uint16');
    val = (bytes[offset] << 8) | bytes[offset + 1];
    offset += 2;
    if (val <= 0xff) throw new XlmAuthError('INVALID_CBOR', 'Non-canonical CBOR uint16 encoding');
  } else if (ai === 26) {
    if (offset + 4 > bytes.length) throw new XlmAuthError('INVALID_CBOR', 'Truncated CBOR uint32');
    val = new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
    offset += 4;
    if (val <= 0xffff) throw new XlmAuthError('INVALID_CBOR', 'Non-canonical CBOR uint32 encoding');
  } else if (ai === 27) {
    if (offset + 8 > bytes.length) throw new XlmAuthError('INVALID_CBOR', 'Truncated CBOR uint64');
    const big = new DataView(bytes.buffer, bytes.byteOffset + offset, 8).getBigUint64(0, false);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new XlmAuthError('INVALID_CBOR', 'CBOR uint64 exceeds safe integer range');
    }
    if (big <= 0xffffffffn) throw new XlmAuthError('INVALID_CBOR', 'Non-canonical CBOR uint64 encoding');
    val = Number(big);
    offset += 8;
  } else {
    throw new XlmAuthError('INVALID_CBOR', `Unsupported CBOR additional info: ${ai}`);
  }

  if (major === 0) {
    return { value: val, offset };
  }
  if (major === 1) {
    return { value: -1 - val, offset };
  }
  if (major === 2) {
    if (offset + val > bytes.length) throw new XlmAuthError('INVALID_CBOR', 'Truncated CBOR bstr');
    const slice = bytes.slice(offset, offset + val);
    return { value: slice, offset: offset + val };
  }
  if (major === 3) {
    if (offset + val > bytes.length) throw new XlmAuthError('INVALID_CBOR', 'Truncated CBOR tstr');
    const slice = bytes.subarray(offset, offset + val);
    try {
      return { value: textDecoderUtf8.decode(slice), offset: offset + val };
    } catch {
      throw new XlmAuthError('INVALID_CBOR', 'Malformed UTF-8 inside CBOR tstr');
    }
  }
  if (major === 4) {
    if (val > MAX_CBOR_COLLECTION) throw new XlmAuthError('INVALID_CBOR', 'CBOR array too large');
    const arr = [];
    for (let i = 0; i < val; i++) {
      const item = decodeCbor(bytes, offset, depth + 1);
      arr.push(item.value);
      offset = item.offset;
    }
    return { value: arr, offset };
  }
  if (major === 5) {
    if (val > MAX_CBOR_COLLECTION) throw new XlmAuthError('INVALID_CBOR', 'CBOR map too large');
    const map = new Map();
    const seenKeys = new Set();
    for (let i = 0; i < val; i++) {
      const keyStart = offset;
      const k = decodeCbor(bytes, offset, depth + 1);
      const rawKeyHex = bytesToHex(bytes.subarray(keyStart, k.offset));
      if (seenKeys.has(rawKeyHex)) {
        throw new XlmAuthError('INVALID_CBOR', 'Duplicate CBOR map key');
      }
      seenKeys.add(rawKeyHex);
      const v = decodeCbor(bytes, k.offset, depth + 1);
      map.set(k.value, v.value);
      offset = v.offset;
    }
    return { value: map, offset };
  }
  if (major === 7) {
    if (ai === 20) return { value: false, offset };
    if (ai === 21) return { value: true, offset };
    if (ai === 22) return { value: null, offset };
    if (ai === 23) return { value: undefined, offset };
    throw new XlmAuthError('INVALID_CBOR', `Unsupported CBOR simple value: ${ai}`);
  }
  throw new XlmAuthError('INVALID_CBOR', `Unsupported CBOR major type: ${major}`);
}

const P256_FIELD_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_CURVE_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

function assertValidP256Coordinates(xBytes, yBytes) {
  if (!(xBytes instanceof Uint8Array) || xBytes.length !== 32 || !(yBytes instanceof Uint8Array) || yBytes.length !== 32) {
    throw new XlmAuthError('INVALID_COSE_KEY', 'ES256 COSE key must use P-256 with 32-byte x and y coordinates');
  }
  const x = bytesToBigIntBe(xBytes);
  const y = bytesToBigIntBe(yBytes);
  if (x <= 0n || x >= P256_FIELD_P || y <= 0n || y >= P256_FIELD_P) {
    throw new XlmAuthError('INVALID_COSE_KEY', 'P-256 coordinates out of field bounds');
  }
  const lhs = (y * y) % P256_FIELD_P;
  const x3Minus3x = (((x * x) % P256_FIELD_P) * x - 3n * x) % P256_FIELD_P;
  const rhs = (((x3Minus3x + P256_CURVE_B) % P256_FIELD_P) + P256_FIELD_P) % P256_FIELD_P;
  if (lhs !== rhs) {
    throw new XlmAuthError('INVALID_COSE_KEY', 'Public key point does not lie on NIST P-256 curve');
  }
}

/**
 * Convert a CBOR COSE public key Map into a WebCrypto-importable JWK (`ES256` P-256 or `RS256`).
 * @param {Map<any, any>} coseMap
 * @returns {{ alg: -7 | -257, jwk: JsonWebKey, rawUncompressed: Uint8Array | null }}
 */
export function coseKeyToJwk(coseMap) {
  if (!(coseMap instanceof Map)) {
    throw new XlmAuthError('INVALID_COSE_KEY', 'Credential public key must be a CBOR map');
  }
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);

  // ES256: kty=2 (EC2), alg=-7, crv=1 (P-256)
  if (kty === 2 && alg === -7) {
    const crv = coseMap.get(-1);
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || x.length !== 32 || !(y instanceof Uint8Array) || y.length !== 32) {
      throw new XlmAuthError('INVALID_COSE_KEY', 'ES256 COSE key must use P-256 with 32-byte x and y coordinates');
    }
    assertValidP256Coordinates(x, y);
    const rawUncompressed = new Uint8Array(65);
    rawUncompressed[0] = 0x04;
    rawUncompressed.set(x, 1);
    rawUncompressed.set(y, 33);
    return {
      alg: -7,
      jwk: {
        kty: 'EC',
        crv: 'P-256',
        x: base64UrlEncode(x),
        y: base64UrlEncode(y),
        ext: true,
      },
      rawUncompressed,
    };
  }

  // RS256: kty=3 (RSA), alg=-257
  if (kty === 3 && alg === -257) {
    const nRaw = coseMap.get(-1);
    const eRaw = coseMap.get(-2);
    if (!(nRaw instanceof Uint8Array) || !(eRaw instanceof Uint8Array)) {
      throw new XlmAuthError('INVALID_COSE_KEY', 'RS256 COSE key must contain modulus and exponent');
    }
    let nTrim = nRaw;
    while (nTrim.length > 0 && nTrim[0] === 0) nTrim = nTrim.subarray(1);
    let eTrim = eRaw;
    while (eTrim.length > 0 && eTrim[0] === 0) eTrim = eTrim.subarray(1);
    if (nTrim.length < 256 || nTrim.length > 512) {
      throw new XlmAuthError('INVALID_COSE_KEY', 'RS256 modulus must be 2048-4096 bits');
    }
    if (eTrim.length < 3 || eTrim.length > 8) {
      throw new XlmAuthError('INVALID_COSE_KEY', 'RS256 public exponent out of bounds');
    }
    let eVal = 0n;
    for (let i = 0; i < eTrim.length; i++) {
      eVal = (eVal << 8n) | BigInt(eTrim[i]);
    }
    if (eVal < 65537n || (eVal & 1n) === 0n) {
      throw new XlmAuthError('INVALID_COSE_KEY', 'RS256 public exponent must be odd and >= 65537');
    }
    return {
      alg: -257,
      jwk: {
        kty: 'RSA',
        n: base64UrlEncode(nTrim),
        e: base64UrlEncode(eTrim),
        ext: true,
      },
    };
  }

  throw new XlmAuthError('UNSUPPORTED_PASSKEY_ALG', `Unsupported COSE passkey key type/algorithm (kty=${String(kty)}, alg=${String(alg)})`);
}

/**
 * Parse WebAuthn authenticatorData bytes (minimum 37 bytes).
 * When the `AT` flag is set, extracts AAGUID, credentialId, and COSE public key JWK.
 * @param {Uint8Array} authDataBytes
 */
export function parseAuthenticatorData(authDataBytes) {
  const bytes = toBytes(authDataBytes, 'authenticatorData');
  if (bytes.length < 37) {
    throw new XlmAuthError('INVALID_AUTH_DATA', 'authenticatorData must be at least 37 bytes');
  }
  const rpIdHash = bytes.subarray(0, 32);
  const flagByte = bytes[32];
  const flags = {
    raw: flagByte,
    up: (flagByte & 0x01) !== 0,
    uv: (flagByte & 0x04) !== 0,
    be: (flagByte & 0x08) !== 0,
    bs: (flagByte & 0x10) !== 0,
    at: (flagByte & 0x40) !== 0,
    ed: (flagByte & 0x80) !== 0,
  };
  if (!flags.be && flags.bs) {
    throw new XlmAuthError('INVALID_AUTH_DATA', 'WebAuthn BS flag cannot be set when BE flag is unset');
  }
  const signCount = new DataView(bytes.buffer, bytes.byteOffset + 33, 4).getUint32(0, false);

  let cursor = 37;
  let aaguid = null;
  let credentialIdBytes = null;
  let credentialId = null;
  let coseKey = null;

  if (flags.at) {
    if (bytes.length < 55) {
      throw new XlmAuthError('INVALID_AUTH_DATA', 'Truncated attestedCredentialData');
    }
    aaguid = bytesToHex(bytes.subarray(37, 53));
    const credIdLen = (bytes[53] << 8) | bytes[54];
    const credStart = 55;
    const credEnd = credStart + credIdLen;
    if (credIdLen === 0 || credEnd >= bytes.length) {
      throw new XlmAuthError('INVALID_AUTH_DATA', 'Malformed attested credential ID length');
    }
    credentialIdBytes = bytes.slice(credStart, credEnd);
    credentialId = base64UrlEncode(credentialIdBytes);
    const decoded = decodeCbor(bytes, credEnd, 0);
    coseKey = coseKeyToJwk(decoded.value);
    cursor = decoded.offset;
  }

  let extensions = null;
  if (flags.ed) {
    const ext = decodeCbor(bytes, cursor, 0);
    if (!(ext.value instanceof Map)) {
      throw new XlmAuthError('INVALID_AUTH_DATA', 'authenticatorData extension payload must be a CBOR map');
    }
    extensions = ext.value;
    cursor = ext.offset;
  }

  if (cursor !== bytes.length) {
    throw new XlmAuthError('INVALID_AUTH_DATA', 'Unexpected trailing bytes in authenticatorData');
  }

  return {
    rpIdHash,
    flags,
    signCount,
    aaguid,
    credentialIdBytes,
    credentialId,
    coseKey,
    extensions,
    raw: bytes,
  };
}

const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_HALF_ORDER = P256_ORDER >> 1n;

function bytesToBigIntBe(bytes) {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function bigIntToBytesBe(value, length = 32) {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/**
 * Returns true if a 64-byte IEEE P1363 P-256 signature (`r || s`) has valid nonzero bounds and canonical low-S (`s <= n/2`).
 * @param {Uint8Array} p1363Bytes
 * @returns {boolean}
 */
export function isP256LowS(p1363Bytes) {
  const bytes = toBytes(p1363Bytes, 'signature');
  if (bytes.length !== 64) return false;
  const r = bytesToBigIntBe(bytes.subarray(0, 32));
  const s = bytesToBigIntBe(bytes.subarray(32, 64));
  return r >= 1n && r < P256_ORDER && s >= 1n && s <= P256_HALF_ORDER;
}

/**
 * Enforce P-256 scalar bounds and normalize high-S (`s > n/2`) into canonical low-S (`n - s`) for Soroban CAP-51 / secp256r1.
 * @param {Uint8Array} p1363Bytes
 * @returns {Uint8Array}
 */
export function normalizeP256LowS(p1363Bytes) {
  const bytes = toBytes(p1363Bytes, 'signature');
  if (bytes.length !== 64) {
    throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Expected 64-byte IEEE P1363 ECDSA signature');
  }
  const rBytes = bytes.subarray(0, 32);
  const sBytes = bytes.subarray(32, 64);
  const r = bytesToBigIntBe(rBytes);
  let s = bytesToBigIntBe(sBytes);
  if (r < 1n || r >= P256_ORDER || s < 1n || s >= P256_ORDER) {
    throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'ECDSA signature scalar exceeds P-256 curve order');
  }
  if (s > P256_HALF_ORDER) {
    s = P256_ORDER - s;
  }
  return concatBytes(Uint8Array.from(rBytes), bigIntToBytesBe(s, 32));
}

/**
 * Extract the 65-byte uncompressed SEC1 P-256 public key (`0x04 || x(32) || y(32)`) from a COSE ES256 key.
 * @param {Map<any, any> | Uint8Array | ArrayBuffer | string} cosePublicKeyBytes
 * @returns {Uint8Array}
 */
export function extractUncompressedP256PublicKey(cosePublicKeyBytes) {
  let coseMap;
  if (cosePublicKeyBytes instanceof Map) {
    coseMap = cosePublicKeyBytes;
  } else {
    const rawCose = toBytes(cosePublicKeyBytes, 'cosePublicKey');
    const decoded = decodeCbor(rawCose, 0, 0);
    if (decoded.offset !== rawCose.length) {
      throw new XlmAuthError('INVALID_CBOR', 'Unexpected trailing bytes in COSE public key');
    }
    coseMap = decoded.value;
  }
  if (!(coseMap instanceof Map)) {
    throw new XlmAuthError('INVALID_COSE_KEY', 'Credential public key must be a CBOR map');
  }
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);
  const crv = coseMap.get(-1);
  const x = coseMap.get(-2);
  const y = coseMap.get(-3);
  if (
    kty !== 2
    || alg !== -7
    || crv !== 1
    || !(x instanceof Uint8Array)
    || x.length !== 32
    || !(y instanceof Uint8Array)
    || y.length !== 32
  ) {
    throw new XlmAuthError('INVALID_COSE_KEY', 'CAP-51 requires an ES256 P-256 COSE public key with 32-byte x and y coordinates');
  }
  assertValidP256Coordinates(x, y);
  const out = new Uint8Array(65);
  out[0] = 0x04;
  out.set(x, 1);
  out.set(y, 33);
  return out;
}

/**
 * Encode a WebAuthn assertion into `AgentSignature::WebAuthn(WebAuthnSigData)` base64 XDR for Soroban CAP-51 Smart Accounts.
 * Enforces canonical P-256 low-S normalization and alphabetically sorted Soroban struct fields.
 * @param {{
 *   credentialId: Uint8Array | ArrayBuffer | string,
 *   signatureDer?: Uint8Array | ArrayBuffer | string,
 *   signatureP1363?: Uint8Array | ArrayBuffer | string,
 *   authenticatorData: Uint8Array | ArrayBuffer | string,
 *   clientDataJson: Uint8Array | ArrayBuffer | string,
 * }} opts
 * @returns {string}
 */
export function encodeSorobanWebAuthnSignatureXdr({
  credentialId,
  signatureDer,
  signatureP1363,
  authenticatorData,
  clientDataJson,
}) {
  const credIdBytes = toBytes(credentialId, 'credentialId');
  const authDataBytes = toBytes(authenticatorData, 'authenticatorData');
  let clientDataBytes;
  if (typeof clientDataJson === 'string') {
    const trimmed = clientDataJson.trim();
    clientDataBytes = trimmed.startsWith('{') ? textEncoder.encode(clientDataJson) : toBytes(trimmed, 'clientDataJson');
  } else {
    clientDataBytes = toBytes(clientDataJson, 'clientDataJson');
  }

  let lowSSig64;
  if (signatureP1363 !== undefined && signatureP1363 !== null) {
    lowSSig64 = normalizeP256LowS(toBytes(signatureP1363, 'signatureP1363'));
  } else if (signatureDer !== undefined && signatureDer !== null) {
    lowSSig64 = derEcdsaToP1363(toBytes(signatureDer, 'signatureDer'), 32);
  } else {
    throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'signatureDer or signatureP1363 is required');
  }

  const webAuthnStruct = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('authenticator_data'),
      val: xdr.ScVal.scvBytes(authDataBytes),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('client_data_json'),
      val: xdr.ScVal.scvBytes(clientDataBytes),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('credential_id'),
      val: xdr.ScVal.scvBytes(credIdBytes),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('signature'),
      val: xdr.ScVal.scvBytes(lowSSig64),
    }),
  ]);

  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol('WebAuthn'),
    webAuthnStruct,
  ]).toXDR('base64');
}

/**
 * Convert an ASN.1 DER ECDSA signature (`30 <len> 02 <rLen> <r> 02 <sLen> <s>`) to raw IEEE P1363 (`r || s`).
 * WebCrypto `crypto.subtle.verify` expects P1363 (64 bytes for P-256), while WebAuthn authenticators emit DER.
 * For P-256 (`coordLen === 32`), normalizes high-S to canonical low-S by default (`normalizeLowS: true`) unless `enforceLowS: true` rejects it.
 * @param {Uint8Array} derBytes
 * @param {number} [coordLen=32]
 * @param {{ enforceLowS?: boolean, normalizeLowS?: boolean }} [opts]
 * @returns {Uint8Array}
 */
export function derEcdsaToP1363(derBytes, coordLen = 32, opts = {}) {
  const bytes = toBytes(derBytes, 'signature');
  if (bytes.length < 8 || bytes[0] !== 0x30) {
    throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Expected ASN.1 DER SEQUENCE for ECDSA signature');
  }
  let pos = 1;
  let seqLen = bytes[pos++];
  if (seqLen === 0x81) {
    if (pos >= bytes.length) throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Truncated DER sequence length');
    seqLen = bytes[pos++];
    if (seqLen < 128) {
      throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Non-canonical DER long-form sequence length');
    }
  } else if (seqLen >= 0x80) {
    throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Unsupported DER sequence length encoding');
  }
  if (pos + seqLen !== bytes.length) {
    throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'DER signature sequence length mismatch');
  }

  function readInt() {
    if (pos + 2 > bytes.length || bytes[pos++] !== 0x02) {
      throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Expected ASN.1 INTEGER in ECDSA signature');
    }
    const len = bytes[pos++];
    if (len === 0 || pos + len > bytes.length) {
      throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Malformed INTEGER length in ECDSA signature');
    }
    let slice = bytes.subarray(pos, pos + len);
    pos += len;
    if ((slice[0] & 0x80) !== 0) {
      throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Negative INTEGER not permitted in ECDSA signature');
    }
    if (slice.length > 1 && slice[0] === 0x00) {
      if ((slice[1] & 0x80) === 0) {
        throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Non-canonical leading zero in DER INTEGER');
      }
      slice = slice.subarray(1);
    }
    if (slice.length > coordLen || slice.every((b) => b === 0)) {
      throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'ECDSA coordinate out of curve bounds');
    }
    const padded = new Uint8Array(coordLen);
    padded.set(slice, coordLen - slice.length);
    return padded;
  }

  const r = readInt();
  const s = readInt();
  if (pos !== bytes.length) {
    throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Trailing bytes in DER ECDSA signature');
  }
  const p1363 = concatBytes(r, s);
  if (coordLen === 32) {
    const rVal = bytesToBigIntBe(r);
    const sVal = bytesToBigIntBe(s);
    if (rVal < 1n || rVal >= P256_ORDER || sVal < 1n || sVal >= P256_ORDER) {
      throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'ECDSA signature scalar exceeds P-256 curve order');
    }
    if (sVal > P256_HALF_ORDER) {
      if (opts?.enforceLowS) {
        throw new XlmAuthError('NON_CANONICAL_HIGH_S', 'ECDSA P-256 signature S value must be canonical low-S');
      }
      if (opts?.normalizeLowS !== false) {
        return normalizeP256LowS(p1363);
      }
    }
  }
  return p1363;
}

async function importPasskeyCryptoKey(jwk, alg) {
  if (alg === -7) {
    return globalThis.crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  }
  if (alg === -257) {
    return globalThis.crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
  }
  throw new XlmAuthError('UNSUPPORTED_PASSKEY_ALG', `Unsupported passkey algorithm: ${String(alg)}`);
}

function decodeAndCheckClientData(clientDataInput, { expectedType, expectedChallenge, expectedOrigin }) {
  if (typeof expectedChallenge !== 'string' || !expectedChallenge.trim()) {
    throw new XlmAuthError('CHALLENGE_MISMATCH', 'expectedChallenge is required');
  }
  const bytes = toBytes(clientDataInput, 'clientDataJSON');
  let json;
  try {
    json = JSON.parse(textDecoderUtf8.decode(bytes));
  } catch {
    throw new XlmAuthError('INVALID_CLIENT_DATA', 'Malformed WebAuthn clientDataJSON');
  }
  if (!json || json.type !== expectedType) {
    throw new XlmAuthError('INVALID_CLIENT_DATA_TYPE', `Expected WebAuthn type '${expectedType}', got '${String(json?.type)}'`);
  }
  if (typeof json.challenge !== 'string' || !constantTimeEqual(json.challenge, expectedChallenge)) {
    throw new XlmAuthError('CHALLENGE_MISMATCH', 'WebAuthn challenge mismatch');
  }
  if (typeof json.origin !== 'string' || json.origin !== expectedOrigin) {
    throw new XlmAuthError('ORIGIN_MISMATCH', `WebAuthn origin '${String(json?.origin)}' does not match '${expectedOrigin}'`);
  }
  if (json.crossOrigin === true) {
    throw new XlmAuthError('CROSS_ORIGIN_FORBIDDEN', 'Cross-origin WebAuthn ceremonies are forbidden');
  }
  if (json.topOrigin !== undefined) {
    throw new XlmAuthError('TOP_ORIGIN_FORBIDDEN', 'Embedded iframe WebAuthn ceremonies are forbidden');
  }
  if (json.tokenBinding !== undefined) {
    const tb = json.tokenBinding;
    if (!tb || typeof tb !== 'object' || Array.isArray(tb) || (tb.status !== 'supported' && tb.status !== 'present')) {
      throw new XlmAuthError('INVALID_CLIENT_DATA', 'Malformed tokenBinding in WebAuthn clientDataJSON');
    }
  }
  return { bytes, json };
}

/**
 * Generate WebAuthn `PublicKeyCredentialCreationOptions` (JSON-safe for `PublicKeyCredential.parseCreationOptionsFromJSON` or manual ArrayBuffer decoding).
 * Supports role-namespaced `.xlm` passkeys (`namespace: 'admin' | 'member'`) as well as standalone guest/member passkeys (`userId` without a `.xlm` domain).
 */
export async function createPasskeyRegistrationOptions({
  domain = '',
  address = '',
  namespace = '',
  userId = '',
  userName = '',
  rpId,
  rpName = '',
  userDisplayName = '',
  excludeCredentialIds = [],
  cap51Only = false,
  timeoutMs = 60_000,
}) {
  if (!rpId || typeof rpId !== 'string' || !rpId.trim()) {
    throw new XlmAuthError('INVALID_RP_ID', 'rpId is required');
  }
  const cleanNs = namespace === undefined || namespace === null ? '' : String(namespace).trim();
  if (cleanNs && !/^[A-Za-z0-9._-]{1,32}$/.test(cleanNs)) {
    throw new XlmAuthError('INVALID_NAMESPACE', 'namespace must be 1-32 safe characters [A-Za-z0-9._-]');
  }

  const hasDomain = typeof domain === 'string' && domain.trim().length > 0;
  const cleanAddr = typeof address === 'string' ? address.trim() : '';
  const cleanUserId = typeof userId === 'string' ? userId.trim() : '';
  const cleanUserName = typeof userName === 'string' ? userName.trim() : '';

  let resolvedRpName;
  let resolvedUserName;
  let resolvedDisplayName;
  let userHandleSeed;

  if (hasDomain) {
    const norm = normalizeDomainInput(domain);
    if (!cleanAddr) {
      throw new XlmAuthError('INVALID_SIGNER', 'address is required for passkey user handle binding');
    }
    userHandleSeed = cleanNs
      ? `xlm-passkey:${cleanNs}:${norm.fullDomain}:${cleanAddr}`
      : `xlm-passkey:${norm.fullDomain}:${cleanAddr}`;
    resolvedRpName = rpName ? String(rpName).trim() : norm.fullDomain;
    resolvedUserName = cleanUserName || norm.fullDomain;
    resolvedDisplayName = userDisplayName ? String(userDisplayName).trim() : resolvedUserName;
  } else {
    if (cap51Only) {
      throw new XlmAuthError('INVALID_SIGNER', 'CAP-51 passkey registration requires a domain and Stellar address');
    }
    const subjectKey = cleanUserId || cleanAddr;
    if (!subjectKey) {
      throw new XlmAuthError('INVALID_USER_ID', 'userId or address is required when domain is omitted');
    }
    const effectiveNs = cleanNs || 'member';
    userHandleSeed = `xlm-passkey:${effectiveNs}:${subjectKey}`;
    resolvedRpName = rpName ? String(rpName).trim() : rpId.trim().toLowerCase();
    resolvedUserName = cleanUserName || cleanUserId || cleanAddr;
    resolvedDisplayName = userDisplayName ? String(userDisplayName).trim() : resolvedUserName;
  }

  const challengeBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(challengeBytes);
  const userHandleBytes = await sha256Bytes(textEncoder.encode(userHandleSeed));

  return {
    challenge: base64UrlEncode(challengeBytes),
    rp: {
      id: rpId.trim().toLowerCase(),
      name: resolvedRpName,
    },
    user: {
      id: base64UrlEncode(userHandleBytes),
      name: resolvedUserName,
      displayName: resolvedDisplayName,
    },
    pubKeyCredParams: cap51Only
      ? [{ type: 'public-key', alg: -7 }]
      : [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
    authenticatorSelection: {
      residentKey: cap51Only ? 'required' : 'preferred',
      ...(cap51Only ? { requireResidentKey: true } : {}),
      userVerification: 'required',
    },
    timeout: timeoutMs,
    attestation: 'none',
    excludeCredentials: (Array.isArray(excludeCredentialIds) ? excludeCredentialIds : [])
      .filter((id) => typeof id === 'string' && id.length > 0)
      .map((id) => ({ type: 'public-key', id })),
  };
}

/**
 * Verify WebAuthn passkey registration (`navigator.credentials.create`) and return validated JWK + metadata.
 */
export async function verifyPasskeyRegistration({
  credential,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  requireUserVerification = true,
}) {
  if (!credential?.response) {
    throw new XlmAuthError('INVALID_CREDENTIAL', 'Missing credential response payload');
  }
  if (typeof expectedRpId !== 'string' || !expectedRpId.trim()) {
    throw new XlmAuthError('INVALID_RP_ID', 'expectedRpId is required');
  }
  if (credential.type !== undefined && credential.type !== 'public-key') {
    throw new XlmAuthError('INVALID_CREDENTIAL', 'Unexpected WebAuthn credential type');
  }
  if (credential.rawId && credential.id) {
    const rawIdB64 = base64UrlEncode(toBytes(credential.rawId, 'rawId'));
    if (!constantTimeEqual(rawIdB64, String(credential.id))) {
      throw new XlmAuthError('CREDENTIAL_ID_MISMATCH', 'credential.rawId does not match credential.id');
    }
  }
  decodeAndCheckClientData(credential.response.clientDataJSON, {
    expectedType: 'webauthn.create',
    expectedChallenge,
    expectedOrigin,
  });

  const attBytes = toBytes(credential.response.attestationObject, 'attestationObject');
  const decodedAttRes = decodeCbor(attBytes, 0, 0);
  if (decodedAttRes.offset !== attBytes.length) {
    throw new XlmAuthError('INVALID_ATTESTATION', 'attestationObject contains unexpected trailing bytes');
  }
  const decodedAtt = decodedAttRes.value;
  if (!(decodedAtt instanceof Map)) {
    throw new XlmAuthError('INVALID_ATTESTATION', 'attestationObject must be a CBOR map');
  }
  const authDataRaw = decodedAtt.get('authData');
  if (!(authDataRaw instanceof Uint8Array)) {
    throw new XlmAuthError('INVALID_ATTESTATION', 'attestationObject is missing authData bytes');
  }

  const parsed = parseAuthenticatorData(authDataRaw);
  const expectedRpHash = await sha256Bytes(textEncoder.encode(String(expectedRpId || '').trim().toLowerCase()));
  if (!constantTimeEqual(parsed.rpIdHash, expectedRpHash)) {
    throw new XlmAuthError('RP_ID_MISMATCH', 'Passkey rpIdHash does not match expectedRpId');
  }
  if (!parsed.flags.up) {
    throw new XlmAuthError('USER_PRESENCE_REQUIRED', 'Passkey user presence flag (UP) is not set');
  }
  if (requireUserVerification && !parsed.flags.uv) {
    throw new XlmAuthError('USER_VERIFICATION_REQUIRED', 'Passkey user verification (UV) is required');
  }
  if (!parsed.flags.at || !parsed.credentialId || !parsed.coseKey) {
    throw new XlmAuthError('MISSING_ATTESTED_CREDENTIAL', 'Attestation is missing credential ID or COSE public key');
  }
  if (credential.id && !constantTimeEqual(String(credential.id), parsed.credentialId)) {
    throw new XlmAuthError('CREDENTIAL_ID_MISMATCH', 'Returned credential.id does not match attested credential ID');
  }

  // Validate JWK via WebCrypto before persisting
  await importPasskeyCryptoKey(parsed.coseKey.jwk, parsed.coseKey.alg);

  const transports = Array.isArray(credential.response.transports)
    ? credential.response.transports.filter((t) => typeof t === 'string').slice(0, 8)
    : [];
  const rawPub = parsed.coseKey.rawUncompressed || null;

  return {
    ok: true,
    credentialId: parsed.credentialId,
    alg: parsed.coseKey.alg,
    publicKeyJwk: parsed.coseKey.jwk,
    publicKeyUncompressed: rawPub,
    publicKeyUncompressedHex: rawPub ? bytesToHex(rawPub) : null,
    signCount: parsed.signCount,
    aaguid: parsed.aaguid,
    backupEligible: parsed.flags.be,
    backedUp: parsed.flags.bs,
    transports,
  };
}

/**
 * Generate WebAuthn `PublicKeyCredentialRequestOptions` (JSON-safe).
 */
export async function createPasskeyAuthenticationOptions({
  rpId,
  allowCredentialIds = [],
  timeoutMs = 60_000,
}) {
  if (!rpId || typeof rpId !== 'string') {
    throw new XlmAuthError('INVALID_RP_ID', 'rpId is required');
  }
  const challengeBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(challengeBytes);

  return {
    challenge: base64UrlEncode(challengeBytes),
    rpId: rpId.trim().toLowerCase(),
    userVerification: 'required',
    timeout: timeoutMs,
    allowCredentials: (Array.isArray(allowCredentialIds) ? allowCredentialIds : [])
      .filter((id) => typeof id === 'string' && id.length > 0)
      .map((id) => ({ type: 'public-key', id })),
  };
}

/**
 * Verify WebAuthn passkey assertion (`navigator.credentials.get`) using zero-dep WebCrypto.
 */
export async function verifyPasskeyAuthentication({
  credential,
  storedPasskey,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  requireUserVerification = true,
}) {
  if (!credential?.response) {
    throw new XlmAuthError('INVALID_CREDENTIAL', 'Missing WebAuthn assertion response');
  }
  if (typeof expectedRpId !== 'string' || !expectedRpId.trim()) {
    throw new XlmAuthError('INVALID_RP_ID', 'expectedRpId is required');
  }
  if (credential.type !== undefined && credential.type !== 'public-key') {
    throw new XlmAuthError('INVALID_CREDENTIAL', 'Unexpected WebAuthn credential type');
  }
  if (!storedPasskey || !storedPasskey.credentialId || !storedPasskey.publicKeyJwk) {
    throw new XlmAuthError('PASSKEY_NOT_FOUND', 'Stored passkey record not found');
  }
  const rawIdB64 = credential.rawId ? base64UrlEncode(toBytes(credential.rawId, 'rawId')) : '';
  if (credential.id && rawIdB64 && !constantTimeEqual(String(credential.id), rawIdB64)) {
    throw new XlmAuthError('CREDENTIAL_ID_MISMATCH', 'credential.rawId does not match credential.id');
  }
  const credId = String(credential.id || rawIdB64);
  if (!credId || !constantTimeEqual(credId, String(storedPasskey.credentialId))) {
    throw new XlmAuthError('CREDENTIAL_ID_MISMATCH', 'Credential ID does not match registered passkey');
  }

  const { bytes: clientDataBytes } = decodeAndCheckClientData(credential.response.clientDataJSON, {
    expectedType: 'webauthn.get',
    expectedChallenge,
    expectedOrigin,
  });

  const authDataBytes = toBytes(credential.response.authenticatorData, 'authenticatorData');
  const parsed = parseAuthenticatorData(authDataBytes);

  const expectedRpHash = await sha256Bytes(textEncoder.encode(expectedRpId.trim().toLowerCase()));
  if (!constantTimeEqual(parsed.rpIdHash, expectedRpHash)) {
    throw new XlmAuthError('RP_ID_MISMATCH', 'Passkey rpIdHash does not match expectedRpId');
  }
  if (!parsed.flags.up) {
    throw new XlmAuthError('USER_PRESENCE_REQUIRED', 'Passkey user presence flag (UP) is not set');
  }
  if (requireUserVerification && !parsed.flags.uv) {
    throw new XlmAuthError('USER_VERIFICATION_REQUIRED', 'Passkey user verification (UV) is required');
  }

  const rawSig = toBytes(credential.response.signature, 'signature');
  const alg = Number(storedPasskey.alg || -7);
  const jwk = typeof storedPasskey.publicKeyJwk === 'string'
    ? JSON.parse(storedPasskey.publicKeyJwk)
    : storedPasskey.publicKeyJwk;

  const cryptoKey = await importPasskeyCryptoKey(jwk, alg);
  const clientDataHash = await sha256Bytes(clientDataBytes);
  const signedData = concatBytes(authDataBytes, clientDataHash);

  const sigForVerify = alg === -7 ? derEcdsaToP1363(rawSig, 32) : rawSig;
  const verifyAlgo = alg === -7
    ? { name: 'ECDSA', hash: 'SHA-256' }
    : { name: 'RSASSA-PKCS1-v1_5' };

  const valid = await globalThis.crypto.subtle.verify(verifyAlgo, cryptoKey, sigForVerify, signedData);
  if (!valid) {
    throw new XlmAuthError('INVALID_PASSKEY_SIGNATURE', 'Passkey WebCrypto signature verification failed');
  }

  const prevCount = Number(storedPasskey.signCount || 0);
  if ((prevCount > 0 || parsed.signCount > 0) && parsed.signCount <= prevCount) {
    throw new XlmAuthError(
      'PASSKEY_CLONE_DETECTED',
      `Passkey signature counter regressed or stayed flat (${parsed.signCount} <= ${prevCount})`
    );
  }

  return {
    ok: true,
    credentialId: credId,
    newSignCount: parsed.signCount,
    backedUp: parsed.flags.bs,
  };
}

/**
 * Re-verify live Soroban domain ownership before issuing a Passkey session cookie
 * so transferred, expired, or locked `.xlm` domains revoke passkey access immediately.
 */
export async function verifyOnChainDomainOwner({
  domain,
  expectedOwner,
  expectedParentOwner = '',
  expectedAuthEpoch = null,
  minSubdomainRegisteredAt = null,
  allowGracePeriod = false,
  registryId = REGISTRY_CONTRACT_ID,
  rpcUrls = DEFAULT_RPC_URLS,
  fetchImpl = globalThis.fetch,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  const norm = normalizeDomainInput(domain);
  const nodeBytes = await computeNodeAsync(norm.fullDomain);
  const keyB64 = buildDomainRecordKeyB64(nodeBytes, registryId);
  const keys = [keyB64];
  let parentNode = null;
  let parentKeyB64 = '';
  if (norm.isSubdomain) {
    parentNode = await computeNodeAsync(norm.rootDomain);
    parentKeyB64 = buildDomainRecordKeyB64(parentNode, registryId);
    keys.push(parentKeyB64);
  }
  const rpc = createSorobanRpcClient({ rpcUrls, fetchImpl });
  const res = await rpc.getLedgerEntries(keys);
  const entries = Array.isArray(res?.entries) ? res.entries : [];
  const hasKeyProps = entries.some((e) => typeof e?.key === 'string');
  const byKey = hasKeyProps ? new Map(entries.filter((e) => e?.key).map((e) => [e.key, e])) : null;
  const entry = byKey ? byKey.get(keyB64) : entries[0];
  const record = decodeDomainRecordEntry(entry);

  if (!record) {
    throw new XlmAuthError('DOMAIN_NOT_FOUND', `Domain '${norm.fullDomain}' no longer exists on Soroban`);
  }
  if (record.status === DOMAIN_STATUS_LOCKED) {
    throw new XlmAuthError('DOMAIN_LOCKED', `Domain '${norm.fullDomain}' is locked by protocol policy`);
  }
  if (record.status === DOMAIN_STATUS_EXPIRED && !allowGracePeriod) {
    throw new XlmAuthError('DOMAIN_EXPIRED', `Domain '${norm.fullDomain}' is expired`);
  }
  const nowBig = BigInt(nowSec);
  if (record.expiresAt > 0n && nowBig > record.expiresAt) {
    if (!(allowGracePeriod && nowBig <= record.expiresAt + BigInt(GRACE_PERIOD_SEC))) {
      throw new XlmAuthError('DOMAIN_EXPIRED', `Domain '${norm.fullDomain}' is expired`);
    }
  }
  if (!expectedOwner || record.owner !== expectedOwner) {
    throw new XlmAuthError(
      'PASSKEY_OWNER_REVOKED',
      `On-chain owner of '${norm.fullDomain}' changed; passkey enrollment is no longer valid`
    );
  }
  const normalizeAuthEpoch = (raw) => {
    const clean = typeof raw === 'string' ? raw.trim() : '';
    return /^\d+$/.test(clean) ? clean : '0';
  };
  if (norm.isSubdomain) {
    const parentEntry = byKey ? byKey.get(parentKeyB64) : entries[1];
    const parentRec = decodeDomainRecordEntry(parentEntry);
    if (!parentRec) {
      throw new XlmAuthError('PARENT_DOMAIN_NOT_FOUND', `Parent domain '${norm.rootDomain}' no longer exists on Soroban`);
    }
    if (parentRec.status === DOMAIN_STATUS_LOCKED) {
      throw new XlmAuthError('DOMAIN_LOCKED', `Parent domain '${norm.rootDomain}' is locked by protocol policy`);
    }
    if (parentRec.status === DOMAIN_STATUS_EXPIRED && !allowGracePeriod) {
      throw new XlmAuthError('DOMAIN_EXPIRED', `Parent domain '${norm.rootDomain}' is expired`);
    }
    if (parentRec.expiresAt > 0n && nowBig > parentRec.expiresAt) {
      if (!(allowGracePeriod && nowBig <= parentRec.expiresAt + BigInt(GRACE_PERIOD_SEC))) {
        throw new XlmAuthError('DOMAIN_EXPIRED', `Parent domain '${norm.rootDomain}' is expired`);
      }
    }
    if (record.commitmentTier !== SUBDOMAIN_COMMITMENT_TIER || record.tokenId !== 0n) {
      throw new XlmAuthError('FORGED_SUBDOMAIN', 'Subdomain record failed commitment_tier / token_id verification');
    }
    if (!constantTimeEqual(record.parentNode, parentNode)) {
      throw new XlmAuthError('FORGED_SUBDOMAIN', 'Subdomain parent_node does not match expected parent domain node');
    }
    if (!constantTimeEqual(parentRec.parentNode, new Uint8Array(32))) {
      throw new XlmAuthError('INVALID_PARENT_DOMAIN', 'Parent domain cannot itself be a subdomain');
    }
    if (record.registeredAt < parentRec.registeredAt) {
      throw new XlmAuthError('ORPHANED_SUBDOMAIN', 'Subdomain predates current parent domain registration');
    }
    if (expectedParentOwner && parentRec.owner !== expectedParentOwner) {
      throw new XlmAuthError('PASSKEY_OWNER_REVOKED', `Parent domain '${norm.rootDomain}' owner changed`);
    }
    if (minSubdomainRegisteredAt && record.registeredAt < BigInt(minSubdomainRegisteredAt)) {
      throw new XlmAuthError('SUBDOMAIN_STALE', `Subdomain '${norm.fullDomain}' predates minimum epoch`);
    }
    if (expectedAuthEpoch !== null && expectedAuthEpoch !== undefined) {
      const parentEpoch = normalizeAuthEpoch(parentRec.records?.auth_epoch);
      const expectedNorm = normalizeAuthEpoch(String(expectedAuthEpoch));
      if (parentEpoch !== expectedNorm) {
        throw new XlmAuthError('AUTH_EPOCH_ROTATED', `Parent domain '${norm.rootDomain}' auth_epoch rotated`);
      }
    }
  } else if (expectedAuthEpoch !== null && expectedAuthEpoch !== undefined) {
    const recEpoch = normalizeAuthEpoch(record.records?.auth_epoch);
    const expectedNorm = normalizeAuthEpoch(String(expectedAuthEpoch));
    if (recEpoch !== expectedNorm) {
      throw new XlmAuthError('AUTH_EPOCH_ROTATED', `Domain '${norm.fullDomain}' auth_epoch rotated`);
    }
  }
  return {
    ok: true,
    domain: norm.fullDomain,
    owner: record.owner,
    expiresAt: Number(record.expiresAt),
    networkPassphrase: MAINNET_PASSPHRASE,
  };
}

/** Check browser WebAuthn Passkey availability. */
export function isPasskeySupported() {
  return (
    typeof window !== 'undefined'
    && typeof window.PublicKeyCredential === 'function'
    && typeof navigator !== 'undefined'
    && typeof navigator.credentials?.create === 'function'
    && typeof navigator.credentials?.get === 'function'
  );
}

function serializeRegistrationCredential(cred) {
  const resp = cred.response;
  return {
    id: cred.id,
    rawId: base64UrlEncode(new Uint8Array(cred.rawId)),
    type: cred.type,
    response: {
      clientDataJSON: base64UrlEncode(new Uint8Array(resp.clientDataJSON)),
      attestationObject: base64UrlEncode(new Uint8Array(resp.attestationObject)),
      transports: typeof resp.getTransports === 'function' ? resp.getTransports() : [],
    },
  };
}

function serializeAuthenticationCredential(cred) {
  const resp = cred.response;
  return {
    id: cred.id,
    rawId: base64UrlEncode(new Uint8Array(cred.rawId)),
    type: cred.type,
    response: {
      clientDataJSON: base64UrlEncode(new Uint8Array(resp.clientDataJSON)),
      authenticatorData: base64UrlEncode(new Uint8Array(resp.authenticatorData)),
      signature: base64UrlEncode(new Uint8Array(resp.signature)),
      userHandle: resp.userHandle ? base64UrlEncode(new Uint8Array(resp.userHandle)) : null,
    },
  };
}

/**
 * Browser helper: enroll a Passkey for the currently authenticated `.xlm` admin session.
 */
export async function enrollDomainPasskey({
  startEndpoint = '/api/auth/passkey/register/start',
  finishEndpoint = '/api/auth/passkey/register/finish',
  label = '',
  fetchImpl = globalThis.fetch,
} = {}) {
  if (!isPasskeySupported()) {
    throw new XlmAuthError('PASSKEY_UNSUPPORTED', 'This browser does not support WebAuthn Passkeys');
  }
  const startRes = await fetchImpl(startEndpoint, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' },
    body: JSON.stringify({ label }),
  });
  const startJson = await startRes.json().catch(() => null);
  if (!startRes.ok || !startJson?.options) {
    throw new XlmAuthError('PASSKEY_START_FAILED', startJson?.error || `HTTP ${startRes.status}`);
  }
  const opts = startJson.options;
  const publicKey = {
    ...opts,
    challenge: base64UrlDecode(opts.challenge),
    user: { ...opts.user, id: base64UrlDecode(opts.user.id) },
    excludeCredentials: (opts.excludeCredentials || []).map((c) => ({
      ...c,
      id: base64UrlDecode(c.id),
    })),
  };

  const cred = await navigator.credentials.create({ publicKey });
  if (!cred) {
    throw new XlmAuthError('PASSKEY_CANCELLED', 'Passkey creation was cancelled');
  }

  const finishRes = await fetchImpl(finishEndpoint, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' },
    body: JSON.stringify({
      label,
      credential: serializeRegistrationCredential(cred),
    }),
  });
  const finishJson = await finishRes.json().catch(() => null);
  if (!finishRes.ok || !finishJson?.ok) {
    throw new XlmAuthError('PASSKEY_FINISH_FAILED', finishJson?.error || `HTTP ${finishRes.status}`);
  }
  return finishJson;
}

/**
 * Browser helper: sign in with a registered Passkey (Face ID / Touch ID / hardware key).
 */
export async function authenticateWithPasskey({
  startEndpoint = '/api/auth/passkey/login/start',
  finishEndpoint = '/api/auth/passkey/login/finish',
  fetchImpl = globalThis.fetch,
} = {}) {
  if (!isPasskeySupported()) {
    throw new XlmAuthError('PASSKEY_UNSUPPORTED', 'This browser does not support WebAuthn Passkeys');
  }
  const startRes = await fetchImpl(startEndpoint, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' },
    body: '{}',
  });
  const startJson = await startRes.json().catch(() => null);
  if (!startRes.ok || !startJson?.options) {
    throw new XlmAuthError('PASSKEY_START_FAILED', startJson?.error || `HTTP ${startRes.status}`);
  }
  const opts = startJson.options;
  const publicKey = {
    ...opts,
    challenge: base64UrlDecode(opts.challenge),
    allowCredentials: (opts.allowCredentials || []).map((c) => ({
      ...c,
      id: base64UrlDecode(c.id),
    })),
  };

  const cred = await navigator.credentials.get({ publicKey });
  if (!cred) {
    throw new XlmAuthError('PASSKEY_CANCELLED', 'Passkey verification was cancelled');
  }

  const finishRes = await fetchImpl(finishEndpoint, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-XLM-Auth-Client': '1' },
    body: JSON.stringify({
      credential: serializeAuthenticationCredential(cred),
    }),
  });
  const finishJson = await finishRes.json().catch(() => null);
  if (!finishRes.ok || !finishJson?.ok) {
    throw new XlmAuthError('PASSKEY_FINISH_FAILED', finishJson?.error || `HTTP ${finishRes.status}`);
  }
  return finishJson;
}
