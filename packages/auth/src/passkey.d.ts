export interface DecodedCborResult {
  value: unknown;
  offset: number;
}

export interface ParsedAuthenticatorData {
  rpIdHash: Uint8Array;
  flags: {
    raw: number;
    up: boolean;
    uv: boolean;
    be: boolean;
    bs: boolean;
    at: boolean;
    ed: boolean;
  };
  signCount: number;
  aaguid: string | null;
  credentialIdBytes: Uint8Array | null;
  credentialId: string | null;
  coseKey: { alg: -7 | -257; jwk: JsonWebKey } | null;
  raw: Uint8Array;
}

export interface VerifiedPasskeyRegistration {
  ok: true;
  credentialId: string;
  alg: -7 | -257;
  publicKeyJwk: JsonWebKey;
  publicKeyUncompressed: Uint8Array | null;
  publicKeyUncompressedHex: string | null;
  signCount: number;
  aaguid: string | null;
  backupEligible: boolean;
  backedUp: boolean;
  transports: string[];
}

export interface VerifiedPasskeyAuthentication {
  ok: true;
  credentialId: string;
  newSignCount: number;
  backedUp: boolean;
}

export interface StoredPasskeyRecord {
  credentialId: string;
  alg?: number;
  publicKeyJwk: JsonWebKey | string;
  signCount?: number;
}

export declare function decodeCbor(bytes: Uint8Array, offset?: number, depth?: number): DecodedCborResult;
export declare function coseKeyToJwk(coseMap: Map<unknown, unknown>): { alg: -7 | -257; jwk: JsonWebKey };
export declare function parseAuthenticatorData(authDataBytes: Uint8Array): ParsedAuthenticatorData;
export declare function isP256LowS(p1363Bytes: Uint8Array): boolean;
export declare function normalizeP256LowS(p1363Bytes: Uint8Array): Uint8Array;
export declare function extractUncompressedP256PublicKey(cosePublicKeyBytes: Map<unknown, unknown> | Uint8Array | ArrayBuffer | string): Uint8Array;
export declare function encodeSorobanWebAuthnSignatureXdr(opts: {
  credentialId: Uint8Array | ArrayBuffer | string;
  signatureDer?: Uint8Array | ArrayBuffer | string;
  signatureP1363?: Uint8Array | ArrayBuffer | string;
  authenticatorData: Uint8Array | ArrayBuffer | string;
  clientDataJson: Uint8Array | ArrayBuffer | string;
}): string;
export declare function derEcdsaToP1363(derBytes: Uint8Array, coordLen?: number, opts?: { enforceLowS?: boolean; normalizeLowS?: boolean }): Uint8Array;

export declare function createPasskeyRegistrationOptions(opts: {
  domain?: string;
  address?: string;
  namespace?: string;
  userId?: string;
  userName?: string;
  rpId: string;
  rpName?: string;
  userDisplayName?: string;
  excludeCredentialIds?: string[];
  cap51Only?: boolean;
  timeoutMs?: number;
}): Promise<Record<string, unknown>>;

export declare function verifyPasskeyRegistration(opts: {
  credential: any;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  requireUserVerification?: boolean;
}): Promise<VerifiedPasskeyRegistration>;

export declare function createPasskeyAuthenticationOptions(opts: {
  rpId: string;
  allowCredentialIds?: string[];
  timeoutMs?: number;
}): Promise<Record<string, unknown>>;

export declare function verifyPasskeyAuthentication(opts: {
  credential: any;
  storedPasskey: StoredPasskeyRecord;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  requireUserVerification?: boolean;
}): Promise<VerifiedPasskeyAuthentication>;

export declare function verifyOnChainDomainOwner(opts: {
  domain: string;
  expectedOwner: string;
  allowGracePeriod?: boolean;
  registryId?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  nowSec?: number;
}): Promise<{ ok: true; domain: string; owner: string; expiresAt: number; networkPassphrase: string }>;

export declare function isPasskeySupported(): boolean;
export declare function enrollDomainPasskey(opts?: {
  startEndpoint?: string;
  finishEndpoint?: string;
  label?: string;
  fetchImpl?: typeof fetch;
}): Promise<Record<string, unknown>>;

export declare function authenticateWithPasskey(opts?: {
  startEndpoint?: string;
  finishEndpoint?: string;
  fetchImpl?: typeof fetch;
}): Promise<Record<string, unknown>>;
