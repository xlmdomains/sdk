import type { Keypair } from '@stellar/stellar-sdk/base';
import type { AuthMode } from './shared.js';

export declare function createTestSignedXdr(opts: {
  keypair: Keypair;
  signers?: Keypair[];
  mode?: AuthMode;
  clientDomain: string;
  expectedOrigin: string;
  expectedRedirectUri: string;
  subjectDomain?: string;
  nonce: string;
  state: string;
  issuedAt?: number;
  expiresAt?: number;
  networkPassphrase?: string;
}): Promise<{ signedXdr: string; digestHex64: string; stateHashHex: string; issuedAt: number; expiresAt: number }>;

export declare function encodeMockDomainRecordEntry(opts: Record<string, unknown>): Promise<{ key: string; xdr: string; liveUntilLedgerSeq: number }>;
export declare function encodeMockAccountEntry(opts: Record<string, unknown>): { key: string; xdr: string; liveUntilLedgerSeq: number };
export declare function encodeMockTrustlineEntry(opts: Record<string, unknown>): { key: string; xdr: string; liveUntilLedgerSeq: number };
export declare function encodeMockSacBalanceEntry(opts: Record<string, unknown>): { key: string; xdr: string; liveUntilLedgerSeq: number };
export declare function encodeMockReverseRecordEntry(opts: Record<string, unknown>): Promise<{ key: string; xdr: string; liveUntilLedgerSeq: number }>;
export declare function createMockSorobanFetch(entries?: Array<{ key: string; xdr: string; liveUntilLedgerSeq: number }>, opts?: { latestLedger?: number; simulateResult?: Record<string, unknown> }): typeof fetch & { calls: Array<{ url: string; method: string; params: any }> };
