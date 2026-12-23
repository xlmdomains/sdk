export function buildSyntheticSacTransferEventB64(opts: {
  sacId?: string;
  fromAddress: string;
  toAddress: string;
  amountStroops: bigint | number | string;
  toMuxedId?: bigint | number | string | null;
  wrapDiagnostic?: boolean;
}): string;

export function buildSyntheticPaymentEnvelopeB64(opts: {
  payerAddress: string;
  merchantAddress: string;
  feePayerAddress?: string | null;
  amount?: string;
  assetCode?: string;
  assetIssuer?: string | null;
  memo?: string;
  feeBump?: boolean;
  clawbackInSameTx?: boolean;
  networkPassphrase?: string;
}): string;

export function encodeSyntheticDomainRecordEntryXdr(opts: {
  owner: string;
  records?: Record<string, string>;
  expiresAt?: bigint;
  status?: number;
  nodeBytes?: Uint8Array;
}): string;

export function encodeSyntheticAccountEntryXdr(opts: {
  address: string;
  balanceStroops?: bigint;
  seqNum?: bigint | number | string;
}): string;

export function createMockCheckoutFetch(opts?: {
  txByHash?: Record<string, any>;
  ledgerEntries?: Record<string, string>;
  intentByHash?: Record<string, any>;
  relayPackets?: Record<string, any>;
  latestLedger?: number;
}): typeof fetch;
