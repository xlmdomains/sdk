export function deriveCmcDepositAccount(canisterId: string): string;
export function principalTextToBytes(text: string): Uint8Array;
export function principalBytesToText(bytes: Uint8Array): string;
export function decodeBlackholeCanisterStatus(replyBytesOrObj: Uint8Array | Record<string, any>): {
  status: string;
  cycles: string | null;
  cyclesTC: number | null;
  memorySizeBytes: number | null;
  idleCyclesBurnedPerDay: string | null;
  freezingThresholdSec: number | null;
  controllers: string[];
  moduleHash: string | null;
};
export function queryBlackholeCanisterStatus(
  canisterId: string,
  opts?: {
    icpAgent?: { call: (canisterId: string, params: { methodName: string; arg: Uint8Array }) => Promise<any> } | null;
    boundaryHost?: string;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
  }
): Promise<ReturnType<typeof decodeBlackholeCanisterStatus> & { certification: string }>;
export function getCanisterHealth(opts: {
  target?: string;
  canisterId?: string;
  useBlackhole?: boolean;
  icpAgent?: { call: (canisterId: string, params: { methodName: string; arg: Uint8Array }) => Promise<any> } | null;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<Record<string, any>>;
