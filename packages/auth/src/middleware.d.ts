import type { AuthMode } from './shared.js';
import type { VerifiedXlmAuthResult } from './server.js';

export interface ChallengeStore {
  put(id: string, record: unknown, ttlSec: number): Promise<void>;
  consume(id: string): Promise<any>;
}

export interface AuthMiddlewareConfig {
  clientDomain: string;
  mode?: AuthMode;
  expectedOrigin: string;
  expectedRedirectUri: string;
  store: ChallengeStore;
  cookieName?: string;
  ttlSeconds?: number;
  pinnedOwner?: string;
  minXldShares?: string | number | bigint;
  minSubdomainRegisteredAt?: number | bigint;
  allowGracePeriod?: boolean;
  allowSubdomains?: boolean;
  allowLocalhost?: boolean;
  airlockUrl?: string;
  rpcUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  onVerified?: (result: VerifiedXlmAuthResult, req: Request) => Promise<Response | Record<string, unknown> | void>;
}

export declare function createMemoryChallengeStore(maxEntries?: number): ChallengeStore;
export declare function createEdgeAuthHandlers(config: AuthMiddlewareConfig): {
  handleStart(req: Request): Promise<Response>;
  handleVerify(req: Request): Promise<Response>;
};
export declare function createExpressAuthRouter(config: AuthMiddlewareConfig): {
  start(req: any, res: any, next: any): Promise<void>;
  verify(req: any, res: any, next: any): Promise<void>;
};
