/**
 * @xlmdomains/agent-provider
 * SEP-0060 Browser Wallet Provider Discovery and Headless Signer for Autonomous Agents.
 * 
 * Complies with:
 * - Stellar SEP-0060 Wallet Provider Discovery Specification
 * - SEP-43 / Protocol 27 Account Abstraction
 * - The Lone Provider Rule (zero-click auto-connect when 1 agent is present)
 */

import * as StellarSdk from "@stellar/stellar-sdk";

export const AGENT_PROVIDER_INFO = Object.freeze({
  id: "xlm-domains-agent",
  rdns: "domains.xlm.agent",
  uuid: "9f8d5e10-3b42-4c19-9f7e-019000600001",
  name: "XLM Domains Agent",
  icon: "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='%2300ffcc'><circle cx='12' cy='12' r='10'/></svg>",
  description: "Autonomous AI Agent Headless Signer",
  url: "https://xlm.domains",
});

const textEncoder = new TextEncoder();

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export class HeadlessAgentProvider {
  /**
   * @param {Object} options
   * @param {string} options.secretKey - Ed25519 secret key for headless signing
   * @param {string} [options.agentAddress] - C-address of the agent smart account
   * @param {string} [options.networkPassphrase] - Stellar network passphrase
   */
  constructor(options = {}) {
    if (!options.secretKey) {
      throw new Error("HeadlessAgentProvider requires an ephemeral secret key");
    }
    this.keypair = StellarSdk.Keypair.fromSecret(options.secretKey);
    this.agentAddress = options.agentAddress || null;
    this.networkPassphrase = options.networkPassphrase || StellarSdk.Networks.PUBLIC;
    this.info = AGENT_PROVIDER_INFO;
    this._connected = true;
  }

  async isConnected() {
    return this._connected;
  }

  async getPublicKey() {
    // If agent address (C-address) is provided, return that as primary identity,
    // otherwise return session public key (G-address)
    return this.agentAddress || this.keypair.publicKey();
  }

  /**
   * SEP-43 standard address accessor alias
   */
  async getAddress() {
    const address = await this.getPublicKey();
    return { address };
  }

  async getSessionPublicKey() {
    return this.keypair.publicKey();
  }

  /**
   * SEP-43 network query
   */
  async getNetwork() {
    return {
      network: this.networkPassphrase === StellarSdk.Networks.PUBLIC ? "PUBLIC" : "TESTNET",
      networkPassphrase: this.networkPassphrase,
    };
  }

  /**
   * Sign transaction envelope XDR (SEP-43 `{ signedTxXdr, signerAddress }`)
   * @param {string} xdr - Base64 encoded transaction XDR
   * @param {Object} [options]
   * @param {string} [options.networkPassphrase]
   */
  async signTransaction(xdr, options = {}) {
    const passphrase = options.networkPassphrase || this.networkPassphrase;
    const tx = StellarSdk.TransactionBuilder.fromXDR(xdr, passphrase);
    tx.sign(this.keypair);
    return {
      signedTxXdr: tx.toXDR(),
      signerAddress: this.agentAddress || this.keypair.publicKey(),
    };
  }

  /**
   * Sign arbitrary message according to SEP-0053 (`Stellar Signed Message:\n` prefix + UTF-8 bytes)
   * @param {string|Uint8Array} message
   */
  async signMessage(message) {
    const msgBytes =
      message instanceof Uint8Array
        ? message
        : textEncoder.encode(String(message ?? ""));
    const prefix = textEncoder.encode("Stellar Signed Message:\n");
    const combined = new Uint8Array(prefix.length + msgBytes.length);
    combined.set(prefix, 0);
    combined.set(msgBytes, prefix.length);
    const digest = StellarSdk.hash(combined);
    const sig = this.keypair.sign(digest);
    return {
      signedMessage: bytesToBase64(sig),
      signerAddress: this.keypair.publicKey(),
    };
  }

  /**
   * Sign Soroban Authorization Entry for `@stellar/stellar-sdk` v17+ & CAP-71 credentials
   * @param {string} entryXdr - Base64 encoded SorobanAuthorizationEntry XDR
   * @param {Object} [options]
   */
  async signAuthEntry(entryXdr, options = {}) {
    const passphrase = options.networkPassphrase || this.networkPassphrase;
    const entry = StellarSdk.xdr.SorobanAuthorizationEntry.fromXDR(entryXdr, "base64");
    const credType = entry.credentials?.type;
    if (
      credType !== "sorobanCredentialsAddress" &&
      credType !== "sorobanCredentialsAddressV2" &&
      credType !== "sorobanCredentialsAddressWithDelegates"
    ) {
      throw new Error(`Unsupported Soroban authorization credential type: ${String(credType)}`);
    }

    const addrCreds =
      credType === "sorobanCredentialsAddress"
        ? entry.credentials.address
        : credType === "sorobanCredentialsAddressV2"
          ? entry.credentials.addressV2
          : entry.credentials.addressWithDelegates?.addressCredentials;
    if (!addrCreds) {
      throw new Error(`Missing address credentials payload on SorobanAuthorizationEntry (${credType})`);
    }
    const validUntilLedgerSeq =
      options.validUntilLedgerSeq ?? addrCreds.signatureExpirationLedger;
    const preimage = StellarSdk.buildAuthorizationEntryPreimage(
      entry,
      validUntilLedgerSeq,
      passphrase
    );
    const payloadHash = StellarSdk.hash(preimage.toXDR());
    const sig = this.keypair.sign(payloadHash);
    const sessionSigScVal = StellarSdk.xdr.ScVal.scvVec([
      StellarSdk.xdr.ScVal.scvSymbol("Session"),
      StellarSdk.xdr.ScVal.scvBytes(sig),
    ]);

    addrCreds.signature = sessionSigScVal;
    addrCreds.signatureExpirationLedger = validUntilLedgerSeq;

    return {
      signedAuthEntry: entry.toXDR("base64"),
      signerAddress: this.agentAddress || this.keypair.publicKey(),
      signature: bytesToHex(sig),
      signatureXdr: sessionSigScVal.toXDR("base64"),
      signer: this.keypair.publicKey(),
      agentAddress: this.agentAddress,
    };
  }

  /**
   * Announce this provider according to the SEP-0060 specification
   * Emits & responds on BOTH upstream Stellar `stellar:*` and legacy `sep0060:*` channels.
   */
  announce(targetWindow = typeof window !== "undefined" ? window : null) {
    if (!targetWindow || typeof targetWindow.dispatchEvent !== "function") {
      return;
    }

    const detail = Object.freeze({
      info: this.info,
      provider: this,
    });

    for (const evtName of ["stellar:announceProvider", "sep0060:announceProvider"]) {
      targetWindow.dispatchEvent(new CustomEvent(evtName, { detail }));
    }

    if (typeof targetWindow.addEventListener === "function") {
      targetWindow.addEventListener("stellar:requestProvider", () => {
        targetWindow.dispatchEvent(new CustomEvent("stellar:announceProvider", { detail }));
      });
      targetWindow.addEventListener("sep0060:requestProvider", () => {
        targetWindow.dispatchEvent(new CustomEvent("sep0060:announceProvider", { detail }));
      });
    }
  }

  /**
   * Generate injection script for Puppeteer / Playwright page.addInitScript.
   * Zero-secret browser bridge: signing keys MUST remain isolated outside page JS
   * (for example via Playwright page.exposeFunction("__XLM_AGENT_SIGN_TX__", ...)).
   * Refuses any raw Stellar secret seed ("S...") argument.
   */
  static getInjectionScript(agentAddressOrOptions = null, legacyAgentAddress = null) {
    if (legacyAgentAddress !== null) {
      throw new Error(
        "getInjectionScript no longer accepts a secretKey argument; pass only public agentAddress and bind __XLM_AGENT_SIGN_TX__ outside page context"
      );
    }
    const candidate =
      agentAddressOrOptions && typeof agentAddressOrOptions === "object"
        ? agentAddressOrOptions.agentAddress ?? null
        : agentAddressOrOptions;
    if (typeof candidate === "string" && /^S[A-Z2-7]{55}$/.test(candidate.trim())) {
      throw new Error("Refusing to embed Stellar secret key into browser injection script");
    }

    const serializedInfo = JSON.stringify(AGENT_PROVIDER_INFO);
    const serializedAgentAddr = JSON.stringify(candidate || null);

    return `
      (function() {
        const info = Object.freeze(${serializedInfo});
        const agentAddr = ${serializedAgentAddr};

        const provider = Object.freeze({
          info,
          isConnected: async () => true,
          getPublicKey: async () => agentAddr,
          getAddress: async () => ({ address: agentAddr }),
          getNetwork: async () => ({
            network: "PUBLIC",
            networkPassphrase: "Public Global Stellar Network ; September 2015",
          }),
          signTransaction: async (xdr, opts = {}) => {
            if (typeof window.__XLM_AGENT_SIGN_TX__ === "function") {
              return window.__XLM_AGENT_SIGN_TX__(xdr, opts);
            }
            throw new Error("Headless signing bridge (__XLM_AGENT_SIGN_TX__) not bound in page context");
          },
          signMessage: async (message, opts = {}) => {
            if (typeof window.__XLM_AGENT_SIGN_MSG__ === "function") {
              return window.__XLM_AGENT_SIGN_MSG__(message, opts);
            }
            throw new Error("Headless message signing bridge (__XLM_AGENT_SIGN_MSG__) not bound in page context");
          },
          signAuthEntry: async (entryXdr, opts = {}) => {
            if (typeof window.__XLM_AGENT_SIGN_AUTH__ === "function") {
              return window.__XLM_AGENT_SIGN_AUTH__(entryXdr, opts);
            }
            throw new Error("Headless auth signing bridge (__XLM_AGENT_SIGN_AUTH__) not bound in page context");
          }
        });

        window.__XLM_DOMAINS_AGENT__ = Object.freeze({
          info,
          agentAddress: agentAddr,
          provider
        });

        const detail = Object.freeze({ info, provider });
        window.dispatchEvent(new CustomEvent("stellar:announceProvider", { detail }));
        window.dispatchEvent(new CustomEvent("sep0060:announceProvider", { detail }));
        window.addEventListener("stellar:requestProvider", function() {
          window.dispatchEvent(new CustomEvent("stellar:announceProvider", { detail }));
        });
        window.addEventListener("sep0060:requestProvider", function() {
          window.dispatchEvent(new CustomEvent("sep0060:announceProvider", { detail }));
        });

        console.log("[SEP-0060] Injected zero-secret agent bridge for domain:", agentAddr || "ephemeral");
      })();
    `;
  }
}

function normalizeAllowedOriginSet(allowedOrigins) {
  const list = Array.isArray(allowedOrigins) ? allowedOrigins : (allowedOrigins instanceof Set ? Array.from(allowedOrigins) : []);
  const set = new Set();
  for (const item of list) {
    try {
      const u = new URL(String(item || "").trim());
      if (u.protocol === "https:" || u.hostname === "localhost" || u.hostname === "127.0.0.1") {
        set.add(u.origin);
      }
    } catch (_) {}
  }
  return set;
}

function parseStroopsFromDecimalAmount(rawAmt) {
  const str = String(rawAmt ?? "").trim();
  if (!/^\d+(?:\.\d+)?$/.test(str)) {
    throw new Error(`Invalid transaction operation amount: '${rawAmt}'`);
  }
  const [w, f = ""] = str.split(".");
  if (f.length > 7) {
    throw new Error(`Amount exceeds 7 decimals: '${rawAmt}'`);
  }
  return BigInt(`${w}${f.padEnd(7, "0")}`);
}

function readSorobanInvokeContractOp(op) {
  const fnType = typeof op?.func?.switch === "function" ? op.func.switch()?.name : op?.func?.type;
  if (fnType !== "hostFunctionTypeInvokeContract") return null;
  const invoke = typeof op.func.invokeContract === "function" ? op.func.invokeContract() : op.func.invokeContract;
  if (!invoke) return null;
  const scContract = typeof invoke.contractAddress === "function" ? invoke.contractAddress() : invoke.contractAddress;
  const rawFn = typeof invoke.functionName === "function" ? invoke.functionName() : invoke.functionName;
  const fnName = Buffer.isBuffer(rawFn) || rawFn instanceof Uint8Array
    ? Buffer.from(rawFn).toString("utf8")
    : String(rawFn || "");
  const args = typeof invoke.args === "function" ? invoke.args() : (Array.isArray(invoke.args) ? invoke.args : []);
  return { scContract, fnName, args };
}

function isContractCallAllowlisted(mandate, contractId, fnName) {
  if (!mandate || typeof mandate !== "object") return false;
  if (Array.isArray(mandate.allowedCalls)) {
    return mandate.allowedCalls.some(
      (c) => c && String(c.contractId || "") === contractId && String(c.functionName || c.fnName || "") === fnName
    );
  }
  const hasContracts = Array.isArray(mandate.allowedContracts) && mandate.allowedContracts.length > 0;
  const hasFunctions = Array.isArray(mandate.allowedFunctions) && mandate.allowedFunctions.length > 0;
  if (!hasContracts || !hasFunctions) return false;
  return mandate.allowedContracts.includes(contractId) && mandate.allowedFunctions.includes(fnName);
}

function sumSpendFromContractCall(fnName, args) {
  let amtIdx = -1;
  if (fnName === "transfer" || fnName === "transfer_muxed" || fnName === "approve") {
    if (args.length >= 3) amtIdx = 2;
  } else if (fnName === "transfer_from" || fnName === "burn_from") {
    if (args.length >= 4 && fnName === "transfer_from") amtIdx = 3;
    else if (args.length >= 3 && fnName === "burn_from") amtIdx = 2;
  } else if (fnName === "burn") {
    if (args.length >= 2) amtIdx = 1;
  }
  if (amtIdx < 0) return null;
  const nativeAmt = StellarSdk.scValToNative(args[amtIdx]);
  const bi = BigInt(nativeAmt);
  if (bi < 0n) {
    throw new Error(`Negative amount in Soroban ${fnName} invocation`);
  }
  return bi;
}

function extractTransactionSpendStroops(xdr, passphrase, mandate = null) {
  const tx = StellarSdk.TransactionBuilder.fromXDR(String(xdr || ""), passphrase);
  if (tx instanceof StellarSdk.FeeBumpTransaction) {
    throw new Error("FeeBumpTransaction is not directly signable via session bridge");
  }
  const ops = tx.operations || [];
  let total = 0n;
  for (const op of ops) {
    if (op.type === "payment") {
      total += parseStroopsFromDecimalAmount(op.amount);
    } else if (op.type === "pathPaymentStrictReceive") {
      total += parseStroopsFromDecimalAmount(op.sendMax);
    } else if (op.type === "pathPaymentStrictSend") {
      total += parseStroopsFromDecimalAmount(op.sendAmount);
    } else if (op.type === "invokeHostFunction") {
      const invoked = readSorobanInvokeContractOp(op);
      if (!invoked) {
        throw new Error("Signing bridge blocked: uninspectable invokeHostFunction under active mandate");
      }
      const contractId = invoked.scContract ? StellarSdk.Address.fromScAddress(invoked.scContract).toString() : "";
      const topSpent = sumSpendFromContractCall(invoked.fnName, invoked.args);
      if (topSpent === null && !isContractCallAllowlisted(mandate, contractId, invoked.fnName)) {
        throw new Error(
          `Signing bridge blocked: unrecognized Soroban call '${invoked.fnName}' on ${contractId || "unknown"} is not allowlisted`
        );
      }

      const authEntries = Array.isArray(op.auth) ? op.auth : [];
      let authTotal = 0n;
      let matchedTopInRootAuth = false;
      for (const entry of authEntries) {
        const rootInv = typeof entry?.rootInvocation === "function" ? entry.rootInvocation() : entry?.rootInvocation;
        if (!rootInv) continue;
        const rootFnObj = typeof rootInv.function === "function" ? rootInv.function() : rootInv.function;
        const rootFnKind = typeof rootFnObj?.switch === "function" ? rootFnObj.switch()?.name : rootFnObj?.type;
        if (topSpent !== null && rootFnKind === "sorobanAuthorizedFunctionTypeContractFn") {
          const cf = typeof rootFnObj.contractFn === "function" ? rootFnObj.contractFn() : rootFnObj.contractFn;
          const scC = typeof cf?.contractAddress === "function" ? cf.contractAddress() : cf?.contractAddress;
          const rContract = scC ? StellarSdk.Address.fromScAddress(scC).toString() : "";
          const rawFn = typeof cf?.functionName === "function" ? cf.functionName() : cf?.functionName;
          const rFnName = Buffer.isBuffer(rawFn) || rawFn instanceof Uint8Array
            ? Buffer.from(rawFn).toString("utf8")
            : String(rawFn || "");
          if (!matchedTopInRootAuth && rContract === contractId && rFnName === invoked.fnName) {
            const rootSpent = sumInvocationSpendStroops(rootInv, mandate);
            authTotal += rootSpent > topSpent ? rootSpent : topSpent;
            matchedTopInRootAuth = true;
            continue;
          }
        }
        authTotal += sumInvocationSpendStroops(rootInv, mandate);
      }
      if (matchedTopInRootAuth) {
        total += authTotal;
      } else {
        total += (topSpent || 0n) + authTotal;
      }
    } else {
      throw new Error(`Signing bridge blocked: unsupported operation '${op.type}' under active mandate`);
    }
  }
  return total;
}

function sumInvocationSpendStroops(inv, mandate = null) {
  if (!inv) return 0n;
  let total = 0n;
  const fnObj = typeof inv.function === "function" ? inv.function() : inv.function;
  const fnKind = typeof fnObj?.switch === "function" ? fnObj.switch()?.name : fnObj?.type;
  if (fnKind === "sorobanAuthorizedFunctionTypeContractFn") {
    const cf = typeof fnObj.contractFn === "function" ? fnObj.contractFn() : fnObj.contractFn;
    const scContract = typeof cf?.contractAddress === "function" ? cf.contractAddress() : cf?.contractAddress;
    const contractId = scContract ? StellarSdk.Address.fromScAddress(scContract).toString() : "";
    const rawFn = typeof cf?.functionName === "function" ? cf.functionName() : cf?.functionName;
    const fnName = Buffer.isBuffer(rawFn) || rawFn instanceof Uint8Array
      ? Buffer.from(rawFn).toString("utf8")
      : String(rawFn || "");
    const args = typeof cf?.args === "function" ? cf.args() : (Array.isArray(cf?.args) ? cf.args : []);
    const spent = sumSpendFromContractCall(fnName, args);
    if (spent !== null) {
      total += spent;
    } else if (!isContractCallAllowlisted(mandate, contractId, fnName)) {
      throw new Error(
        `Signing bridge blocked: unrecognized Soroban auth sub-invocation '${fnName}' on ${contractId || "unknown"}`
      );
    }
  } else {
    throw new Error(`Signing bridge blocked: non-contract Soroban auth function '${fnKind || "unknown"}'`);
  }
  const subs = typeof inv.subInvocations === "function" ? inv.subInvocations() : (Array.isArray(inv.subInvocations) ? inv.subInvocations : []);
  for (const sub of subs) {
    total += sumInvocationSpendStroops(sub, mandate);
  }
  return total;
}

function extractAuthEntrySpendStroops(entryXdr, mandate = null) {
  const entry = StellarSdk.xdr.SorobanAuthorizationEntry.fromXDR(String(entryXdr || ""), "base64");
  const rootInv = typeof entry.rootInvocation === "function" ? entry.rootInvocation() : entry.rootInvocation;
  return sumInvocationSpendStroops(rootInv, mandate);
}

async function resolveActiveMandate(activeMandate) {
  const mandate = typeof activeMandate === "function" ? await activeMandate() : activeMandate;
  if (!mandate || typeof mandate !== "object") {
    throw new Error("Signing bridge blocked: missing active mandate");
  }
  return mandate;
}

async function assertHostOriginAndMandateAuthorized({ allowedOriginSet, activeMandate, getTrustedOrigin, extractedStroops = 0n }) {
  const rawOrigin = await getTrustedOrigin();
  let parsedOrigin = "";
  try {
    parsedOrigin = new URL(String(rawOrigin || "")).origin;
  } catch {
    parsedOrigin = "";
  }
  if (!parsedOrigin || allowedOriginSet.size === 0 || !allowedOriginSet.has(parsedOrigin)) {
    throw new Error(`Unauthorized signing bridge origin: '${rawOrigin || "missing"}'`);
  }

  const mandate = await resolveActiveMandate(activeMandate);
  if (mandate.revoked || mandate.consumed) {
    throw new Error("Signing bridge blocked: active mandate has already been revoked or consumed");
  }
  if (mandate.expiresAt !== undefined && mandate.expiresAt !== null && Date.now() > Number(mandate.expiresAt)) {
    throw new Error("Signing bridge blocked: active mandate has expired");
  }
  if (Array.isArray(mandate.allowedOrigins) && mandate.allowedOrigins.length > 0 && !mandate.allowedOrigins.includes(parsedOrigin)) {
    throw new Error(`Signing bridge blocked: origin '${parsedOrigin}' is outside mandate allowedOrigins`);
  }
  const capStroops = mandate.maxAmountStroops !== undefined && mandate.maxAmountStroops !== null
    ? BigInt(mandate.maxAmountStroops)
    : (mandate.maxAmountCents !== undefined && mandate.maxAmountCents !== null
      ? BigInt(Math.trunc(Number(mandate.maxAmountCents))) * 100_000n
      : null);
  if (capStroops !== null && extractedStroops > capStroops) {
    throw new Error(`Signing bridge blocked: XDR spend (${extractedStroops} stroops) exceeds mandate cap (${capStroops} stroops)`);
  }
}

/**
 * Create fail-closed host-origin- and XDR-mandate-gated bridge handlers (`__XLM_AGENT_SIGN_TX__`
 * and `__XLM_AGENT_SIGN_AUTH__`). Never trusts page-supplied `opts.origin` or `opts.amountCents`;
 * resolves origin strictly from host-side `getTrustedOrigin()` and verifies decoded XDR amounts.
 */
export function createAuthorizedBridgeHandlers({ allowedOrigins = [], activeMandate, provider, getTrustedOrigin } = {}) {
  if (!provider || typeof provider.signTransaction !== "function" || typeof provider.signAuthEntry !== "function") {
    throw new Error("createAuthorizedBridgeHandlers requires a valid HeadlessAgentProvider instance");
  }
  if (typeof getTrustedOrigin !== "function") {
    throw new Error("createAuthorizedBridgeHandlers requires a host-bound getTrustedOrigin() callback");
  }
  const allowedOriginSet = normalizeAllowedOriginSet(allowedOrigins);
  if (allowedOriginSet.size === 0) {
    throw new Error("createAuthorizedBridgeHandlers requires at least one valid origin in allowedOrigins");
  }

  const signTransaction = async (xdr, opts = {}) => {
    const passphrase = opts?.networkPassphrase || provider.networkPassphrase || StellarSdk.Networks.PUBLIC;
    const mandate = await resolveActiveMandate(activeMandate);
    const extractedStroops = extractTransactionSpendStroops(xdr, passphrase, mandate);
    await assertHostOriginAndMandateAuthorized({ allowedOriginSet, activeMandate: mandate, getTrustedOrigin, extractedStroops });
    return provider.signTransaction(xdr, opts);
  };

  const signAuthEntry = async (entryXdr, opts = {}) => {
    const mandate = await resolveActiveMandate(activeMandate);
    const extractedStroops = extractAuthEntrySpendStroops(entryXdr, mandate);
    await assertHostOriginAndMandateAuthorized({ allowedOriginSet, activeMandate: mandate, getTrustedOrigin, extractedStroops });
    return provider.signAuthEntry(entryXdr, opts);
  };

  return Object.freeze({
    signTransaction,
    signAuthEntry,
    __XLM_AGENT_SIGN_TX__: signTransaction,
    __XLM_AGENT_SIGN_AUTH__: signAuthEntry,
  });
}
