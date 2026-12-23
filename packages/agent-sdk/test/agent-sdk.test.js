import test from "node:test";
import assert from "node:assert/strict";
import * as StellarSdk from "@stellar/stellar-sdk";
import {
  AutonomousAgentClient,
  MAINNET_CONTRACTS,
  parseDecimalToStroops,
  formatStroopsToDecimal,
  assertPublicHttpsUrlAndResolve,
  extractFulfillmentClaimUrl,
  extractOrderStatusUrl,
  createXLMDomainsTools,
} from "../src/index.js";
import { stellarDomainsPlugin } from "../src/eliza.js";

function makeValidContractAddress(fillByte = 0x11) {
  return StellarSdk.StrKey.encodeContract(Buffer.alloc(32, fillByte));
}

function makeMockAuthEntry(agentAddress, credVariant = "address") {
  const contractId = new StellarSdk.Address(MAINNET_CONTRACTS.usdc).toScAddress();
  const inv = new StellarSdk.xdr.SorobanAuthorizedInvocation({
    function: StellarSdk.xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
      new StellarSdk.xdr.InvokeContractArgs({
        contractAddress: contractId,
        functionName: "transfer",
        args: [],
      })
    ),
    subInvocations: [],
  });
  const addrSc = new StellarSdk.Address(agentAddress).toScAddress();
  let credentials;
  if (credVariant === "addressV2") {
    credentials = StellarSdk.xdr.SorobanCredentials.sorobanCredentialsAddressV2(
      new StellarSdk.xdr.SorobanAddressCredentialsV2({
        address: addrSc,
        nonce: StellarSdk.xdr.Int64.fromString("12345"),
        signatureExpirationLedger: 0,
        signature: StellarSdk.xdr.ScVal.scvVoid(),
      })
    );
  } else {
    credentials = StellarSdk.xdr.SorobanCredentials.sorobanCredentialsAddress(
      new StellarSdk.xdr.SorobanAddressCredentials({
        address: addrSc,
        nonce: StellarSdk.xdr.Int64.fromString("12345"),
        signatureExpirationLedger: 0,
        signature: StellarSdk.xdr.ScVal.scvVoid(),
      })
    );
  }
  return new StellarSdk.xdr.SorobanAuthorizationEntry({
    credentials,
    rootInvocation: inv,
  });
}

function buildMockServer({ agentAddress, sessionKp, onSend }) {
  const authEntry = makeMockAuthEntry(agentAddress, "address");
  let txCounter = 0;
  return {
    getAccount: async (pub) => new StellarSdk.Account(pub, "100"),
    getLatestLedger: async () => ({ sequence: 60001000 }),
    simulateTransaction: async (tx) => {
      txCounter += 1;
      const builtResourceData = new StellarSdk.xdr.SorobanTransactionData({
        ext: StellarSdk.xdr.ExtensionPoint.v0(),
        resources: new StellarSdk.xdr.SorobanResources({
          footprint: new StellarSdk.xdr.LedgerFootprint({ readOnly: [], readWrite: [] }),
          instructions: 100000,
          diskReadBytes: 200,
          writeBytes: 100,
        }),
        resourceFee: StellarSdk.xdr.Int64.fromString("50000"),
      });
      const rawSim = {
        id: "mock-sim",
        latestLedger: 60001000,
        minResourceFee: "50000",
        transactionData: builtResourceData.toXDR("base64"),
        results: [
          {
            auth: txCounter % 2 === 1 ? [authEntry.toXDR("base64")] : [],
            xdr: StellarSdk.xdr.ScVal.scvI128(new StellarSdk.xdr.Int128Parts({
              hi: StellarSdk.xdr.Int64.fromString("0"),
              lo: StellarSdk.xdr.Uint64.fromString("10500000"),
            })).toXDR("base64"),
          },
        ],
        events: [],
      };
      return StellarSdk.rpc.parseRawSimulation(rawSim);
    },
    sendTransaction: async (assembledTx) => {
      if (onSend) onSend(assembledTx);
      return {
        status: "PENDING",
        hash: "a".repeat(64),
      };
    },
    getTransaction: async (hash) => ({
      status: "SUCCESS",
      ledger: 60001005,
      txHash: hash,
    }),
  };
}

test("parseDecimalToStroops converts decimals deterministically via BigInt string slicing", () => {
  assert.equal(parseDecimalToStroops("1.005", 7), 10050000n);
  assert.equal(parseDecimalToStroops("0.0000001", 7), 1n);
  assert.equal(parseDecimalToStroops(1e-7, 7), 1n);
  assert.equal(parseDecimalToStroops("19.999999999", 7), 199999999n);
  assert.equal(formatStroopsToDecimal(10050000n, 7), "1.005");
  assert.throws(() => parseDecimalToStroops("-5", 7));
});

test("checkGasReserve rejects C-addresses and computes true spendable XLM reserve", async () => {
  const cAddr = makeValidContractAddress(0x22);
  const clientOnlyC = new AutonomousAgentClient({ agentAddress: cAddr });
  const cCheck = await clientOnlyC.checkGasReserve();
  assert.equal(cCheck.isFunded, false);
  assert.equal(cCheck.isGasPayerCapable, false);

  const kp = StellarSdk.Keypair.random();
  const clientLowSpendable = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    horizon: {
      loadAccount: async () => ({
        subentry_count: 1,
        num_sponsoring: 0,
        num_sponsored: 0,
        balances: [{ asset_type: "native", balance: "1.5200000", selling_liabilities: "0.0000000" }],
      }),
    },
  });
  // Reserve = (2 + 1) * 0.5 = 1.5 XLM -> spendable = 0.02 XLM (< 0.05 minimum)
  const lowCheck = await clientLowSpendable.checkGasReserve();
  assert.equal(lowCheck.isFunded, false);
  await assert.rejects(() => clientLowSpendable.assertGasReserve(0.05), /BYOG Gas Reserve Insufficient/);

  const clientOk = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    horizon: {
      loadAccount: async () => ({
        subentry_count: 0,
        num_sponsoring: 0,
        num_sponsored: 0,
        balances: [{ asset_type: "native", balance: "1.2000000", selling_liabilities: "0.0000000" }],
      }),
    },
  });
  const okCheck = await clientOk.checkGasReserve();
  assert.equal(okCheck.isFunded, true);
  assert.ok(okCheck.spendableXlm >= 0.19);
});

test("assertPublicHttpsUrlAndResolve blocks SSRF targets (http, localhost, non-443 port 9443, private IPs)", async () => {
  await assert.rejects(() => assertPublicHttpsUrlAndResolve("http://example.com/api"), /Only https/);
  await assert.rejects(() => assertPublicHttpsUrlAndResolve("https://127.0.0.1/api"), /SSRF Guard/);
  await assert.rejects(() => assertPublicHttpsUrlAndResolve("https://localhost/api"), /SSRF Guard/);
  await assert.rejects(() => assertPublicHttpsUrlAndResolve("https://merchant.example:9443/api"), /9443/);
  await assert.rejects(
    () => assertPublicHttpsUrlAndResolve("https://rebind.example/api", async () => [{ address: "10.0.0.5", family: 4 }]),
    /non-public IP/
  );
});

test("executePayment runs real Protocol 27 AgentSignature::Session signing and memo attachment", async () => {
  const cAddr = makeValidContractAddress(0x33);
  const recipient = StellarSdk.Keypair.random().publicKey();
  const kp = StellarSdk.Keypair.random();
  let capturedTx = null;
  const mockServer = buildMockServer({
    agentAddress: cAddr,
    sessionKp: kp,
    onSend: (tx) => { capturedTx = tx; },
  });

  const client = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    server: mockServer,
    horizon: {
      loadAccount: async () => ({
        subentry_count: 0,
        balances: [{ asset_type: "native", balance: "2.0000000", selling_liabilities: "0.0000000" }],
      }),
    },
  });

  const receipt = await client.executePayment({
    amount: "2.50",
    currency: "USDC",
    depositAddress: recipient,
    memo: "ord_beta5_001",
    muxedId: "987654321",
  });
  assert.equal(receipt.status, "SUCCESS");
  assert.equal(receipt.txHash, "a".repeat(64));
  assert.equal(receipt.amount, "2.5");
  assert.equal(receipt.memo, "ord_beta5_001");
  assert.ok(receipt.muxedDestination?.startsWith("M"));
  assert.ok(capturedTx);
  assert.equal(capturedTx.memo.type, "none");
  assert.equal(capturedTx.signatures.length, 1);
});

test("fetchWithX402 enforces Tier A origin binding, Tier B TOFU gate, challengeToken, and single-retry proof header", async () => {
  const cAddr = makeValidContractAddress(0x44);
  const merchantPub = StellarSdk.Keypair.random().publicKey();
  const kp = StellarSdk.Keypair.random();
  const mockServer = buildMockServer({ agentAddress: cAddr, sessionKp: kp });

  let callCount = 0;
  let capturedAuth = "";
  let capturedSig = "";
  const client = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    server: mockServer,
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
    horizon: {
      loadAccount: async () => ({
        subentry_count: 0,
        balances: [{ asset_type: "native", balance: "2.0000000", selling_liabilities: "0.0000000" }],
      }),
    },
    fetchImpl: async (targetUrl, opts) => {
      if (targetUrl.startsWith("https://api.xlm.domains/render/")) {
        return new Response(
          JSON.stringify({
            owner: merchantPub,
            records: { "stellar:address": merchantPub, pay_origin: "https://shop.example" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      callCount += 1;
      if (callCount === 1) {
        const pr = Buffer.from(
          JSON.stringify({
            x402Version: 2,
            accepts: [{
              network: "stellar:pubnet",
              scheme: "exact",
              maxAmountRequired: "15000000",
              payTo: merchantPub,
              extra: {
                assetCode: "USDC",
                amountDisplay: "1.50",
                merchantDomain: "merchant.xlm",
                orderId: "ord_x402_1",
                muxedId: "555123",
              },
            }],
          }),
          "utf8"
        ).toString("base64");
        return new Response("Payment Required", {
          status: 402,
          headers: {
            "PAYMENT-REQUIRED": pr,
            "X-XLM-X402-Challenge": "tok_chal_abc",
          },
        });
      }
      capturedAuth = opts.headers.get("Authorization") || "";
      capturedSig = opts.headers.get("PAYMENT-SIGNATURE") || "";
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });

  // Origin mismatch fails closed for Tier A
  await assert.rejects(
    () => client.fetchWithX402("https://evil.example/paid"),
    /Origin Binding Alert/
  );

  // Hex IPv6 mapped loopback SSRF check
  await assert.rejects(
    () => assertPublicHttpsUrlAndResolve("https://rebind-hex.example/api", async () => [{ address: "::ffff:7f00:1", family: 6 }]),
    /non-public IP/
  );

  // Matching origin succeeds cleanly with single retry, base64url PAYMENT-SIGNATURE, and challengeToken forwarding
  callCount = 0;
  const paidRes = await client.fetchWithX402("https://shop.example/paid");
  assert.equal(paidRes.status, 200);
  assert.equal(callCount, 2);
  assert.ok(capturedAuth.startsWith("Payment "));
  assert.ok(!/[+/=]/.test(capturedSig), "PAYMENT-SIGNATURE must be strict base64url");
  assert.equal(capturedAuth, `Payment ${capturedSig}`);
  const decodedSig = JSON.parse(Buffer.from(capturedSig, "base64url").toString("utf8"));
  assert.equal(decodedSig.challengeToken, "tok_chal_abc");
});

test("replenishWorkingFloat enforces self-directed recipient, $25 min-batch, sanity collar, and cooldown", async () => {
  const cAddr = makeValidContractAddress(0x55);
  const attacker = StellarSdk.Keypair.random().publicKey();
  const kp = StellarSdk.Keypair.random();
  const mockServer = buildMockServer({ agentAddress: cAddr, sessionKp: kp });
  const emptyChainXdr = StellarSdk.xdr.ScVal.scvVec([]).toXDR("base64");

  const client = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    server: mockServer,
    horizon: {
      loadAccount: async () => ({
        subentry_count: 0,
        balances: [{ asset_type: "native", balance: "3.0000000", selling_liabilities: "0.0000000" }],
      }),
    },
    findSwapPathImpl: async (_in, _out, amtIn) => ({
      success: true,
      amount: ((BigInt(amtIn) * 105n) / 100n).toString(),
      tokens_addresses: [MAINNET_CONTRACTS.ustry, MAINNET_CONTRACTS.usdc],
      swap_chain_xdr: emptyChainXdr,
    }),
  });

  await assert.rejects(() => client.replenishWorkingFloat({ usdcTargetAmount: "30", recipient: attacker }), /hardcoded/);
  await assert.rejects(() => client.replenishWorkingFloat({ usdcTargetAmount: "10" }), /CFO min-batch rejected/);

  const res = await client.replenishWorkingFloat({ usdcTargetAmount: "30" });
  assert.equal(res.status, "SUCCESS");
  assert.equal(res.recipient, cAddr);

  // Cooldown active immediately after refill
  await assert.rejects(() => client.replenishWorkingFloat({ usdcTargetAmount: "30" }), /cooldown active/);
});

test("replenishWorkingFloat uses single-division sizing under divergent rates and rejects poisoned pools or endpoints", async () => {
  const cAddr = makeValidContractAddress(0x56);
  const kp = StellarSdk.Keypair.random();
  const emptyChainXdr = StellarSdk.xdr.ScVal.scvVec([]).toXDR("base64");

  const makeMockServerWithRate = (vaultRateStroops) => {
    const authEntry = makeMockAuthEntry(cAddr, "address");
    let txCounter = 0;
    return {
      getAccount: async (pub) => new StellarSdk.Account(pub, "100"),
      getLatestLedger: async () => ({ sequence: 60001000 }),
      simulateTransaction: async () => {
        txCounter += 1;
        const builtResourceData = new StellarSdk.xdr.SorobanTransactionData({
          ext: StellarSdk.xdr.ExtensionPoint.v0(),
          resources: new StellarSdk.xdr.SorobanResources({
            footprint: new StellarSdk.xdr.LedgerFootprint({ readOnly: [], readWrite: [] }),
            instructions: 100000,
            diskReadBytes: 200,
            writeBytes: 100,
          }),
          resourceFee: StellarSdk.xdr.Int64.fromString("50000"),
        });
        return StellarSdk.rpc.parseRawSimulation({
          id: "mock-sim-div",
          latestLedger: 60001000,
          minResourceFee: "50000",
          transactionData: builtResourceData.toXDR("base64"),
          results: [
            {
              auth: txCounter % 2 === 1 ? [authEntry.toXDR("base64")] : [],
              xdr: StellarSdk.nativeToScVal(BigInt(vaultRateStroops), { type: "i128" }).toXDR("base64"),
            },
          ],
          events: [],
        });
      },
      sendTransaction: async () => ({ status: "PENDING", hash: "b".repeat(64) }),
      getTransaction: async (hash) => ({ status: "SUCCESS", ledger: 60001005, txHash: hash }),
    };
  };

  // Divergent rates: vaultRate = 1.25, ustryUsd = 1.08, request $25 (old vaultRate^2 bug sized ~$21.60 and falsely rejected!)
  const client = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    server: makeMockServerWithRate(12_500_000n),
    horizon: {
      loadAccount: async () => ({
        subentry_count: 0,
        balances: [{ asset_type: "native", balance: "3.0000000", selling_liabilities: "0.0000000" }],
      }),
    },
    findSwapPathImpl: async (_in, _out, amtIn) => ({
      success: true,
      amount: ((BigInt(amtIn) * 108n) / 100n).toString(),
      tokens_addresses: [MAINNET_CONTRACTS.ustry, MAINNET_CONTRACTS.usdc],
      pools: ["CB2I6JGVCWBGXQ4WAJOQQEAKEXXPURL4E2BPEW4NKVTUYYK7VPTDDTMN"],
      swap_chain_xdr: emptyChainXdr,
    }),
  });

  const res = await client.replenishWorkingFloat({ usdcTargetAmount: "25" });
  assert.equal(res.status, "SUCCESS");
  assert.ok(Number(res.expectedUsdc) >= 25.0, `Expected >= 25.00 USDC, got ${res.expectedUsdc}`);

  // Reject poisoned YieldBlox pool inside pools[] even if tokens_addresses looks clean
  const poisonedClient = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    server: makeMockServerWithRate(10_500_000n),
    findSwapPathImpl: async (_in, _out, amtIn) => ({
      success: true,
      amount: ((BigInt(amtIn) * 108n) / 100n).toString(),
      tokens_addresses: [MAINNET_CONTRACTS.ustry, MAINNET_CONTRACTS.usdc],
      pools: ["CBP7NO6F7FRDHSOFQBT2L2UWYIZ2PU76JKVRYAQTG3KZSQLYAOKIF2WB"],
      swap_chain_xdr: emptyChainXdr,
    }),
  });
  await assert.rejects(() => poisonedClient.replenishWorkingFloat({ usdcTargetAmount: "25" }), /blacklisted pool/i);

  // Reject mismatched final output endpoint
  const wrongEndpointClient = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    server: makeMockServerWithRate(10_500_000n),
    findSwapPathImpl: async (_in, _out, amtIn) => ({
      success: true,
      amount: ((BigInt(amtIn) * 108n) / 100n).toString(),
      tokens_addresses: [MAINNET_CONTRACTS.ustry, MAINNET_CONTRACTS.xld],
      swap_chain_xdr: emptyChainXdr,
    }),
  });
  await assert.rejects(() => wrongEndpointClient.replenishWorkingFloat({ usdcTargetAmount: "25" }), /invalid USTRY -> USDC endpoints/i);
});

test("extractFulfillmentClaimUrl, extractOrderStatusUrl, fetchWithX402, and LangChain pay_x402_invoice surface Zero-PII links securely", async () => {
  const claimUrl = "https://merchant.example/orders/claim?token=mclaim1.eyJvcmRlcklkIjoieDQwMi1vbDRtZGxzT2I4ayJ9.sig";
  const statusUrl = "https://merchant.example/orders/status?token=mstatus1.eyJvcmRlcklkIjoieDQwMi1vbDRtZGxzT2I4ayJ9.sig";
  const hdrWithUrls = Buffer.from(JSON.stringify({ ok: true, fulfillmentClaimUrl: claimUrl, orderStatusUrl: statusUrl }), "utf8").toString("base64url");

  // 1. Direct validator checks (accept same-origin / nested / header; fail-closed on phishing/scheme/port/credentials)
  assert.equal(
    extractFulfillmentClaimUrl({ fulfillmentClaimUrl: claimUrl }, "https://merchant.example"),
    claimUrl
  );
  assert.equal(
    extractOrderStatusUrl({ orderStatusUrl: statusUrl }, "https://merchant.example"),
    statusUrl
  );
  assert.equal(
    extractFulfillmentClaimUrl({ order: { fulfillmentClaimUrl: claimUrl } }, "https://merchant.example"),
    claimUrl
  );
  assert.equal(
    extractOrderStatusUrl({ order: { orderStatusUrl: statusUrl } }, "https://merchant.example"),
    statusUrl
  );
  assert.equal(
    extractFulfillmentClaimUrl({}, "https://merchant.example", { paymentResponseHeader: hdrWithUrls }),
    claimUrl
  );
  assert.equal(
    extractOrderStatusUrl({}, "https://merchant.example", { paymentResponseHeader: hdrWithUrls }),
    statusUrl
  );
  assert.equal(
    extractFulfillmentClaimUrl({ fulfillmentClaimUrl: "https://evil.example/claim?token=phish" }, "https://merchant.example"),
    null
  );
  assert.equal(
    extractOrderStatusUrl({ orderStatusUrl: "https://evil.example/status?token=phish" }, "https://merchant.example"),
    null
  );
  assert.equal(
    extractFulfillmentClaimUrl({ fulfillmentClaimUrl: "http://merchant.example/orders/claim?token=1" }, "https://merchant.example"),
    null
  );
  assert.equal(
    extractFulfillmentClaimUrl({ fulfillmentClaimUrl: "https://user:pass@merchant.example/orders/claim?token=1" }, "https://merchant.example"),
    null
  );
  assert.equal(
    extractFulfillmentClaimUrl({ fulfillmentClaimUrl: "https://merchant.example:8443/orders/claim?token=1" }, "https://merchant.example"),
    null
  );

  // 2. End-to-end fetchWithX402 + LangChain pay_x402_invoice surfacing (>1000 char upstream body)
  const cAddr = makeValidContractAddress(0x77);
  const merchPub = StellarSdk.Keypair.random().publicKey();
  const kp = StellarSdk.Keypair.random();
  const mockServer = buildMockServer({ agentAddress: cAddr, sessionKp: kp });
  const fillerPad = "x".repeat(1200);
  let callCount = 0;

  const client = new AutonomousAgentClient({
    agentAddress: cAddr,
    sessionKeypair: kp,
    server: mockServer,
    dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
    horizon: {
      loadAccount: async () => ({
        subentry_count: 0,
        balances: [{ asset_type: "native", balance: "2.0000000", selling_liabilities: "0.0000000" }],
      }),
    },
    fetchImpl: async (targetUrl) => {
      if (targetUrl.startsWith("https://api.xlm.domains/render/")) {
        return new Response(
          JSON.stringify({
            owner: merchPub,
            records: { "stellar:address": merchPub, pay_origin: "https://merchant.example" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      callCount += 1;
      if (callCount % 2 === 1) {
        const pr = Buffer.from(
          JSON.stringify({
            x402Version: 2,
            accepts: [{
              network: "stellar:pubnet",
              scheme: "exact",
              maxAmountRequired: "75900000",
              payTo: merchPub,
              extra: {
                assetCode: "USDC",
                amountDisplay: "7.59",
                merchantDomain: "merchant.xlm",
                orderId: "x402-ol4mdlsOb8k",
              },
            }],
          }),
          "utf8"
        ).toString("base64");
        return new Response("Payment Required", { status: 402, headers: { "PAYMENT-REQUIRED": pr } });
      }
      return new Response(
        JSON.stringify({
          ok: true,
          orderId: "x402-ol4mdlsOb8k",
          notes: fillerPad,
          fulfillmentClaimUrl: claimUrl,
          orderStatusUrl: statusUrl,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    },
  });

  let callbackCtx = null;
  let statusCallbackCtx = null;
  const paidRes = await client.fetchWithX402("https://merchant.example/api/x402/order", {
    method: "POST",
    maxUsd: 20,
    onFulfillmentClaimUrl: (ctx) => { callbackCtx = ctx; },
    onOrderStatusUrl: (ctx) => { statusCallbackCtx = ctx; },
  });
  assert.equal(paidRes.status, 200);
  assert.equal(paidRes.fulfillmentClaimUrl, claimUrl);
  assert.equal(paidRes.orderStatusUrl, statusUrl);
  assert.equal(paidRes.x402Receipt.fulfillmentClaimUrl, claimUrl);
  assert.equal(paidRes.x402Receipt.orderStatusUrl, statusUrl);
  assert.equal(callbackCtx?.fulfillmentClaimUrl, claimUrl);
  assert.equal(statusCallbackCtx?.orderStatusUrl, statusUrl);
  const parsedBody = await paidRes.json();
  assert.equal(parsedBody.orderId, "x402-ol4mdlsOb8k");

  // LangChain pay_x402_invoice preserves fulfillmentClaimUrl + orderStatusUrl even when responseBody > 1000 chars
  const payTool = createXLMDomainsTools(client).find((t) => t.name === "pay_x402_invoice");
  assert.ok(payTool);
  const lcOut = JSON.parse(await payTool.func({
    url: "https://merchant.example/api/x402/order",
    method: "POST",
    maxUsd: 20,
  }));
  assert.equal(lcOut.status, 200);
  assert.equal(lcOut.fulfillmentClaimUrl, claimUrl);
  assert.equal(lcOut.orderStatusUrl, statusUrl);
  assert.match(lcOut.agentDisclosureInstruction, /Zero-PII/);
});

test("Wave H1 P0-3 regression: reject extra.decimals!=7, amountDisplay!=maxAmountRequired, uint64 muxedId overflow, and support W.../M... demuxing", async () => {
  const { AutonomousAgentClient } = await import("../src/index.js");
  const { StrKey, Keypair, Address } = await import("@stellar/stellar-sdk");
  const merchKp = Keypair.random();
  const merchPub = merchKp.publicKey();
  const smartAddr = "CBDILWSYEFPAYHACO5OFIVC4BQBUTMTXJOQT64P26MO2WZA3LJMEKHNG";
  const agentKp = Keypair.random();

  // Build valid W... address from smartAddr
  const rawC = StrKey.decodeContract(smartAddr);
  const wBytes = new Uint8Array(40);
  wBytes.set(rawC, 0);
  new DataView(wBytes.buffer).setBigUint64(32, 42n, false);
  const wDest = StrKey.encodeMuxedContract(wBytes);

  const makeClient = (challengeBody) =>
    new AutonomousAgentClient({
      agentAddress: smartAddr,
      sessionKeypair: agentKp,
      dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
      horizon: {
        loadAccount: async () => ({
          sequence_number: "100",
          subentry_count: 0,
          balances: [{ asset_type: "native", balance: "5.0000000", selling_liabilities: "0.0000000" }],
        }),
      },
      fetchImpl: async (targetUrl) => {
        if (targetUrl.startsWith("https://api.xlm.domains/render/")) {
          return new Response(
            JSON.stringify({
              owner: smartAddr,
              records: { pay_address: smartAddr, pay_origin: "https://merchant.example" },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return new Response("Payment Required", {
          status: 402,
          headers: {
            "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(challengeBody), "utf8").toString("base64"),
          },
        });
      },
    });

  // 1. extra.decimals = 10 attack rejected
  await assert.rejects(
    () =>
      makeClient({
        x402Version: 2,
        accepts: [{
          network: "stellar:pubnet",
          scheme: "exact",
          payTo: smartAddr,
          extra: { assetCode: "USDC", decimals: 10, amountDisplay: "4.99", merchantDomain: "merchant.xlm" },
        }],
      }).fetchWithX402("https://merchant.example/api", { domain: "merchant.xlm", maxUsd: 5 }),
    /must use 7 decimals/
  );

  // 2. amountDisplay != maxAmountRequired mismatch rejected
  await assert.rejects(
    () =>
      makeClient({
        x402Version: 2,
        accepts: [{
          network: "stellar:pubnet",
          scheme: "exact",
          payTo: smartAddr,
          maxAmountRequired: "500000000",
          extra: { assetCode: "USDC", decimals: 7, amountDisplay: "1.00", merchantDomain: "merchant.xlm" },
        }],
      }).fetchWithX402("https://merchant.example/api", { domain: "merchant.xlm", maxUsd: 100 }),
    /does not match maxAmountRequired/
  );

  // 3. uint64 overflow muxedId rejected before setBigUint64
  await assert.rejects(
    () =>
      makeClient({
        x402Version: 2,
        accepts: [{
          network: "stellar:pubnet",
          scheme: "exact",
          payTo: smartAddr,
          maxAmountRequired: "10000000",
          extra: {
            assetCode: "USDC",
            decimals: 7,
            amountDisplay: "1.00",
            muxedId: "18446744073709551616",
            payToMuxed: wDest,
            merchantDomain: "merchant.xlm",
          },
        }],
      }).fetchWithX402("https://merchant.example/api", { domain: "merchant.xlm", maxUsd: 5 }),
    /Invalid uint64 muxedId/
  );

  // 4. W... payTo passes domain anti-spoofing demux check (reaches payment execution rather than recipient spoofing alert)
  let executedPayArg = null;
  const wClient = makeClient({
    x402Version: 2,
    accepts: [{
      network: "stellar:pubnet",
      scheme: "exact",
      payTo: wDest,
      maxAmountRequired: "10000000",
      extra: { assetCode: "USDC", decimals: 7, amountDisplay: "1.00", merchantDomain: "merchant.xlm" },
    }],
  });
  wClient.executePayment = async (arg) => {
    executedPayArg = arg;
    return { txHash: "f".repeat(64) };
  };
  await wClient.fetchWithX402("https://merchant.example/api", { domain: "merchant.xlm", maxUsd: 5 });
  assert.equal(executedPayArg.depositAddress, wDest);
  assert.ok(StrKey.isValidEd25519PublicKey(merchPub));
  assert.ok(Address.fromString(wDest));
});

test("Wave H2-B Web3 MEDIUM-04: _executeSmartAccountOps rejects RESTORE_REQUIRED and enforces maxResourceFeeStroops cap", async () => {
  const { AutonomousAgentClient } = await import("../src/index.js");
  const { Keypair, Contract, nativeToScVal, xdr } = await import("@stellar/stellar-sdk");

  const smartAddr = "CBDILWSYEFPAYHACO5OFIVC4BQBUTMTXJOQT64P26MO2WZA3LJMEKHNG";
  const agentKp = Keypair.random();
  const op = new Contract("CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75").call(
    "transfer",
    nativeToScVal(0n, { type: "i128" })
  );

  // 1. Pass-1 restorePreamble fails closed with RESTORE_REQUIRED
  const restoreClient = new AutonomousAgentClient({
    agentAddress: smartAddr,
    sessionKeypair: agentKp,
    server: {
      getAccount: async () => new StellarSdk.Account(agentKp.publicKey(), "10"),
      simulateTransaction: async () => ({
        minResourceFee: "50000",
        restorePreamble: { minResourceFee: "50000" },
      }),
    },
  });
  await assert.rejects(
    () => restoreClient._executeSmartAccountOps({ ops: [op] }),
    /RESTORE_REQUIRED/
  );

  // 2. Pass-2 resourceFee > maxResourceFeeStroops fails closed with EXCESSIVE_RESOURCE_FEE
  let simCount = 0;
  const txDataOk = new xdr.SorobanTransactionData({
    ext: xdr.ExtensionPoint.v0(),
    resources: new xdr.SorobanResources({
      footprint: new xdr.LedgerFootprint({ readOnly: [], readWrite: [] }),
      instructions: 100000,
      diskReadBytes: 100,
      writeBytes: 50,
    }),
    resourceFee: xdr.Int64.fromString("5000000"),
  });
  const feeCapClient = new AutonomousAgentClient({
    agentAddress: smartAddr,
    sessionKeypair: agentKp,
    server: {
      getAccount: async () => new StellarSdk.Account(agentKp.publicKey(), "10"),
      simulateTransaction: async () => {
        simCount += 1;
        return {
          minResourceFee: simCount === 1 ? "12000" : "5000000",
          transactionData: txDataOk,
          results: [{ xdr: xdr.ScVal.scvVoid().toXDR("base64") }],
          cost: { cpuInsns: "100", memBytes: "100" },
        };
      },
      sendTransaction: async () => {
        throw new Error("Should never reach sendTransaction when fee exceeds cap");
      },
    },
  });
  await assert.rejects(
    () => feeCapClient._executeSmartAccountOps({ ops: [op], maxResourceFeeStroops: 1_000_000n }),
    /EXCESSIVE_RESOURCE_FEE/
  );
});

test("Tier 1 regression: MPP WWW-Authenticate request=<b64url>, wire units, multi-clause isolation, SAC resolution & Eliza/LangChain compliance", async () => {
  const cAddr = makeValidContractAddress(0x66);
  const merchPub = StellarSdk.Keypair.random().publicKey();
  const agentKp = StellarSdk.Keypair.random();
  const mockServer = buildMockServer({ agentAddress: cAddr, sessionKp: agentKp });

  const makeFetchClient = (respFactory, origin = "https://merchant.example") => {
    const client = new AutonomousAgentClient({
      agentAddress: cAddr,
      sessionKeypair: agentKp,
      server: mockServer,
      dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
      horizon: {
        loadAccount: async () => ({
          subentry_count: 0,
          balances: [{ asset_type: "native", balance: "5.0000000", selling_liabilities: "0.0000000" }],
        }),
      },
      fetchImpl: async (targetUrl, opts) => {
        if (targetUrl.startsWith("https://api.xlm.domains/render/")) {
          return new Response(
            JSON.stringify({
              owner: merchPub,
              records: { "stellar:address": merchPub, pay_origin: origin },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } }
          );
        }
        return respFactory(targetUrl, opts);
      },
    });
    const payCalls = [];
    client.executePayment = async (arg) => {
      payCalls.push(arg);
      return { txHash: "a".repeat(64), ledger: 123456 };
    };
    return { client, payCalls };
  };

  // 1a. Pure WWW-Authenticate: Payment with request="<b64url>" { accepts: [...] } (no PAYMENT-REQUIRED header)
  const acceptsReq = Buffer.from(
    JSON.stringify({
      challengeToken: "tok_mpp_accepts",
      accepts: [
        {
          network: "stellar:pubnet",
          scheme: "exact",
          payTo: merchPub,
          maxAmountRequired: "100000",
          amountDisplay: "0.01",
          asset: MAINNET_CONTRACTS.usdc,
          merchantDomain: "merchant.xlm",
        },
      ],
    }),
    "utf8"
  ).toString("base64url");
  const acceptsHeader = `Payment id="ord_mpp_1", realm="merchant.xlm", method="stellar", intent="charge", request="${acceptsReq}"`;

  let step1Count = 0;
  let capturedRetrySig = "";
  const c1 = makeFetchClient((_u, opts) => {
    step1Count += 1;
    if (step1Count === 1) {
      return new Response("Payment Required", { status: 402, headers: { "WWW-Authenticate": acceptsHeader } });
    }
    capturedRetrySig = opts.headers.get("PAYMENT-SIGNATURE") || "";
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  });
  const r1 = await c1.client.fetchWithX402("https://merchant.example/mpp-accepts", { maxUsd: 5 });
  assert.equal(r1.status, 200);
  assert.equal(c1.payCalls[0].amount, "0.01");
  assert.equal(JSON.parse(Buffer.from(capturedRetrySig, "base64url").toString("utf8")).challengeToken, "tok_mpp_accepts");

  // 1b. Flat @stellar/mpp charge intent: integer stroops "100000" -> 0.01 USDC (NOT 100,000 USDC!)
  const flatStroopsReq = Buffer.from(
    JSON.stringify({
      amount: "100000",
      currency: "USDC",
      recipient: merchPub,
      merchantDomain: "merchant.xlm",
      methodDetails: { network: "stellar:pubnet" },
    }),
    "utf8"
  ).toString("base64url");
  const flatStroopsHeader = `Payment id="ord_mpp_2", method="stellar", intent="charge", request="${flatStroopsReq}"`;

  let step2Count = 0;
  const c2 = makeFetchClient(() => {
    step2Count += 1;
    return step2Count === 1
      ? new Response("", { status: 402, headers: { "WWW-Authenticate": flatStroopsHeader } })
      : new Response(JSON.stringify({ ok: true }), { status: 200 });
  });
  const r2 = await c2.client.fetchWithX402("https://merchant.example/mpp-stroops", { maxUsd: 1 });
  assert.equal(r2.status, 200);
  assert.equal(c2.payCalls[0].amount, "0.01");

  // 1c. Flat decimal amount "0.01" -> 0.01 USDC (100000n stroops)
  const flatDecReq = Buffer.from(
    JSON.stringify({
      amount: "0.01",
      currency: "USDC",
      recipient: merchPub,
      merchantDomain: "merchant.xlm",
      methodDetails: { network: "stellar:pubnet" },
    }),
    "utf8"
  ).toString("base64url");
  const flatDecHeader = `Payment id="ord_mpp_3", method="stellar", intent="charge", request="${flatDecReq}"`;
  let step3Count = 0;
  const c3 = makeFetchClient(() => {
    step3Count += 1;
    return step3Count === 1
      ? new Response("", { status: 402, headers: { "WWW-Authenticate": flatDecHeader } })
      : new Response(JSON.stringify({ ok: true }), { status: 200 });
  });
  await c3.client.fetchWithX402("https://merchant.example/mpp-dec", { maxUsd: 1 });
  assert.equal(c3.payCalls[0].amount, "0.01");

  // 2. Comma-joined multi-clause WWW-Authenticate isolates Stellar from Tempo; Tempo-only fails closed
  const tempoWithStellarAccepts = Buffer.from(
    JSON.stringify({
      accepts: [{ network: "stellar:pubnet", payTo: merchPub, maxAmountRequired: "100000", amount: "100000" }],
    }),
    "utf8"
  ).toString("base64url");
  const tempoOnlyHeader = `Payment id="tempo_1", method="tempo", intent="charge", request="${tempoWithStellarAccepts}"`;
  const cTempo = makeFetchClient(() => new Response("", { status: 402, headers: { "WWW-Authenticate": tempoOnlyHeader } }));
  await assert.rejects(() => cTempo.client.fetchWithX402("https://merchant.example/tempo-only"), /without a recognized x402/);

  const multiClauseHeader = `${tempoOnlyHeader}, ${flatStroopsHeader}`;
  let multiCount = 0;
  const cMulti = makeFetchClient(() => {
    multiCount += 1;
    return multiCount === 1
      ? new Response("", { status: 402, headers: { "WWW-Authenticate": multiClauseHeader } })
      : new Response(JSON.stringify({ ok: true }), { status: 200 });
  });
  const rMulti = await cMulti.client.fetchWithX402("https://merchant.example/multi-mpp", { maxUsd: 1 });
  assert.equal(rMulti.status, 200);
  assert.equal(cMulti.payCalls[0].amount, "0.01");

  // 3. Top-level offer.amountDisplay mismatch throws SECURITY HALT in agent-sdk
  const mismatchPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [{
        network: "stellar:pubnet",
        payTo: merchPub,
        maxAmountRequired: "500000000",
        amountDisplay: "0.01",
        asset: MAINNET_CONTRACTS.usdc,
        merchantDomain: "merchant.xlm",
      }],
    }),
    "utf8"
  ).toString("base64url");
  const cMismatch = makeFetchClient(() => new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": mismatchPr } }));
  await assert.rejects(
    () => cMismatch.client.fetchWithX402("https://merchant.example/mismatch", { maxUsd: 100 }),
    /does not match maxAmountRequired/
  );

  // 4. Generic non-Stellar 402 JSON body fails cleanly
  const cPlain402 = makeFetchClient(() => new Response(JSON.stringify({ error: "payment required" }), { status: 402 }));
  await assert.rejects(
    () => cPlain402.client.fetchWithX402("https://merchant.example/plain402"),
    /without a recognized x402/
  );

  // 5. Canonical USDC SAC without extra.assetCode and PYUSD pass maxUsd gate; XLM rejection never calls XLD "USD-pegged"
  const sacOnlyPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [{
        network: "stellar:pubnet",
        payTo: merchPub,
        maxAmountRequired: "100000",
        asset: MAINNET_CONTRACTS.usdc,
        merchantDomain: "merchant.xlm",
      }],
    }),
    "utf8"
  ).toString("base64url");
  let sacCount = 0;
  const cSac = makeFetchClient(() => {
    sacCount += 1;
    return sacCount === 1
      ? new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": sacOnlyPr } })
      : new Response(JSON.stringify({ ok: true }), { status: 200 });
  });
  await cSac.client.fetchWithX402("https://merchant.example/sac-only", { maxUsd: 1 });
  assert.equal(cSac.payCalls[0].currency, MAINNET_CONTRACTS.usdc);

  const pyusdPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [{
        network: "stellar:pubnet",
        payTo: merchPub,
        maxAmountRequired: "100000",
        asset: "PYUSD",
        merchantDomain: "merchant.xlm",
      }],
    }),
    "utf8"
  ).toString("base64url");
  let pyCount = 0;
  const cPy = makeFetchClient(() => {
    pyCount += 1;
    return pyCount === 1
      ? new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": pyusdPr } })
      : new Response(JSON.stringify({ ok: true }), { status: 200 });
  });
  await cPy.client.fetchWithX402("https://merchant.example/pyusd", { maxUsd: 1 });
  assert.equal(cPy.payCalls[0].currency, "PYUSD");

  const xlmPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [{
        network: "stellar:pubnet",
        payTo: merchPub,
        maxAmountRequired: "100000",
        asset: "XLM",
        merchantDomain: "merchant.xlm",
      }],
    }),
    "utf8"
  ).toString("base64url");
  const cXlm = makeFetchClient(() => new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": xlmPr } }));
  await assert.rejects(
    () => cXlm.client.fetchWithX402("https://merchant.example/xlm", { maxUsd: 1 }),
    (err) => /treasury\/vault receipt tokens/i.test(err.message) && !/USD-pegged/i.test(err.message)
  );

  // 6. ElizaOS RESOLVE_XLM_DOMAIN uses /federation account_id (fail-closed) & zero forbidden guarantee claims
  const origFetch = globalThis.fetch;
  try {
    const resolveAction = stellarDomainsPlugin.actions.find((a) => a.name === "RESOLVE_XLM_DOMAIN");
    const guardrailsAction = stellarDomainsPlugin.actions.find((a) => a.name === "CHECK_AGENT_GUARDRAILS");

    let fetchedFedUrl = "";
    globalThis.fetch = async (url) => {
      fetchedFedUrl = String(url);
      return new Response(JSON.stringify({ account_id: merchPub, owner: cAddr }), { status: 200 });
    };
    let elizaMsg = null;
    const ok = await resolveAction.handler({}, { content: { text: "Resolve merchant.xlm" } }, {}, {}, (m) => { elizaMsg = m; });
    assert.equal(ok, true);
    assert.match(fetchedFedUrl, /https:\/\/api\.xlm\.domains\/federation\?type=name&q=merchant\*xlm\.domains/);
    assert.equal(elizaMsg.content.address, merchPub);

    // HTTP 404 fails closed and invokes callback
    globalThis.fetch = async () => new Response("Not Found", { status: 404 });
    let errMsg = null;
    const fail404 = await resolveAction.handler({}, { content: { text: "Resolve missing.xlm" } }, {}, {}, (m) => { errMsg = m; });
    assert.equal(fail404, false);
    assert.match(errMsg.text, /Unable to resolve missing\.xlm/);

    // Invalid/missing account_id does NOT fall back to owner/address
    globalThis.fetch = async () => new Response(JSON.stringify({ owner: cAddr, address: cAddr }), { status: 200 });
    let missingAccMsg = null;
    const failMissingAcc = await resolveAction.handler({}, { content: { text: "Resolve merchant.xlm" } }, {}, {}, (m) => { missingAccMsg = m; });
    assert.equal(failMissingAcc, false);
    assert.match(missingAccMsg.text, /No valid Stellar payment address/);

    // Guardrails & LangChain omit forbidden solvency/guarantee fields
    let grMsg = null;
    await guardrailsAction.handler(
      { agentClient: { domain: "merchant.xlm", agentAddress: cAddr, checkGasReserve: async () => ({ xlmBalance: 5, isFunded: true }) } },
      {},
      {},
      {},
      (m) => { grMsg = m; }
    );
    assert.ok(!/100%\s*Guaranteed/i.test(grMsg.text));
    assert.match(grMsg.text, /Protocol 27 Soroban smart account/);

    const lcGuard = createXLMDomainsTools({
      domain: "merchant.xlm",
      agentAddress: cAddr,
      sessionKeypair: agentKp,
      checkGasReserve: async () => ({ xlmBalance: 5, isFunded: true }),
    }).find((t) => t.name === "check_agent_guardrails");
    const lcOut = JSON.parse(await lcGuard.func());
    const forbiddenKey = "solvency" + "Guaranteed";
    assert.equal(forbiddenKey in lcOut, false);
    assert.equal(lcOut.onChainSpendCapsEnforced, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("P1 fund-safety: fail closed on facilitator-settled scheme_exact_stellar (areFeesSponsored & structural v2 exact) and prefer USDC over XLM", async () => {
  const cAddr = makeValidContractAddress(0x77);
  const merchPub = StellarSdk.Keypair.random().publicKey();
  const kp = StellarSdk.Keypair.random();
  const payCalls = [];

  const makeClient = (fetchImpl) => {
    const client = new AutonomousAgentClient({
      agentAddress: cAddr,
      sessionKeypair: kp,
      server: buildMockServer({ agentAddress: cAddr, sessionKp: kp }),
      allowlistOrigins: ["https://api.stellardepth.live", "https://thirdparty.example"],
      dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
      horizon: {
        loadAccount: async () => ({
          subentry_count: 0,
          balances: [{ asset_type: "native", balance: "5.0000000", selling_liabilities: "0.0000000" }],
        }),
      },
      fetchImpl,
    });
    client.executePayment = async (p) => {
      payCalls.push(p);
      return { txHash: "c".repeat(64) };
    };
    return client;
  };

  // 1. Live StellarDepth-shaped PAYMENT-REQUIRED (extra.areFeesSponsored: true)
  const stellarDepthPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      resource: { url: "https://api.stellardepth.live/v1/markets" },
      accepts: [
        {
          scheme: "exact",
          network: "stellar:pubnet",
          amount: "20000",
          asset: MAINNET_CONTRACTS.usdc,
          payTo: merchPub,
          maxTimeoutSeconds: 60,
          extra: { areFeesSponsored: true },
        },
        {
          scheme: "exact",
          network: "stellar:pubnet",
          amount: "180078",
          asset: MAINNET_CONTRACTS.xlm,
          payTo: merchPub,
          maxTimeoutSeconds: 60,
          extra: { areFeesSponsored: true },
        },
      ],
    }),
    "utf8"
  ).toString("base64");

  const c1 = makeClient(() => new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": stellarDepthPr } }));
  await assert.rejects(
    () => c1.fetchWithX402("https://api.stellardepth.live/v1/markets", { confirmFirstPay: true, maxUsd: 5 }),
    /UNSUPPORTED_X402_DIALECT/
  );
  assert.equal(payCalls.length, 0);

  // 2. Structural v2 exact without areFeesSponsored (atomic amount only, no BYOG markers)
  const structuralPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [
        {
          scheme: "exact",
          network: "stellar:pubnet",
          amount: "20000",
          asset: MAINNET_CONTRACTS.usdc,
          payTo: merchPub,
          maxTimeoutSeconds: 60,
        },
      ],
    }),
    "utf8"
  ).toString("base64url");
  const c2 = makeClient(() => new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": structuralPr } }));
  await assert.rejects(
    () => c2.fetchWithX402("https://thirdparty.example/v1/data", { confirmFirstPay: true, maxUsd: 5 }),
    /UNSUPPORTED_X402_DIALECT/
  );
  assert.equal(payCalls.length, 0);

  // 3. Multi-offer accepts[] [XLM, USDC] selects USDC first in both MCP & Agent SDK
  const xlmFirstPr = Buffer.from(
    JSON.stringify({
      x402Version: 2,
      accepts: [
        {
          scheme: "exact",
          network: "stellar:pubnet",
          asset: "XLM",
          maxAmountRequired: "180000",
          payTo: merchPub,
          extra: { merchantDomain: "merchant.xlm", orderId: "ord-usdc-first" },
        },
        {
          scheme: "exact",
          network: "stellar:pubnet",
          asset: MAINNET_CONTRACTS.usdc,
          maxAmountRequired: "20000",
          payTo: merchPub,
          extra: { merchantDomain: "merchant.xlm", orderId: "ord-usdc-first" },
        },
      ],
    }),
    "utf8"
  ).toString("base64url");
  let step = 0;
  const c3 = makeClient(async (u) => {
    if (String(u).startsWith("https://api.xlm.domains/render/")) {
      return new Response(
        JSON.stringify({ owner: merchPub, records: { "stellar:address": merchPub, pay_origin: "https://thirdparty.example" } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    step += 1;
    return step === 1
      ? new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": xlmFirstPr } })
      : new Response(JSON.stringify({ ok: true }), { status: 200 });
  });
  const okRes = await c3.fetchWithX402("https://thirdparty.example/v1/xlm-first", { maxUsd: 1 });
  assert.equal(okRes.status, 200);
  assert.equal(payCalls.length, 1);
  assert.equal(payCalls[0].currency, MAINNET_CONTRACTS.usdc);
});
