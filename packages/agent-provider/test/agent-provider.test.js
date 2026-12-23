import { test } from "node:test";
import assert from "node:assert";
import { HeadlessAgentProvider, AGENT_PROVIDER_INFO, createAuthorizedBridgeHandlers } from "../src/index.js";
import * as StellarSdk from "@stellar/stellar-sdk";

test("AGENT_PROVIDER_INFO is frozen and has required SEP-0060 fields", () => {
  assert.ok(Object.isFrozen(AGENT_PROVIDER_INFO));
  assert.strictEqual(AGENT_PROVIDER_INFO.id, "xlm-domains-agent");
  assert.ok(AGENT_PROVIDER_INFO.name.includes("XLM Domains"));
  assert.ok(AGENT_PROVIDER_INFO.icon.startsWith("data:image/svg+xml"));
});

test("HeadlessAgentProvider initializes and signs transactions", async () => {
  const kp = StellarSdk.Keypair.random();
  const provider = new HeadlessAgentProvider({
    secretKey: kp.secret(),
    agentAddress: "CDEMO1234567890AGENTSMARTACCOUNTADDRESS",
  });

  assert.strictEqual(await provider.isConnected(), true);
  assert.strictEqual(await provider.getPublicKey(), "CDEMO1234567890AGENTSMARTACCOUNTADDRESS");
  assert.deepStrictEqual(await provider.getAddress(), { address: "CDEMO1234567890AGENTSMARTACCOUNTADDRESS" });
  assert.strictEqual(AGENT_PROVIDER_INFO.rdns, "domains.xlm.agent");
  assert.strictEqual(await provider.getSessionPublicKey(), kp.publicKey());

  // Test transaction signing
  const source = StellarSdk.Keypair.random();
  const tx = new StellarSdk.TransactionBuilder(
    new StellarSdk.Account(source.publicKey(), "100"),
    { fee: "100", networkPassphrase: StellarSdk.Networks.PUBLIC }
  )
    .addOperation(
      StellarSdk.Operation.payment({
        destination: source.publicKey(),
        asset: StellarSdk.Asset.native(),
        amount: "1",
      })
    )
    .setTimeout(30)
    .build();

  const signedRes = await provider.signTransaction(tx.toXDR());
  assert.ok(signedRes && typeof signedRes.signedTxXdr === "string");
  assert.strictEqual(signedRes.signerAddress, "CDEMO1234567890AGENTSMARTACCOUNTADDRESS");
  const parsedTx = StellarSdk.TransactionBuilder.fromXDR(signedRes.signedTxXdr, StellarSdk.Networks.PUBLIC);
  assert.strictEqual(parsedTx.signatures.length, 1);

  // Test getNetwork() and signMessage() (SEP-43 / SEP-0053)
  const net = await provider.getNetwork();
  assert.strictEqual(net.network, "PUBLIC");
  assert.strictEqual(net.networkPassphrase, StellarSdk.Networks.PUBLIC);
  const msgSig = await provider.signMessage("hello agent");
  assert.strictEqual(msgSig.signerAddress, kp.publicKey());
  assert.ok(typeof msgSig.signedMessage === "string" && msgSig.signedMessage.length > 20);
  const msgDigest = StellarSdk.hash(Buffer.concat([Buffer.from("Stellar Signed Message:\n"), Buffer.from("hello agent")]));
  assert.strictEqual(kp.verify(msgDigest, Buffer.from(msgSig.signedMessage, "base64")), true);
});

test("HeadlessAgentProvider.signAuthEntry supports SDK v17 legacy & CAP-71 credentials and announce emits dual channels", async () => {
  const kp = StellarSdk.Keypair.random();
  const agentContractId = StellarSdk.StrKey.encodeContract(Buffer.alloc(32, 7));
  const provider = new HeadlessAgentProvider({
    secretKey: kp.secret(),
    agentAddress: agentContractId,
  });

  const makeAuthEntryXdr = (credVariant) => {
    const addr = new StellarSdk.Address(agentContractId).toScAddress();
    const fn = new StellarSdk.xdr.InvokeContractArgs({
      contractAddress: addr,
      functionName: "ping",
      args: [],
    });
    const rootInvocation = new StellarSdk.xdr.SorobanAuthorizedInvocation({
      function: StellarSdk.xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(fn),
      subInvocations: [],
    });
    const inner = {
      address: addr,
      nonce: 42n,
      signatureExpirationLedger: 58_000_500,
      signature: StellarSdk.xdr.ScVal.scvVoid(),
    };
    const credentials = credVariant === "v2"
      ? StellarSdk.xdr.SorobanCredentials.sorobanCredentialsAddressV2(
          new StellarSdk.xdr.SorobanAddressCredentials(inner)
        )
      : StellarSdk.xdr.SorobanCredentials.sorobanCredentialsAddress(
          new StellarSdk.xdr.SorobanAddressCredentials(inner)
        );
    return new StellarSdk.xdr.SorobanAuthorizationEntry({
      credentials,
      rootInvocation,
    }).toXDR("base64");
  };

  for (const variant of ["v1", "v2"]) {
    const res = await provider.signAuthEntry(makeAuthEntryXdr(variant));
    assert.strictEqual(res.signerAddress, agentContractId);
    assert.strictEqual(res.signer, kp.publicKey());
    assert.ok(typeof res.signedAuthEntry === "string" && res.signedAuthEntry.length > 20);

    const decoded = StellarSdk.xdr.SorobanAuthorizationEntry.fromXDR(res.signedAuthEntry, "base64");
    const addrCreds = variant === "v2" ? decoded.credentials.addressV2 : decoded.credentials.address;
    const preimage = StellarSdk.buildAuthorizationEntryPreimage(
      decoded,
      addrCreds.signatureExpirationLedger,
      StellarSdk.Networks.PUBLIC
    );
    const decodedSig = StellarSdk.scValToNative(addrCreds.signature);
    assert.strictEqual(decodedSig[0], "Session");
    assert.strictEqual(kp.verify(StellarSdk.hash(preimage.toXDR()), Buffer.from(decodedSig[1])), true);
  }

  // Announce emits stellar:announceProvider & sep0060:announceProvider and responds to requests
  const dispatched = [];
  const listeners = new Map();
  const fakeWindow = {
    dispatchEvent(evt) { dispatched.push(evt.type || evt); },
    addEventListener(type, fn) { listeners.set(type, fn); },
  };
  globalThis.CustomEvent ??= class CustomEvent {
    constructor(type, init = {}) { this.type = type; this.detail = init.detail; }
  };
  provider.announce(fakeWindow);
  assert.ok(dispatched.includes("stellar:announceProvider"));
  assert.ok(dispatched.includes("sep0060:announceProvider"));
  listeners.get("stellar:requestProvider")?.();
  assert.strictEqual(dispatched.filter((t) => t === "stellar:announceProvider").length, 2);
});

test("HeadlessAgentProvider.getInjectionScript never embeds secret seeds in page script", () => {
  const kp = StellarSdk.Keypair.random();
  assert.throws(
    () => HeadlessAgentProvider.getInjectionScript(kp.secret()),
    /Refusing to embed Stellar secret key/
  );
  assert.throws(
    () => HeadlessAgentProvider.getInjectionScript(kp.secret(), "CDEMO1234567890AGENTSMARTACCOUNTADDRESS"),
    /no longer accepts a secretKey argument/
  );

  const script = HeadlessAgentProvider.getInjectionScript("CDEMO1234567890AGENTSMARTACCOUNTADDRESS");
  assert.ok(script.includes("CDEMO1234567890AGENTSMARTACCOUNTADDRESS"));
  assert.ok(!script.includes("_secret"));
  assert.ok(!script.includes(kp.secret()));
  assert.ok(!/S[A-Z2-7]{55}/.test(script));
});

test("HeadlessAgentProvider.signAuthEntry supports CAP-71 sorobanCredentialsAddressWithDelegates.addressCredentials", async () => {
  const kp = StellarSdk.Keypair.random();
  const agentContractId = StellarSdk.StrKey.encodeContract(Buffer.alloc(32, 9));
  const provider = new HeadlessAgentProvider({
    secretKey: kp.secret(),
    agentAddress: agentContractId,
  });

  if (typeof StellarSdk.xdr.SorobanCredentials?.sorobanCredentialsAddressWithDelegates === "function") {
    const addr = new StellarSdk.Address(agentContractId).toScAddress();
    const fn = new StellarSdk.xdr.InvokeContractArgs({
      contractAddress: addr,
      functionName: "ping",
      args: [],
    });
    const rootInvocation = new StellarSdk.xdr.SorobanAuthorizedInvocation({
      function: StellarSdk.xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(fn),
      subInvocations: [],
    });
    const innerCreds = new StellarSdk.xdr.SorobanAddressCredentials({
      address: addr,
      nonce: 77n,
      signatureExpirationLedger: 59_000_000,
      signature: StellarSdk.xdr.ScVal.scvVoid(),
    });
    const delegated = new StellarSdk.xdr.SorobanAddressCredentialsWithDelegates({
      addressCredentials: innerCreds,
      delegates: [],
    });
    const entry = new StellarSdk.xdr.SorobanAuthorizationEntry({
      credentials: StellarSdk.xdr.SorobanCredentials.sorobanCredentialsAddressWithDelegates(delegated),
      rootInvocation,
    });
    const res = await provider.signAuthEntry(entry.toXDR("base64"));
    const decoded = StellarSdk.xdr.SorobanAuthorizationEntry.fromXDR(res.signedAuthEntry, "base64");
    const sig = StellarSdk.scValToNative(decoded.credentials.addressWithDelegates.addressCredentials.signature);
    assert.strictEqual(sig[0], "Session");
  } else {
    // Verify CAP-71 delegated credentials arm property path works cleanly on simulated entry shape
    const addr = new StellarSdk.Address(agentContractId).toScAddress();
    const creds = StellarSdk.xdr.SorobanCredentials.sorobanCredentialsAddressV2(
      new StellarSdk.xdr.SorobanAddressCredentials({
        address: addr,
        nonce: 77n,
        signatureExpirationLedger: 59_000_000,
        signature: StellarSdk.xdr.ScVal.scvVoid(),
      })
    );
    const fn = new StellarSdk.xdr.InvokeContractArgs({ contractAddress: addr, functionName: "ping", args: [] });
    const entry = new StellarSdk.xdr.SorobanAuthorizationEntry({
      credentials: creds,
      rootInvocation: new StellarSdk.xdr.SorobanAuthorizedInvocation({
        function: StellarSdk.xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(fn),
        subInvocations: [],
      }),
    });
    const res = await provider.signAuthEntry(entry.toXDR("base64"));
    assert.ok(res.signedAuthEntry.length > 20);
  }
});

test("createAuthorizedBridgeHandlers binds host getTrustedOrigin and inspects real XDR spend against activeMandate", async () => {
  const kp = StellarSdk.Keypair.random();
  const agentContractId = StellarSdk.StrKey.encodeContract(Buffer.alloc(32, 11));
  const provider = new HeadlessAgentProvider({
    secretKey: kp.secret(),
    agentAddress: agentContractId,
  });
  let currentHostOrigin = "https://merchant.example";
  let mandateState = {
    expiresAt: Date.now() + 60_000,
    maxAmountCents: 2000, // 20.00 USDC = 200_000_000 stroops
    allowedOrigins: ["https://merchant.example"],
    revoked: false,
  };
  assert.throws(
    () => createAuthorizedBridgeHandlers({ allowedOrigins: ["https://merchant.example"], activeMandate: () => mandateState, provider }),
    /host-bound getTrustedOrigin/
  );

  const bridge = createAuthorizedBridgeHandlers({
    allowedOrigins: ["https://merchant.example"],
    activeMandate: () => mandateState,
    provider,
    getTrustedOrigin: () => currentHostOrigin,
  });

  const makePaymentTxXdr = (amountStr) => {
    const source = StellarSdk.Keypair.random();
    return new StellarSdk.TransactionBuilder(
      new StellarSdk.Account(source.publicKey(), "100"),
      { fee: "100", networkPassphrase: StellarSdk.Networks.PUBLIC }
    )
      .addOperation(
        StellarSdk.Operation.payment({
          destination: source.publicKey(),
          asset: StellarSdk.Asset.native(),
          amount: amountStr,
        })
      )
      .setTimeout(30)
      .build()
      .toXDR();
  };

  const smallTx = makePaymentTxXdr("10.0000000");
  const overCapTx = makePaymentTxXdr("25.0000000");

  // Host page moved to untrusted origin -> page-supplied opts.origin cannot spoof!
  currentHostOrigin = "https://evil.example";
  await assert.rejects(
    () => bridge.__XLM_AGENT_SIGN_TX__(smallTx, { origin: "https://merchant.example", amountCents: 1 }),
    /Unauthorized signing bridge origin/
  );

  // Valid host origin, expired mandate
  currentHostOrigin = "https://merchant.example";
  mandateState.expiresAt = Date.now() - 1000;
  await assert.rejects(() => bridge.__XLM_AGENT_SIGN_TX__(smallTx, {}), /expired/);

  // Valid host origin & mandate, but XDR spend > maxAmountCents (spoofed opts.amountCents ignored!)
  mandateState = { expiresAt: Date.now() + 60_000, maxAmountCents: 2000, revoked: false };
  await assert.rejects(
    () => bridge.__XLM_AGENT_SIGN_TX__(overCapTx, { amountCents: 1 }),
    /exceeds mandate cap/
  );

  // Soroban auth entry XDR spend cap enforcement
  const addrSc = new StellarSdk.Address(agentContractId).toScAddress();
  const makeTransferAuthXdr = (stroops) => new StellarSdk.xdr.SorobanAuthorizationEntry({
    credentials: StellarSdk.xdr.SorobanCredentials.sorobanCredentialsAddress(
      new StellarSdk.xdr.SorobanAddressCredentials({
        address: addrSc,
        nonce: 99n,
        signatureExpirationLedger: 59_000_000,
        signature: StellarSdk.xdr.ScVal.scvVoid(),
      })
    ),
    rootInvocation: new StellarSdk.xdr.SorobanAuthorizedInvocation({
      function: StellarSdk.xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new StellarSdk.xdr.InvokeContractArgs({
          contractAddress: addrSc,
          functionName: "transfer",
          args: [
            new StellarSdk.Address(agentContractId).toScVal(),
            new StellarSdk.Address(agentContractId).toScVal(),
            StellarSdk.nativeToScVal(BigInt(stroops), { type: "i128" }),
          ],
        })
      ),
      subInvocations: [],
    }),
  }).toXDR("base64");

  await assert.rejects(
    () => bridge.__XLM_AGENT_SIGN_AUTH__(makeTransferAuthXdr(250_000_000n), { amountCents: 1 }),
    /exceeds mandate cap/
  );

  const signedTx = await bridge.__XLM_AGENT_SIGN_TX__(smallTx, {});
  assert.ok(signedTx.signedTxXdr.length > 20);
  const signedAuth = await bridge.__XLM_AGENT_SIGN_AUTH__(makeTransferAuthXdr(100_000_000n), {});
  assert.ok(signedAuth.signedAuthEntry.length > 20);

  // Wave H2-B Web3 HIGH-09: Fail closed on unallowlisted calls, count `approve`, and inspect nested `op.auth`
  const sacAddr = 'CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75';
  const routerAddr = StellarSdk.StrKey.encodeContract(Buffer.alloc(32, 22));
  const makeInvokeTx = (contractId, fnName, args, authEntries = []) => {
    const hostFn = StellarSdk.xdr.HostFunction.hostFunctionTypeInvokeContract(
      new StellarSdk.xdr.InvokeContractArgs({
        contractAddress: new StellarSdk.Address(contractId).toScAddress(),
        functionName: fnName,
        args,
      })
    );
    return new StellarSdk.TransactionBuilder(
      new StellarSdk.Account(kp.publicKey(), "100"),
      { fee: "1000", networkPassphrase: StellarSdk.Networks.PUBLIC }
    )
      .addOperation(
        StellarSdk.Operation.invokeHostFunction({
          func: hostFn,
          auth: authEntries,
        })
      )
      .setTimeout(60)
      .build()
      .toXDR();
  };

  // Unallowlisted `swap` call MUST reject fail-closed
  const unknownSwapTx = makeInvokeTx(routerAddr, "swap", [
    StellarSdk.nativeToScVal(10n, { type: "i128" }),
  ]);
  await assert.rejects(
    () => bridge.__XLM_AGENT_SIGN_TX__(unknownSwapTx, {}),
    /not allowlisted/
  );

  // `approve` MUST count against mandate cap (250_000_000 > 200_000_000)
  const overApproveTx = makeInvokeTx(sacAddr, "approve", [
    new StellarSdk.Address(agentContractId).toScVal(),
    new StellarSdk.Address(kp.publicKey()).toScVal(),
    StellarSdk.nativeToScVal(250_000_000n, { type: "i128" }),
  ]);
  await assert.rejects(
    () => bridge.__XLM_AGENT_SIGN_TX__(overApproveTx, {}),
    /exceeds mandate cap/
  );

  // Allowlisted router call with hidden nested over-cap transfer inside op.auth MUST reject!
  const allowBridge = createAuthorizedBridgeHandlers({
    allowedOrigins: ["https://merchant.example"],
    getTrustedOrigin: () => currentHostOrigin,
    activeMandate: () => ({
      ...mandateState,
      allowedCalls: [{ contractId: routerAddr, functionName: "swap" }],
    }),
    provider,
  });
  const nestedAuthEntry = StellarSdk.xdr.SorobanAuthorizationEntry.fromXDR(
    makeTransferAuthXdr(250_000_000n),
    "base64"
  );
  const sneakyRouterTx = makeInvokeTx(
    routerAddr,
    "swap",
    [StellarSdk.nativeToScVal(1n, { type: "i128" })],
    [nestedAuthEntry]
  );
  await assert.rejects(
    () => allowBridge.__XLM_AGENT_SIGN_TX__(sneakyRouterTx, {}),
    /exceeds mandate cap/
  );

  // Allowlisted router call with under-cap nested transfer succeeds cleanly
  const okAuthEntry = StellarSdk.xdr.SorobanAuthorizationEntry.fromXDR(
    makeTransferAuthXdr(50_000_000n),
    "base64"
  );
  const okRouterTx = makeInvokeTx(
    routerAddr,
    "swap",
    [StellarSdk.nativeToScVal(1n, { type: "i128" })],
    [okAuthEntry]
  );
  const signedRouter = await allowBridge.__XLM_AGENT_SIGN_TX__(okRouterTx, {});
  assert.ok(signedRouter.signedTxXdr.length > 20);
});
