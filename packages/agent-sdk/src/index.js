/**
 * @xlmdomains/agent-sdk
 * Universal SDK for Autonomous AI Agents operating on Stellar & Soroban with XLM Domains C-Addresses.
 * 
 * Implements:
 * - Protocol 27 Account Abstraction (C-addresses)
 * - Ephemeral Session Key Delegation & Signing
 * - BYOG (Bring Your Own Gas) Self-Funded Gas Reserve Management ($0.00 platform subsidy)
 * - On-Chain Guardrails (Rolling daily limit, per-tx cap, contract allowlists)
 * - Automatic x402 Micropayment Interceptor with Domain Anti-Spoofing
 * - Deterministic Sub-Identity Derivation (bot1.company.xlm)
 */

import dns from "node:dns";
import https from "node:https";
import net from "node:net";
import * as StellarSdk from "@stellar/stellar-sdk";

export const AQUARIUS_ROUTER_ADDRESS = "CBQDHNBFBZYE4MKPWBSJOPIYLW4SFSXAXUTSXJN76GNKYVYPCKWC6QUK";
const BANNED_SWAP_TOKENS = new Set([
  "CBAPZAZNNB4X3VPXV2LYA5RMV7XHXIVREES2GG7R5GUXDZ4R4CKOY4EU",
  "CDJQXBQO5ICVQUPHZHW7SHOM56K2UNNPPAIXUUSA3XACEI6Q4JQLXNVI",
]);
function extractBaseStellarAddress(addr) {
  const clean = String(addr || "").trim();
  if (!clean) return "";
  try {
    if (typeof StellarSdk.StrKey.isValidMed25519PublicKey === "function" && StellarSdk.StrKey.isValidMed25519PublicKey(clean)) {
      return StellarSdk.StrKey.encodeEd25519PublicKey(StellarSdk.StrKey.decodeMed25519PublicKey(clean).subarray(0, 32));
    }
    if (typeof StellarSdk.StrKey.isValidMuxedContract === "function" && StellarSdk.StrKey.isValidMuxedContract(clean)) {
      return StellarSdk.StrKey.encodeContract(StellarSdk.StrKey.decodeMuxedContract(clean).subarray(0, 32));
    }
  } catch (_) {}
  return clean;
}

const BLACKLISTED_POOLS = new Set([
  "CBP7NO6F7FRDHSOFQBT2L2UWYIZ2PU76JKVRYAQTG3KZSQLYAOKIF2WB",
]);
const SAFE_FETCH_MAX_BYTES = 1_048_576;
const DEFAULT_MAX_X402_USD = 5;
const HARD_MAX_X402_USD = 50;
const REPLENISH_COOLDOWN_MS = 10 * 60 * 1000;

/**
 * Pure string-to-BigInt decimal parser with floor truncation (zero IEEE-754 rounding errors).
 * @param {string|number} amountInput
 * @param {number} [decimals=7]
 * @returns {bigint}
 */
export function parseDecimalToStroops(amountInput, decimals = 7) {
  if (amountInput === null || amountInput === undefined || typeof amountInput === "boolean") {
    throw new Error(`Invalid decimal amount: '${amountInput}'`);
  }
  const dec = Math.max(0, Math.min(Number(decimals ?? 7), 18));
  let str = typeof amountInput === "number"
    ? (Number.isFinite(amountInput) ? String(amountInput) : "")
    : String(amountInput).trim();
  if (!str) {
    throw new Error(`Invalid decimal amount: '${amountInput}'`);
  }
  str = str.replace(/^\+/, "");
  const sci = /^(\d+)(?:\.(\d+))?[eE]([+-]?\d+)$/.exec(str);
  if (sci) {
    const intP = sci[1];
    const fracP = sci[2] || "";
    const exp = Number(sci[3]);
    const digits = intP + fracP;
    const pt = intP.length + exp;
    if (pt <= 0) {
      str = `0.${"0".repeat(-pt)}${digits}`;
    } else if (pt >= digits.length) {
      str = `${digits}${"0".repeat(pt - digits.length)}`;
    } else {
      str = `${digits.slice(0, pt)}.${digits.slice(pt)}`;
    }
  }
  if (!/^\d+(?:\.\d+)?$/.test(str)) {
    throw new Error(`Invalid decimal amount format: '${amountInput}'`);
  }
  const [whole, frac = ""] = str.split(".");
  const padded = (frac + "0".repeat(dec)).slice(0, dec);
  return BigInt(`${whole}${padded}`);
}

export function formatStroopsToDecimal(rawValue, decimals = 7) {
  const raw = BigInt(rawValue);
  const dec = Math.max(0, Number(decimals ?? 7));
  if (dec === 0) return raw.toString();
  const neg = raw < 0n;
  const absStr = (neg ? -raw : raw).toString().padStart(dec + 1, "0");
  const whole = absStr.slice(0, absStr.length - dec);
  const frac = absStr.slice(absStr.length - dec).replace(/0+$/, "");
  const res = frac ? `${whole}.${frac}` : whole;
  return neg ? `-${res}` : res;
}

function formatMemoText28(rawMemo) {
  if (rawMemo === null || rawMemo === undefined) return "";
  const cleaned = String(rawMemo).replace(/[^\x20-\x7e]/g, "").trim();
  if (!cleaned) return "";
  let out = "";
  for (const ch of cleaned) {
    if (Buffer.byteLength(out + ch, "utf8") > 28) break;
    out += ch;
  }
  return out;
}

function isPrivateIpv4(ip) {
  const parts = ip.split(".").map((n) => Number(n));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function decodeMappedIpv4HexTail(tail) {
  if (net.isIP(tail) === 4) return tail;
  const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(tail);
  if (!hexMatch) return "";
  const hi = parseInt(hexMatch[1], 16);
  const lo = parseInt(hexMatch[2], 16);
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

export function isPublicIpAddress(rawIp) {
  const ip = String(rawIp || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  const ver = net.isIP(ip);
  if (ver === 4) return !isPrivateIpv4(ip);
  if (ver === 6) {
    if (ip === "::" || ip === "::1") return false;
    if (ip.startsWith("::ffff:")) {
      const mapped = decodeMappedIpv4HexTail(ip.slice(7));
      if (mapped) return !isPrivateIpv4(mapped);
      return false;
    }
    if (/^(?:fc|fd)[0-9a-f]{2}:/.test(ip)) return false;
    if (/^fe[89ab][0-9a-f]:/.test(ip)) return false;
    if (ip.startsWith("ff") || ip.startsWith("2001:db8:") || ip.startsWith("2001:0:") || ip === "2001::" || ip.startsWith("64:ff9b:") || ip.startsWith("2002:")) return false;
    return true;
  }
  return false;
}

export async function assertPublicHttpsUrlAndResolve(rawUrl, dnsLookup = dns.promises.lookup) {
  let parsedUrl;
  try {
    parsedUrl = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error(`Invalid URL: '${rawUrl}'`);
  }
  if (parsedUrl.protocol !== "https:") {
    throw new Error(`SSRF Guard: Only https:// URLs are permitted (got '${parsedUrl.protocol}')`);
  }
  if (parsedUrl.username || parsedUrl.password) {
    throw new Error("SSRF Guard: Embedded URL credentials are blocked");
  }
  if (parsedUrl.port && parsedUrl.port !== "443") {
    throw new Error(`SSRF Guard: Non-standard HTTPS port '${parsedUrl.port}' is blocked`);
  }
  const hostLower = parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    !hostLower
    || hostLower === "localhost"
    || hostLower.endsWith(".localhost")
    || hostLower.endsWith(".local")
    || hostLower.endsWith(".internal")
    || hostLower.endsWith(".home.arpa")
  ) {
    throw new Error(`SSRF Guard: Internal hostname '${parsedUrl.hostname}' is blocked`);
  }
  if (net.isIP(hostLower)) {
    if (!isPublicIpAddress(hostLower)) {
      throw new Error(`SSRF Guard: Non-public IP literal '${parsedUrl.hostname}' is blocked`);
    }
    return {
      parsedUrl,
      pinnedAddress: hostLower,
      pinnedFamily: net.isIP(hostLower) === 6 ? 6 : 4,
    };
  }
  const addrs = await dnsLookup(hostLower, { all: true, verbatim: true });
  if (!Array.isArray(addrs) || addrs.length === 0) {
    throw new Error(`DNS resolution returned no addresses for '${parsedUrl.hostname}'`);
  }
  for (const a of addrs) {
    if (!isPublicIpAddress(a.address)) {
      throw new Error(`SSRF Guard: DNS resolved '${parsedUrl.hostname}' to non-public IP ${a.address}`);
    }
  }
  return {
    parsedUrl,
    pinnedAddress: addrs[0].address,
    pinnedFamily: addrs[0].family || (net.isIP(addrs[0].address) === 6 ? 6 : 4),
  };
}

function pinnedHttpsFetch(parsedUrl, { pinnedAddress, pinnedFamily, method = "GET", headers = {}, body = undefined, timeoutMs = 10000, maxBytes = SAFE_FETCH_MAX_BYTES } = {}) {
  return new Promise((resolve, reject) => {
    const reqHeaders = {};
    if (headers instanceof Headers) {
      headers.forEach((v, k) => { reqHeaders[k] = v; });
    } else if (headers && typeof headers === "object") {
      Object.assign(reqHeaders, headers);
    }
    const req = https.request(
      {
        protocol: "https:",
        hostname: parsedUrl.hostname,
        port: 443,
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method: String(method || "GET").toUpperCase(),
        headers: reqHeaders,
        servername: parsedUrl.hostname,
        lookup: (_host, opts, cb) => {
          if (opts && opts.all) {
            cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
          } else {
            cb(null, pinnedAddress, pinnedFamily);
          }
        },
      },
      (res) => {
        const statusCode = Number(res.statusCode || 0);
        if (statusCode >= 300 && statusCode < 400) {
          res.resume();
          reject(new Error(`SSRF Guard: Redirect (${statusCode}) blocked fail-closed in fetchWithX402`));
          return;
        }
        const cl = Number(res.headers?.["content-length"] || 0);
        if (cl > maxBytes) {
          res.resume();
          reject(new Error(`Response Content-Length (${cl}) exceeds ${maxBytes} byte cap`));
          return;
        }
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total > maxBytes) {
            res.destroy();
            reject(new Error(`Response exceeded ${maxBytes} byte streaming cap`));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          const respHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers || {})) {
            if (Array.isArray(v)) respHeaders.set(k, v.join(", "));
            else if (v !== undefined) respHeaders.set(k, String(v));
          }
          resolve(new Response(text, { status: statusCode, headers: respHeaders }));
        });
        res.on("error", reject);
      }
    );
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`x402 HTTPS request timed out after ${timeoutMs}ms`));
    });
    req.on("error", reject);
    if (body !== undefined && body !== null) {
      req.write(typeof body === "string" ? body : String(body));
    }
    req.end();
  });
}

export const Role = {
  SpotTrader: 0,
  CapitalMarkets: 1,
  Trader: 2,
  Webmaster: 3,
  MediaArtist: 4,
  YieldAutomator: 5,
  UniversalExecutive: 6,
};

export const MAINNET_CONTRACTS = {
  registry: "CCHHGIOBKTFUS4XFJ3VGPOHT3ZWT3NYMFBPA6RFXFHM62Y6R4SG7CK2U",
  depositRouter: "CB4KWCP7NTJ67PDRYHCYVUWWEF4TW5GZVTX4W52YANZLLJSJUZQX3ANT",
  crossChainActionRouter: "CDQ2KKN7NYSCAD4GEBRMBASUVEROTO5Y4L5MLCURAOBLCNUW3NYREUVN",
  globalSwapRouter: "CBS44EMLUR32F7AU3J4M6AOCMQYARXB4RI5PLQH56NDWS6S3LCTTCSKN",
  rwaRouter: "CBZHOCLOCVNPSBGKBOM5CNFG6JNUEZBZJUTAHHZFLGIZVTS7OGMNPVXS",
  vault: "CBMUXOGMG724UVTP54JGR447IDGA47NSRASBXQIWSEFEYB45YC4BIRIT",
  marketplace: "CCQUMILPJQK3OB2R5MR2QSF7UUSWWJL34LPLMOVYIBSHAEYCIFWGZXW4",
  marketplaceRouter: "CDSXSGDXUSMKBQCVOJGJN6ZPUWW5UIDMUG324OMTJ2XJWTRHZOIQNZ6N",
  sealedBid: "CASLS557NSYH6SIJRTH3HAI7SZNDNAA35MCHGFHVTTICIPYN4BM6RBU2",
  agentFactory: "CCQHR2UUZJIKGNNMKZZIE4ZUO257WPXUUB6GG3V45FKDXEVMNMDSOLPE",
  stellarPfp: "CC2RSPG42RRIX6M24NEFI6KIWCTT5NZPXRFYKHV5MBV6CPFMSP3CWTVV",
  privacyPool: "CB6HUSJCKNBCYW2LNA2YDPLEF2UUQDEWODWLNN52ESXTGZSV32VJZ37Y",
  adminGuard: "CDFZS3HYP2J2WAOCCTCAVQBJQP6TVDJLMNJJWWNWUTA3EDSM6C3CFRZ6",
  usdc: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
  eurc: "CDTKPWPLOURQA2SGTKTUQOWRCBZEORB4BWBOMJ3D3ZTQQSGE5F6JBQLV",
  usds: "CC552JLYIJROE24VZFSMO7GBKQOOIQ6R52E3VQSQYC7NMFYAVMC7GQHS",
  ustry: "CBLV4ATSIWU67CFSQU2NVRKINQIKUZ2ODSZBUJTJ43VJVRSBTZYOPNUR",
  xld: "CDNDPEI4X6NYKEVAIOH2T3AIVYOWY6LDT7RITBTT3XXTIETTUSATZQ7A",
  xlm: "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA",
  aqua: "CAUIKL3IYGMERDRUN6YSCLWVAKIFG5Q4YJHUKM4S4NJZQIA3BAS6OJPK",
  soda: "CAH5LKJC2ZB4RVUVEVL2QWJWNJLHQE2UF767ILLQ5EQ4O3OURR2XIUGM",
  usdt0: "CBSJZEIO5C7KC2SF3MKSNXXJSW5G3VTNBX4ATMKUI3B2MR4JKM4R26YF",
  pyusd: "CCCRWH6Q3FNP3I2I57BDLM5AFAT7O6OF6GKQOC6SSJNDAVRZ57SPHGU2",
  usde: "CCNOV6XVI2O5BSTA3232GIRUQULDEBV7IWGKM6QKI6II5OIIQTU24JJN",
  xaum: "CC2RBGYNCFBCVENIDL5BFBWPH4OUZM2UA3OD2K2N54GLMWCC4KWPVAGO",
};

function parseStellarMppWwwAuthenticate(wwwAuthRaw, isStellarNet) {
  const raw = String(wwwAuthRaw || "").trim();
  if (!raw || !/(?:^|,)\s*Payment\s+/i.test(raw)) return null;
  const clauses = raw
    .split(/(?:^|,\s*)(?=Payment\s+[A-Za-z0-9_.-]+=)/i)
    .map((s) => s.trim())
    .filter(Boolean);
  const candidates = [];
  for (const clause of clauses) {
    if (!/^Payment\s+/i.test(clause)) continue;
    const kv = {};
    const re = /([A-Za-z0-9_.-]+)=("([^"]*)"|[^,\s]+)/g;
    let m;
    while ((m = re.exec(clause)) !== null) {
      kv[m[1]] = m[3] !== undefined ? m[3] : m[2];
    }
    if (Object.keys(kv).length === 0) continue;
    const outerMethod = String(kv.method || "").trim().toLowerCase();
    if (outerMethod && outerMethod !== "stellar") continue;

    let reqJson = null;
    if (typeof kv.request === "string" && /^[A-Za-z0-9_-]+={0,2}$/.test(kv.request.trim())) {
      try {
        const decoded = new TextDecoder("utf-8", { fatal: true }).decode(
          Buffer.from(kv.request.trim(), "base64url")
        );
        const parsed = JSON.parse(decoded);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          reqJson = parsed;
        }
      } catch {
        reqJson = null;
      }
    }

    if (reqJson && Array.isArray(reqJson.accepts)) {
      candidates.push({ kv, reqJson, accepts: reqJson.accepts, flatOffer: null });
      continue;
    }

    if (reqJson) {
      const methodDetails =
        reqJson.methodDetails && typeof reqJson.methodDetails === "object" && !Array.isArray(reqJson.methodDetails)
          ? reqJson.methodDetails
          : {};
      const flat = {
        ...kv,
        ...reqJson,
        ...methodDetails,
        method: outerMethod || String(reqJson.method || "").trim().toLowerCase(),
        realm: reqJson.realm || kv.realm,
        id: reqJson.id || kv.id,
      };
      if (flat.method && flat.method !== "stellar") continue;
      if (flat.network && !isStellarNet(flat.network)) continue;
      candidates.push({ kv, reqJson, accepts: [], flatOffer: flat });
      continue;
    }

    if (!kv.network || isStellarNet(kv.network)) {
      candidates.push({ kv, reqJson: null, accepts: [], flatOffer: kv });
    }
  }
  return (
    candidates.find((c) => c.accepts.some((a) => isStellarNet(a?.network))) ||
    candidates.find((c) => c.flatOffer) ||
    candidates[0] ||
    null
  );
}

export const DEFAULT_RPC_URL = "https://soroban-rpc.mainnet.stellar.gateway.fm";
export const DEFAULT_HORIZON_URL = "https://horizon.stellar.org";
export const DEFAULT_NETWORK_PASSPHRASE = StellarSdk.Networks.PUBLIC;

export class AutonomousAgentClient {
  /**
   * @param {Object} options
   * @param {string} options.domain - The bound domain (e.g. 'agent1.myorg.xlm')
   * @param {StellarSdk.Keypair} [options.sessionKeypair] - Ephemeral Ed25519 session keypair
   * @param {string} [options.agentAddress] - C-address of the deployed AgentSmartAccount
   * @param {string} [options.rpcUrl] - Soroban RPC URL
   * @param {string} [options.horizonUrl] - Horizon API URL
   * @param {string} [options.networkPassphrase] - Stellar network passphrase
   * @param {Object} [options.contracts] - Contract overrides
   */
  constructor(options = {}) {
    this.domain = options.domain || "";
    this.sessionKeypair = options.sessionKeypair || null;
    this.agentAddress = options.agentAddress || null;
    this.rpcUrl = options.rpcUrl || DEFAULT_RPC_URL;
    this.horizonUrl = options.horizonUrl || DEFAULT_HORIZON_URL;
    this.networkPassphrase = options.networkPassphrase || DEFAULT_NETWORK_PASSPHRASE;
    this.contracts = { ...MAINNET_CONTRACTS, ...options.contracts };

    this.server = options.server || new StellarSdk.rpc.Server(this.rpcUrl);
    this.horizon = options.horizon || new StellarSdk.Horizon.Server(this.horizonUrl);
    this.allowlistOrigins = new Set(Array.isArray(options.allowlistOrigins) ? options.allowlistOrigins.map((o) => String(o).trim()).filter(Boolean) : []);
    this.dnsLookup = options.dnsLookup || dns.promises.lookup;
    this.fetchImpl = options.fetchImpl || null;
    this.findSwapPathImpl = options.findSwapPathImpl || null;
    this._sessionSeqCache = new Map();
    this._lastReplenishAt = 0;
  }

  /**
   * Generate a fresh ephemeral Ed25519 session keypair
   */
  static generateSessionKeypair() {
    return StellarSdk.Keypair.random();
  }

  /**
   * Compute deterministic 32-byte Registry node hash (root + chained subdomains).
   * Matches Soroban Registry `set_subdomain` (`SHA256(parent_node || utf8(sub_label))`).
   * @param {string} domain - e.g. 'alice.xlm' or 'scalp.alice.xlm'
   * @param {string} [tld='xlm']
   * @returns {Buffer}
   */
  static computeNode(domain, tld = "xlm") {
    const labelRe = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
    const cleanTld = String(tld || "xlm").trim().toLowerCase();
    if (!labelRe.test(cleanTld)) {
      throw new Error(`Invalid TLD: '${tld}'`);
    }
    let clean = String(domain || "").trim().toLowerCase().replace(/\.+$/, "");
    const suffix = `.${cleanTld}`;
    if (clean.endsWith(suffix)) clean = clean.slice(0, -suffix.length);
    const labels = clean.split(".").filter(Boolean);
    if (labels.length === 0) throw new Error(`Invalid domain: '${domain}'`);
    for (const label of labels) {
      if (!labelRe.test(label)) throw new Error(`Invalid RFC-1035 domain label '${label}' in '${domain}'`);
    }
    let node = StellarSdk.hash(Buffer.from(`${labels[labels.length - 1]}.${cleanTld}`, "utf-8"));
    for (let i = labels.length - 2; i >= 0; i--) {
      node = StellarSdk.hash(Buffer.concat([node, Buffer.from(labels[i], "utf-8")]));
    }
    return node;
  }

  /**
   * Predict or fetch the deployed Protocol 27 C-Address smart account via AgentFactory.
   * @param {string} domain - e.g. 'scalp.alice.xlm'
   * @param {string} [rpcUrl]
   * @param {string} [agentFactory]
   * @returns {Promise<string|null>}
   */
  static async predictAgentAddress(
    domain,
    rpcUrl = DEFAULT_RPC_URL,
    agentFactory = MAINNET_CONTRACTS.agentFactory
  ) {
    const node = AutonomousAgentClient.computeNode(domain);
    const server = new StellarSdk.rpc.Server(rpcUrl);
    const factory = new StellarSdk.Contract(agentFactory);
    const dummy = new StellarSdk.Account("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", "0");

    for (const method of ["get_agent", "predict_agent_address"]) {
      try {
        const tx = new StellarSdk.TransactionBuilder(dummy, {
          fee: "100",
          networkPassphrase: DEFAULT_NETWORK_PASSPHRASE,
        })
          .addOperation(factory.call(method, StellarSdk.xdr.ScVal.scvBytes(node)))
          .setTimeout(30)
          .build();
        const sim = await server.simulateTransaction(tx);
        if (StellarSdk.rpc.Api.isSimulationSuccess(sim) && sim.result?.retval) {
          const addr = String(StellarSdk.scValToNative(sim.result.retval) || "").trim();
          if (StellarSdk.StrKey.isValidContract(addr)) return addr;
        }
      } catch (_) {}
    }
    return null;
  }

  /**
   * Check BYOG Gas Reserve balance on Horizon
   * Verifies the agent holds >= 1.0 XLM to self-fund transaction gas ($0.00 platform subsidy)
   * @returns {Promise<{ xlmBalance: number, isFunded: boolean }>}
   */
  async checkGasReserve() {
    const sessionPub = this.sessionKeypair ? this.sessionKeypair.publicKey() : null;
    const targetAddress = sessionPub || this.agentAddress;
    if (!targetAddress) {
      throw new Error("No agent address or session key available to check gas reserve");
    }

    if (targetAddress.startsWith("C")) {
      return {
        xlmBalance: 0,
        spendableXlm: 0,
        isFunded: false,
        isGasPayerCapable: false,
        error: "Protocol 27 C-addresses cannot pay outer Stellar tx fees directly; initialize a funded G... sessionKeypair.",
      };
    }

    try {
      if (targetAddress.startsWith("G")) {
        const account = await this.horizon.loadAccount(targetAddress);
        const nativeBalance = Array.isArray(account.balances)
          ? account.balances.find((b) => b.asset_type === "native")
          : null;
        const balanceStroops = nativeBalance?.balance
          ? parseDecimalToStroops(nativeBalance.balance, 7)
          : 0n;
        const liabStroops = nativeBalance?.selling_liabilities
          ? parseDecimalToStroops(nativeBalance.selling_liabilities, 7)
          : 0n;
        const subentries = Number(account.subentry_count || 0);
        const sponsoring = Number(account.num_sponsoring || 0);
        const sponsored = Number(account.num_sponsored || 0);
        const baseUnits = Math.max(2 + subentries + sponsoring - sponsored, 2);
        const reserveStroops = BigInt(baseUnits) * 5_000_000n;
        const lockedStroops = reserveStroops + liabStroops;
        const spendableStroops = balanceStroops > lockedStroops ? balanceStroops - lockedStroops : 0n;
        const xlmBalance = Number(balanceStroops) / 1e7;
        const spendableXlm = Number(spendableStroops) / 1e7;
        return {
          xlmBalance,
          spendableXlm,
          spendableStroops: spendableStroops.toString(),
          reserveXlm: Number(reserveStroops) / 1e7,
          isGasPayerCapable: true,
          isFunded: spendableStroops >= 500_000n,
        };
      }

      return { xlmBalance: 0, spendableXlm: 0, isFunded: false, isGasPayerCapable: false };
    } catch (_) {
      return {
        xlmBalance: 0,
        spendableXlm: 0,
        isFunded: false,
        isGasPayerCapable: false,
      };
    }
  }

  /**
   * Enforce BYOG Gas Invariant before executing operations
   */
  async assertGasReserve(minSpendableXlm = 0.05) {
    const res = await this.checkGasReserve();
    const minStroops = parseDecimalToStroops(String(minSpendableXlm), 7);
    const spendableStroops = res.spendableStroops !== undefined
      ? BigInt(res.spendableStroops)
      : parseDecimalToStroops(String(res.spendableXlm || 0), 7);
    if (!res.isFunded || spendableStroops < minStroops) {
      throw new Error(
        `BYOG Gas Reserve Insufficient: Spendable session XLM is ${(res.spendableXlm ?? 0).toFixed(4)} XLM (total ${(res.xlmBalance ?? 0).toFixed(4)} XLM; minimum ${minSpendableXlm} XLM spendable required). ${res.error || `Please top up session key ${this.sessionKeypair?.publicKey() || this.agentAddress}.`}`
      );
    }
    return res;
  }

  /**
   * Sign a Soroban Authorization Entry or Hash payload using the session key
   * @param {Buffer|Uint8Array} payload - 32-byte authorization hash
   * @returns {Buffer} 64-byte Ed25519 signature
   */
  signPayload(payload) {
    if (!this.sessionKeypair) {
      throw new Error("Cannot sign: No ephemeral session keypair initialized");
    }
    return this.sessionKeypair.sign(payload);
  }

  /**
   * Intercept fetch requests and handle HTTP 402 Payment Required challenges with:
   * - Strict HTTPS/port-443/public-IP SSRF + DNS-pinning guard (redirect: 'error')
   * - Tier A .xlm merchant pay_origin + settlement address verification
   * - Tier B allowlist / TOFU confirmation gating (no unverified auto-pay bypass)
   * - PAYMENT-REQUIRED / WWW-Authenticate: Payment (@stellar/mpp) / x-402-authorization
   * - Max 1 payment retry loop guard
   */
  async fetchWithX402(url, init = {}) {
    const resolvedNet = await assertPublicHttpsUrlAndResolve(url, this.dnsLookup);
    const transport = (targetUrl, reqOpts) => {
      if (this.fetchImpl) {
        return this.fetchImpl(targetUrl.toString(), { ...reqOpts, redirect: "error" });
      }
      return pinnedHttpsFetch(targetUrl, {
        pinnedAddress: resolvedNet.pinnedAddress,
        pinnedFamily: resolvedNet.pinnedFamily,
        method: reqOpts.method || "GET",
        headers: reqOpts.headers || {},
        body: reqOpts.body,
        maxBytes: SAFE_FETCH_MAX_BYTES,
      });
    };

    const res = await transport(resolvedNet.parsedUrl, {
      method: init.method || "GET",
      headers: init.headers || {},
      body: init.body,
    });
    if (res.status !== 402) {
      return res;
    }

    const prRaw = res.headers.get("payment-required");
    const wwwAuthRaw = res.headers.get("www-authenticate");
    const x402Raw = res.headers.get("x-402-authorization");
    let bodyText = "";
    try {
      bodyText = await res.text();
    } catch (_) {}
    let bodyJson = null;
    if (bodyText && bodyText.trim().startsWith("{")) {
      try {
        bodyJson = JSON.parse(bodyText);
      } catch {
        bodyJson = null;
      }
    }

    let prJson = null;
    if (prRaw) {
      for (const enc of ["base64url", "base64"]) {
        try {
          const parsed = JSON.parse(Buffer.from(prRaw.trim(), enc).toString("utf8"));
          if (parsed && typeof parsed === "object") {
            prJson = parsed;
            break;
          }
        } catch {}
      }
      if (!prJson) {
        try {
          prJson = JSON.parse(prRaw.trim());
        } catch {
          prJson = null;
        }
      }
    }

    let x402Json = null;
    if (x402Raw) {
      try {
        x402Json = JSON.parse(x402Raw.trim());
      } catch {
        x402Json = null;
      }
    }

    const isStellarNet = (n) => {
      const s = String(n || "").toLowerCase();
      return s === "stellar:pubnet" || s === "stellar" || s === "xlm";
    };

    const mppParsed = parseStellarMppWwwAuthenticate(wwwAuthRaw, isStellarNet);
    const mppKv = mppParsed?.kv || null;

    const defaultUsdBudgetContracts = new Set(
      [
        this.contracts.usdc,
        this.contracts.usds,
        this.contracts.usdt0,
        this.contracts.pyusd,
        this.contracts.usde,
        this.contracts.ustry,
        this.contracts.xld,
      ].filter(Boolean)
    );
    const resolveOfferContractSafe = (a) => {
      try {
        const aExtra = a?.extra && typeof a.extra === "object" ? a.extra : {};
        const aAsset = String(aExtra.assetCode || a?.currency || a?.asset || a?.assetContract || "").trim();
        if (!aAsset) return null;
        return this.resolveTokenContract(aAsset);
      } catch {
        return null;
      }
    };
    const isFacilitatorSettledStellarExactOffer = (
      candidate,
      { challengeToken: cTok = "", orderId: oId = "", merchantDomain: mDom = "", hasMppHeader = false, prJson: prObj = null } = {}
    ) => {
      if (!candidate || typeof candidate !== "object") return false;
      const cExtra = candidate.extra && typeof candidate.extra === "object" ? candidate.extra : {};
      if (cExtra.areFeesSponsored !== undefined && cExtra.areFeesSponsored !== null) {
        return true;
      }
      const cScheme = String(candidate.scheme || "").toLowerCase();
      const isV2Exact = Number(prObj?.x402Version) === 2 && cScheme === "exact";
      const usesV2AtomicAmountOnly =
        candidate.amount !== undefined &&
        candidate.amount !== null &&
        candidate.maxAmountRequired === undefined &&
        candidate.amountDisplay === undefined &&
        cExtra.amountDisplay === undefined;
      const hasByogMarkers = Boolean(
        cTok ||
        oId ||
        mDom ||
        hasMppHeader ||
        cExtra.feeBumpEnabled ||
        String(prObj?.scheme || "").toLowerCase() === "stellar-soroban-exact"
      );
      return Boolean(isV2Exact && usesV2AtomicAmountOnly && !hasByogMarkers);
    };

    const accepts = [
      ...(Array.isArray(prJson?.accepts) ? prJson.accepts : []),
      ...(Array.isArray(mppParsed?.accepts) ? mppParsed.accepts : []),
      ...(Array.isArray(bodyJson?.accepts) ? bodyJson.accepts : []),
      ...(Array.isArray(bodyJson?.challenge?.accepts) ? bodyJson.challenge.accepts : []),
      ...(Array.isArray(x402Json?.accepts) ? x402Json.accepts : []),
    ];
    const stellarOffers = accepts.filter((a) => isStellarNet(a?.network));
    let offer =
      stellarOffers.find((a) => resolveOfferContractSafe(a) === this.contracts.usdc) ||
      stellarOffers.find((a) => {
        const c = resolveOfferContractSafe(a);
        return Boolean(c && defaultUsdBudgetContracts.has(c));
      }) ||
      stellarOffers[0] ||
      null;
    const fromAccepts = Boolean(offer);
    let fromMppDecodedRequest = false;
    if (!offer && mppParsed?.flatOffer) {
      offer = mppParsed.flatOffer;
      fromMppDecodedRequest = Boolean(mppParsed.reqJson);
    } else if (!offer && x402Json) {
      offer = x402Json;
    } else if (!offer && bodyJson && (bodyJson.payTo || bodyJson.depositAddress || bodyJson.recipient)) {
      offer = bodyJson;
    }

    if (!offer) {
      throw new Error("HTTP 402 received without a recognized x402 or Payment challenge");
    }

    const extra = offer.extra && typeof offer.extra === "object" ? offer.extra : {};
    const depositAddress = String(offer.payTo || offer.recipient || offer.depositAddress || bodyJson?.depositAddress || "").trim();
    const currency = String(extra.assetCode || offer.currency || offer.asset || offer.assetContract || "USDC").trim();
    if (extra.decimals !== undefined && extra.decimals !== null && (typeof extra.decimals === "boolean" || Number(extra.decimals) !== 7)) {
      throw new Error(`SECURITY HALT: Stellar SAC x402 challenges must use 7 decimals (got extra.decimals=${extra.decimals})`);
    }
    if (offer.decimals !== undefined && offer.decimals !== null && (typeof offer.decimals === "boolean" || Number(offer.decimals) !== 7)) {
      throw new Error(`SECURITY HALT: Stellar SAC x402 challenges must use 7 decimals (got offer.decimals=${offer.decimals})`);
    }
    const tokenDecimals = 7;
    const orderId = String(extra.orderId || offer.orderId || offer.id || offer.memo || mppParsed?.reqJson?.id || mppKv?.id || "").trim();
    const muxedId = String(extra.muxedId || offer.muxedId || bodyJson?.muxedId || "").trim();
    const payToMuxed = String(extra.payToMuxed || offer.payToMuxed || "").trim();
    const challengeToken = String(res.headers.get("x-xlm-x402-challenge") || bodyJson?.challengeToken || extra.challengeToken || offer.challengeToken || mppParsed?.reqJson?.challengeToken || "").trim();
    const challengeDomain = String(init.domain || extra.merchantDomain || offer.merchantDomain || offer.domain || "").trim();

    if (
      isFacilitatorSettledStellarExactOffer(offer, {
        challengeToken,
        orderId,
        merchantDomain: String(extra.merchantDomain || offer.merchantDomain || offer.domain || "").trim(),
        hasMppHeader: Boolean(mppParsed),
        prJson,
      })
    ) {
      throw new Error(
        "UNSUPPORTED_X402_DIALECT: Server requires facilitator-settled x402 v2 (scheme_exact_stellar unsubmitted Soroban auth-entry XDR), which is incompatible with BYOG pre-settled txHash clients. Aborted before payment to prevent unrecoverable fund loss."
      );
    }

    const rawDisplay = extra.amountDisplay ?? offer.amountDisplay;
    let displayRaw = null;
    if (rawDisplay !== undefined && rawDisplay !== null) {
      displayRaw = parseDecimalToStroops(String(rawDisplay), tokenDecimals);
    }
    let maxReqRaw = null;
    if ((fromAccepts || fromMppDecodedRequest) && (offer.maxAmountRequired !== undefined || offer.amount !== undefined)) {
      const rawVal = String(offer.maxAmountRequired ?? offer.amount).trim();
      maxReqRaw = /^\d+$/.test(rawVal) ? BigInt(rawVal) : parseDecimalToStroops(rawVal, tokenDecimals);
    }
    if (displayRaw !== null && maxReqRaw !== null && displayRaw !== maxReqRaw) {
      throw new Error(`SECURITY HALT: x402 challenge amountDisplay (${displayRaw}) does not match maxAmountRequired (${maxReqRaw})`);
    }

    let amountRaw;
    if (displayRaw !== null) {
      amountRaw = displayRaw;
    } else if (maxReqRaw !== null) {
      amountRaw = maxReqRaw;
    } else {
      amountRaw = parseDecimalToStroops(offer.amount ?? offer.amountDisplay, tokenDecimals);
    }

    if (amountRaw <= 0n || !depositAddress) {
      throw new Error("Incomplete x402 challenge: positive amount and recipient address required");
    }
    const isValidDest =
      StellarSdk.StrKey.isValidEd25519PublicKey(depositAddress) ||
      StellarSdk.StrKey.isValidContract(depositAddress) ||
      (typeof StellarSdk.StrKey.isValidMed25519PublicKey === "function" && StellarSdk.StrKey.isValidMed25519PublicKey(depositAddress)) ||
      (typeof StellarSdk.StrKey.isValidMuxedContract === "function" && StellarSdk.StrKey.isValidMuxedContract(depositAddress));
    if (!isValidDest) {
      throw new Error(`SECURITY HALT: Invalid Stellar recipient '${depositAddress}'`);
    }

    const tokenContract = this.resolveTokenContract(currency);
    if (this.contracts.xaum && tokenContract === this.contracts.xaum) {
      throw new Error("SECURITY HALT: 9-decimal XAUM is unsupported in 7-decimal Stellar SAC x402 flows.");
    }
    if (!defaultUsdBudgetContracts.has(tokenContract) && !init.allowNonUsdAsset) {
      throw new Error(
        `x402 Non-USD Asset Blocked: maxUsd comparison applies strictly to supported USD stablecoins (USDC, USDS, USDT0, PYUSD, USDE) and USTRY/XLD treasury/vault receipt tokens unless allowNonUsdAsset=true (got '${currency}')`
      );
    }
    const maxUsdNum = Math.min(Math.max(Number(init.maxUsd ?? DEFAULT_MAX_X402_USD), 0.0000001), HARD_MAX_X402_USD);
    const maxUsdRaw = parseDecimalToStroops(String(maxUsdNum), tokenDecimals);
    if (amountRaw > maxUsdRaw) {
      throw new Error(`x402 Spend Cap Exceeded: ${formatStroopsToDecimal(amountRaw, tokenDecimals)} > maxUsd ${formatStroopsToDecimal(maxUsdRaw, tokenDecimals)}`);
    }

    // Fail-closed Two-Tier Trust Verification (zero unverified bypass)
    let verifiedPayOrigins = [];
    if (challengeDomain) {
      const resolved = await this.resolveDomain(challengeDomain);
      const validRecipients = new Set(
        [
          resolved.resolvedAddress,
          resolved.endpoints?.["stellar:address"],
          resolved.payVaultAddress,
          resolved.endpoints?.pay_address,
          resolved.endpoints?.stellar,
          resolved.endpoints?.payment_address,
          resolved.endpoints?.address,
        ].filter(Boolean)
      );
      if (!validRecipients.has(depositAddress) && !validRecipients.has(extractBaseStellarAddress(depositAddress))) {
        throw new Error(
          `x402 Anti-Spoofing Alert: Challenge recipient ${depositAddress} does not match verified domain ${resolved.domain}`
        );
      }
      const rawOrigins = String(resolved.endpoints?.pay_origin || "")
        .split(",")
        .map((o) => {
          try { return new URL(o.trim()).origin; } catch { return ""; }
        })
        .filter(Boolean);
      if (rawOrigins.length === 0 || !rawOrigins.includes(resolvedNet.parsedUrl.origin)) {
        throw new Error(
          `x402 Origin Binding Alert: Request origin ${resolvedNet.parsedUrl.origin} is not anchored in ${resolved.domain} pay_origin`
        );
      }
      verifiedPayOrigins = rawOrigins;
    } else {
      const callerAllowlist = new Set([
        ...this.allowlistOrigins,
        ...(Array.isArray(init.allowlistOrigins) ? init.allowlistOrigins : []),
      ]);
      const inAllowlist = callerAllowlist.has(resolvedNet.parsedUrl.origin);
      if (!inAllowlist) {
        let approved = init.confirmFirstPay === true;
        if (!approved && typeof init.onFirstPayApproval === "function") {
          approved = Boolean(await init.onFirstPayApproval({
            url: resolvedNet.parsedUrl.toString(),
            origin: resolvedNet.parsedUrl.origin,
            recipient: depositAddress,
            amount: formatStroopsToDecimal(amountRaw, 7),
            currency,
            orderId,
          }));
        }
        if (!approved) {
          throw new Error(
            `x402 TOFU Gate: Origin '${resolvedNet.parsedUrl.origin}' has no verified .xlm domain and is not allowlisted.`
          );
        }
      }
    }

    await this.assertGasReserve(0.05);

    if (payToMuxed && muxedId) {
      if (!/^\d+$/.test(muxedId) || BigInt(muxedId) > 18446744073709551615n) {
        throw new Error(`SECURITY HALT: Invalid uint64 muxedId '${muxedId}'`);
      }
      if (StellarSdk.StrKey.isValidEd25519PublicKey(depositAddress)) {
        const expectedMux = new StellarSdk.MuxedAccount(new StellarSdk.Account(depositAddress, "0"), muxedId).accountId();
        if (payToMuxed !== expectedMux) {
          throw new Error(`x402 Anti-Spoofing Alert: payToMuxed ${payToMuxed} does not match ${depositAddress} + muxedId ${muxedId}`);
        }
      } else if (StellarSdk.StrKey.isValidContract(depositAddress)) {
        const rawContract = StellarSdk.StrKey.decodeContract(depositAddress);
        const wBuf = new Uint8Array(40);
        wBuf.set(rawContract, 0);
        new DataView(wBuf.buffer).setBigUint64(32, BigInt(muxedId), false);
        const expectedW = StellarSdk.StrKey.encodeMuxedContract(wBuf);
        if (payToMuxed !== expectedW) {
          throw new Error(`x402 Anti-Spoofing Alert: W... payToMuxed ${payToMuxed} does not match ${depositAddress} + muxedId ${muxedId}`);
        }
      }
    }

    const paymentReceipt = await this.executePayment({
      amount: formatStroopsToDecimal(amountRaw, 7),
      currency,
      depositAddress,
      sourceChain: offer.sourceChain,
      memo: orderId || `x402:${resolvedNet.parsedUrl.hostname}`,
      muxedId: muxedId || undefined,
    });

    const proofObj = {
      x402Version: 2,
      scheme: offer.scheme || "exact",
      network: "stellar:pubnet",
      txHash: paymentReceipt.txHash,
      payer: this.agentAddress,
      orderId: orderId || undefined,
      challengeToken: challengeToken || undefined,
    };
    const proofB64Url = Buffer.from(JSON.stringify(proofObj), "utf8").toString("base64url");
    const headers = new Headers(init.headers || {});
    headers.set("PAYMENT-SIGNATURE", proofB64Url);
    headers.set("Authorization", `Payment ${proofB64Url}`);

    // Strictly single retry (never re-enters 402 payment loop)
    const retryRes = await transport(resolvedNet.parsedUrl, {
      method: init.method || "GET",
      headers,
      body: init.body,
    });

    if (retryRes && retryRes.status >= 200 && retryRes.status < 300) {
      let retryBodyText = "";
      try {
        if (typeof retryRes.clone === "function") {
          retryBodyText = await retryRes.clone().text();
        }
      } catch {}
      const paymentResponseHeader = retryRes.headers?.get?.("payment-response")
        || retryRes.headers?.get?.("payment-receipt")
        || null;
      const fulfillmentClaimUrl = extractFulfillmentClaimUrl(
        retryBodyText,
        resolvedNet.parsedUrl.origin,
        {
          allowedOrigins: verifiedPayOrigins,
          paymentResponseHeader,
        }
      );
      const orderStatusUrl = extractOrderStatusUrl(
        retryBodyText,
        resolvedNet.parsedUrl.origin,
        {
          allowedOrigins: verifiedPayOrigins,
          paymentResponseHeader,
        }
      );
      const x402Receipt = {
        txHash: paymentReceipt.txHash,
        ledger: paymentReceipt.ledger,
        orderId: orderId || null,
        amount: paymentReceipt.amount,
        currency: paymentReceipt.currency,
        merchantOrigin: resolvedNet.parsedUrl.origin,
        ...(fulfillmentClaimUrl ? { fulfillmentClaimUrl } : {}),
        ...(orderStatusUrl ? { orderStatusUrl } : {}),
      };
      Object.defineProperty(retryRes, "x402Receipt", {
        value: x402Receipt,
        enumerable: true,
        configurable: true,
      });
      if (fulfillmentClaimUrl) {
        Object.defineProperty(retryRes, "fulfillmentClaimUrl", {
          value: fulfillmentClaimUrl,
          enumerable: true,
          configurable: true,
        });
        if (typeof init.onFulfillmentClaimUrl === "function") {
          await init.onFulfillmentClaimUrl({
            fulfillmentClaimUrl,
            orderId: orderId || null,
            txHash: paymentReceipt.txHash,
            merchantOrigin: resolvedNet.parsedUrl.origin,
            domain: challengeDomain || null,
          });
        }
      }
      if (orderStatusUrl) {
        Object.defineProperty(retryRes, "orderStatusUrl", {
          value: orderStatusUrl,
          enumerable: true,
          configurable: true,
        });
        if (typeof init.onOrderStatusUrl === "function") {
          await init.onOrderStatusUrl({
            orderStatusUrl,
            orderId: orderId || null,
            txHash: paymentReceipt.txHash,
            merchantOrigin: resolvedNet.parsedUrl.origin,
            domain: challengeDomain || null,
          });
        }
      }
    }

    return retryRes;
  }

  /**
   * Resolve an .xlm domain name to target chain addresses.
   * Throws an explicit error if the domain or requested targetChain record is not found.
   * @param {string} domain - Domain name to resolve
   * @param {string} [targetChain='stellar'] - Target network (e.g. 'stellar', 'base', 'sonic', 'solana', 'icp', 'hedera', 'bitcoin')
   */
  async resolveDomain(domain, targetChain = "stellar") {
    if (!domain || typeof domain !== "string") {
      throw new Error("Domain name is required for resolution");
    }
    const clean = domain.trim().toLowerCase().replace(/\.xlm(\.domains)?$/i, "").replace(/\*xlm\.domains$/i, "");
    const chainKey = (targetChain || "stellar").toLowerCase();

    const doFetch = this.fetchImpl || fetch;
    let records = {};
    let stellarTarget = null;
    let found = false;

    // 1. Query full domain profile / records via render endpoint
    try {
      const renderRes = await doFetch(`https://api.xlm.domains/render/${encodeURIComponent(clean)}`, {
        headers: { Accept: "application/json" },
      });
      if (renderRes.ok) {
        const data = await renderRes.json();
        if (data && (data.owner || data.address || data.account_id || data.records)) {
          found = true;
          records = data.records || {};
          stellarTarget =
            records["stellar:address"] ||
            records.pay_address ||
            records.stellar ||
            records.payment_address ||
            records.address ||
            records.freighter_g_address ||
            records.master_wallet ||
            data.account_id ||
            data.owner ||
            data.address ||
            null;
        }
      }
    } catch (_) {}

    // 2. Query SEP-0002 federation endpoint if Stellar address or domain existence still needs confirmation
    if (!found || ((chainKey === "stellar" || chainKey === "xlm") && !stellarTarget)) {
      const fedUrl = `https://api.xlm.domains/federation?type=name&q=${encodeURIComponent(`${clean}*xlm.domains`)}`;
      const fedRes = await doFetch(fedUrl, { headers: { Accept: "application/json" } });
      if (fedRes.ok) {
        const fedData = await fedRes.json();
        if (fedData && fedData.account_id) {
          found = true;
          records = { ...records, ...(fedData.records || {}) };
          if (!stellarTarget) {
            stellarTarget = fedData.account_id;
          }
        }
      }
    }

    if (!found) {
      throw new Error(`Domain '${clean}.xlm' not found or expired`);
    }

    let resolvedAddress = null;
    if (chainKey === "stellar" || chainKey === "xlm") {
      resolvedAddress = stellarTarget;
    } else if (chainKey === "icp" || chainKey === "canister_id") {
      resolvedAddress = records.icp || records.canister_id || null;
    } else if (chainKey === "sol" || chainKey.includes("solana")) {
      resolvedAddress = records.sol || records.solana || null;
    } else if (chainKey.includes("base") || chainKey === "0x2105.base") {
      resolvedAddress = records.base || records.eth || records.evm || null;
    } else if (chainKey.includes("sonic") || chainKey === "146") {
      resolvedAddress = records.sonic || records.base || records.eth || null;
    } else if (chainKey.includes("hedera") || chainKey === "hbar" || chainKey === "0x127.hedera") {
      resolvedAddress = records.hedera || records.hbar || null;
    } else if (chainKey === "btc" || chainKey.includes("bitcoin")) {
      resolvedAddress = records.btc || records.bitcoin || null;
    } else if (chainKey.includes("sui")) {
      resolvedAddress = records.sui || null;
    } else if (chainKey === "inj" || chainKey.includes("injective")) {
      resolvedAddress = records.injective || records.inj || null;
    } else if (chainKey.includes("near")) {
      resolvedAddress = records.near || null;
    } else if (chainKey.includes("robinhood") || chainKey.includes("0x1237")) {
      resolvedAddress = records.robinhood || records.eth || records.base || null;
    } else {
      resolvedAddress = records[targetChain] || records[chainKey] || null;
    }

    if (!resolvedAddress) {
      throw new Error(`No '${targetChain}' address record configured for domain '${clean}.xlm'`);
    }

    const payVaultAddress =
      typeof records.pay_vault_address === "string" &&
      StellarSdk.StrKey.isValidContract(records.pay_vault_address.trim())
        ? records.pay_vault_address.trim()
        : null;

    return {
      domain: `${clean}.xlm`,
      targetChain,
      resolvedAddress,
      ...(payVaultAddress ? { payVaultAddress } : {}),
      endpoints: records,
    };
  }

  /**
   * Query the agent's on-chain Vault V4 fee tier (0.10% / 10 bps for .xlm C-Address Smart Accounts & whitelisted bots).
   * @param {string} [targetAddress]
   */
  async getVaultFeeTier(targetAddress = this.agentAddress) {
    const addr = targetAddress || (this.sessionKeypair ? this.sessionKeypair.publicKey() : null);
    let tiers = { humanBps: 25, agentBps: 10, companyBps: 5 };
    const vaultContract = new StellarSdk.Contract(this.contracts.vault);
    const source = new StellarSdk.Account("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", "0");

    try {
      const tiersTx = new StellarSdk.TransactionBuilder(source, {
        fee: "100",
        networkPassphrase: this.networkPassphrase,
      })
        .addOperation(vaultContract.call("get_fee_tiers"))
        .setTimeout(30)
        .build();
      const tiersSim = await this.server.simulateTransaction(tiersTx);
      const tuple = tiersSim?.result?.retval ? StellarSdk.scValToNative(tiersSim.result.retval) : null;
      if (Array.isArray(tuple) && tuple.length === 3) {
        tiers = {
          humanBps: Number(tuple[0]),
          agentBps: Number(tuple[1]),
          companyBps: Number(tuple[2]),
        };
      }
    } catch (_) {}

    let feeBps = addr && addr.startsWith("C") ? tiers.agentBps : tiers.humanBps;
    try {
      if (addr) {
        const tx = new StellarSdk.TransactionBuilder(source, {
          fee: "100",
          networkPassphrase: this.networkPassphrase,
        })
          .addOperation(vaultContract.call("get_user_fee_bps", new StellarSdk.Address(addr).toScVal()))
          .setTimeout(30)
          .build();
        const sim = await this.server.simulateTransaction(tx);
        if (sim?.result?.retval) {
          feeBps = Number(StellarSdk.scValToNative(sim.result.retval));
        }
      }
    } catch (_) {}

    const tier = feeBps <= tiers.companyBps ? "institutional" : feeBps <= tiers.agentBps ? "agent" : "human";
    return {
      address: addr,
      feeBps,
      feePct: feeBps / 100,
      tier,
      tiers,
    };
  }

  /**
   * EIP-4626 Preview: Calculate net XLD shares minted for a Vault V4 deposit by this agent.
   * @param {number} amountUstry - Amount in USTRY float units
   * @param {string} [receiverAddress]
   */
  async previewVaultDeposit(amountUstry, receiverAddress = this.agentAddress) {
    const stroops = parseDecimalToStroops(amountUstry ?? "0", 7);
    if (stroops <= 0n) return { netSharesStroops: 0n, netSharesFloat: 0, feeBps: 10 };
    const addr = receiverAddress || (this.sessionKeypair ? this.sessionKeypair.publicKey() : null);
    const tierInfo = await this.getVaultFeeTier(addr);

    try {
      const vaultContract = new StellarSdk.Contract(this.contracts.vault);
      const source = new StellarSdk.Account("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", "0");
      const op = addr
        ? vaultContract.call(
            "preview_deposit_for",
            new StellarSdk.Address(addr).toScVal(),
            StellarSdk.nativeToScVal(stroops, { type: "i128" })
          )
        : vaultContract.call("preview_deposit", StellarSdk.nativeToScVal(stroops, { type: "i128" }));

      const tx = new StellarSdk.TransactionBuilder(source, {
        fee: "100",
        networkPassphrase: this.networkPassphrase,
      })
        .addOperation(op)
        .setTimeout(30)
        .build();
      const sim = await this.server.simulateTransaction(tx);
      if (sim?.result?.retval) {
        const netSharesStroops = BigInt(StellarSdk.scValToNative(sim.result.retval));
        return {
          netSharesStroops,
          netSharesFloat: Number(netSharesStroops) / 10_000_000,
          feeBps: tierInfo.feeBps,
          tier: tierInfo.tier,
        };
      }
    } catch (_) {}

    const netStroops = (stroops * BigInt(10000 - tierInfo.feeBps)) / 10000n;
    return {
      netSharesStroops: netStroops,
      netSharesFloat: Number(netStroops) / 10_000_000,
      feeBps: tierInfo.feeBps,
      tier: tierInfo.tier,
    };
  }

  /**
   * EIP-4626 Preview: Calculate USTRY returned when redeeming XLD shares (0% exit fee).
   * @param {number|string} sharesXld
   */
  async previewVaultRedeem(sharesXld) {
    const stroops = parseDecimalToStroops(sharesXld ?? "0", 7);
    if (stroops <= 0n) return { assetsStroops: 0n, assetsFloat: 0 };
    try {
      const vaultContract = new StellarSdk.Contract(this.contracts.vault);
      const source = new StellarSdk.Account("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", "0");
      const tx = new StellarSdk.TransactionBuilder(source, {
        fee: "100",
        networkPassphrase: this.networkPassphrase,
      })
        .addOperation(vaultContract.call("preview_redeem", StellarSdk.nativeToScVal(stroops, { type: "i128" })))
        .setTimeout(30)
        .build();
      const sim = await this.server.simulateTransaction(tx);
      if (sim?.result?.retval) {
        const assetsStroops = BigInt(StellarSdk.scValToNative(sim.result.retval));
        return {
          assetsStroops,
          assetsFloat: Number(assetsStroops) / 10_000_000,
        };
      }
    } catch (_) {}
    return { assetsStroops: stroops, assetsFloat: Number(stroops) / 10_000_000 };
  }

  resolveTokenContract(currency = "USDC") {
    const clean = String(currency || "USDC").trim();
    const upper = clean.toUpperCase();
    const map = {
      USDC: this.contracts.usdc,
      XLM: this.contracts.xlm,
      EURC: this.contracts.eurc,
      USDS: this.contracts.usds,
      USDT0: this.contracts.usdt0,
      USTRY: this.contracts.ustry,
      XLD: this.contracts.xld,
      AQUA: this.contracts.aqua,
      SODA: this.contracts.soda,
      PYUSD: this.contracts.pyusd,
      USDE: this.contracts.usde,
      XAUM: this.contracts.xaum,
    };
    if (map[upper]) return map[upper];
    if (StellarSdk.StrKey.isValidContract(clean)) return clean;
    throw new Error(`Unsupported Stellar token symbol or contract ID: '${clean}'`);
  }

  async _executeSmartAccountOps({ ops, memo = "", label = "smart_account_tx", maxResourceFeeStroops = 2_000_000n }) {
    if (!this.agentAddress || !StellarSdk.StrKey.isValidContract(this.agentAddress)) {
      throw new Error("Missing or invalid Smart Account C-address (agentAddress)");
    }
    if (!this.sessionKeypair) {
      throw new Error("Missing ephemeral sessionKeypair required for Protocol 27 session signing");
    }

    const sessionPub = this.sessionKeypair.publicKey();
    const cleanMemo = formatMemoText28(memo);

    for (let attempt = 0; attempt < 2; attempt++) {
      let sourceAccount;
      if (typeof this.server.getAccount === "function") {
        sourceAccount = await this.server.getAccount(sessionPub);
      } else {
        const hAcc = await this.horizon.loadAccount(sessionPub);
        sourceAccount = new StellarSdk.Account(sessionPub, String(hAcc.sequence));
      }
      const rpcSeqBig = BigInt(sourceAccount.sequenceNumber());
      const cachedSeq = this._sessionSeqCache.get(sessionPub) || 0n;
      const effectiveSeq = attempt > 0
        ? (cachedSeq >= rpcSeqBig ? cachedSeq + 1n : rpcSeqBig)
        : (cachedSeq > rpcSeqBig ? cachedSeq : rpcSeqBig);
      this._sessionSeqCache.set(sessionPub, effectiveSeq);
      const txAccount = new StellarSdk.Account(sessionPub, effectiveSeq.toString());

      let builder = new StellarSdk.TransactionBuilder(txAccount, {
        fee: "1000",
        networkPassphrase: this.networkPassphrase,
      });
      for (const op of ops) builder = builder.addOperation(op);
      // Note: Stellar Core CAP-0046 forbids tx-level Memos on Soroban InvokeHostFunctionOp;
      // order correlation uses CAP-0067 MuxedAccount (M...) destinations on SAC transfer().
      const tx = builder.setTimeout(60).build();

      const simRes = await this.server.simulateTransaction(tx);
      if (StellarSdk.rpc.Api.isSimulationRestore(simRes) || simRes?.restorePreamble) {
        throw new Error(`${label} Pass-1 requires archived Soroban state restoration (RESTORE_REQUIRED)`);
      }
      if (!StellarSdk.rpc.Api.isSimulationSuccess(simRes)) {
        throw new Error(`${label} Pass-1 simulation failed: ${JSON.stringify(simRes?.error || simRes)}`);
      }

      if (simRes.result?.auth?.length > 0) {
        const latestLedgerRes = await this.server.getLatestLedger();
        const expirationLedger = (latestLedgerRes?.sequence || 60000000) + 120;

        simRes.result.auth = await Promise.all(
          simRes.result.auth.map(async (entryXdr) => {
            const entry = typeof entryXdr === "string"
              ? StellarSdk.xdr.SorobanAuthorizationEntry.fromXDR(entryXdr, "base64")
              : entryXdr;
            const creds = typeof entry.credentials === "function" ? entry.credentials() : entry.credentials;
            const credType = typeof creds?.switch === "function" ? creds.switch()?.name : creds?.type;
            if (credType === "sorobanCredentialsSourceAccount") return entry;

            // Support all 3 CAP-71 address credential arms
            const addrCreds =
              credType === "sorobanCredentialsAddressWithDelegates"
                ? (creds?.addressWithDelegates?.addressCredentials || creds?.value?.addressCredentials)
                : (typeof creds?.address === "function"
                  ? creds.address()
                  : (typeof creds?.addressV2 === "function"
                    ? creds.addressV2()
                    : (creds?.addressV2 || creds?.address || creds?.value)));
            const scAddr = typeof addrCreds?.address === "function" ? addrCreds.address() : addrCreds?.address;
            let entryAddr = "";
            try {
              if (scAddr) entryAddr = StellarSdk.Address.fromScAddress(scAddr).toString();
            } catch (_) {}
            if (entryAddr && entryAddr !== this.agentAddress) return entry;

            return StellarSdk.authorizeEntry(
              entry,
              async (_preimage, payload) => ({
                signatureScVal: StellarSdk.xdr.ScVal.scvVec([
                  StellarSdk.xdr.ScVal.scvSymbol("Session"),
                  StellarSdk.xdr.ScVal.scvBytes(this.sessionKeypair.sign(Buffer.from(payload))),
                ]),
              }),
              expirationLedger,
              this.networkPassphrase,
              this.agentAddress
            );
          })
        );
      }

      const intermediateTx = StellarSdk.rpc.assembleTransaction(tx, simRes).build();
      const finalSim = await this.server.simulateTransaction(intermediateTx);
      if (StellarSdk.rpc.Api.isSimulationRestore(finalSim) || finalSim?.restorePreamble) {
        throw new Error(`${label} Pass-2 requires archived Soroban state restoration (RESTORE_REQUIRED)`);
      }
      if (!StellarSdk.rpc.Api.isSimulationSuccess(finalSim)) {
        const errText = finalSim?.error || JSON.stringify(finalSim);
        if (attempt === 0 && (errText.includes("txBadSeq") || errText.includes("tx_bad_seq"))) {
          continue;
        }
        throw new Error(`${label} Pass-2 simulation failed: ${errText}`);
      }

      let finalResourceFee = BigInt(finalSim.minResourceFee || "0");
      try {
        if (finalSim.transactionData && typeof finalSim.transactionData.build === "function") {
          const built = finalSim.transactionData.build();
          if (built?.resources) {
            const origInstr = Number(built.resources.instructions || 0);
            const safetyInstr = Math.ceil(origInstr * 1.15);
            const extraCpuFee = BigInt(Math.ceil((Math.max(0, safetyInstr - origInstr) * 25) / 10000)) + 2000n;
            if (safetyInstr > 0 && typeof finalSim.transactionData.setResources === "function") {
              finalSim.transactionData.setResources(
                safetyInstr,
                built.resources.diskReadBytes,
                built.resources.writeBytes
              );
            }
            const origFee = BigInt(built.resourceFee?.toString?.() || finalSim.minResourceFee || "0");
            if (origFee > 0n) {
              const boostedFee = origFee + extraCpuFee;
              finalResourceFee = boostedFee;
              if (typeof finalSim.transactionData.setResourceFee === "function") {
                finalSim.transactionData.setResourceFee(boostedFee.toString());
              }
              finalSim.minResourceFee = boostedFee.toString();
            }
          }
        }
      } catch (_) {}

      const maxFeeBig = BigInt(maxResourceFeeStroops ?? this.maxResourceFeeStroops ?? 2_000_000n);
      if (finalResourceFee > maxFeeBig) {
        throw new Error(
          `${label} EXCESSIVE_RESOURCE_FEE: resource fee ${finalResourceFee} stroops exceeds cap ${maxFeeBig} stroops`
        );
      }

      const assembled = StellarSdk.rpc.assembleTransaction(intermediateTx, finalSim).build();
      assembled.sign(this.sessionKeypair);

      const sendRes = await this.server.sendTransaction(assembled);
      if (sendRes.status === "ERROR") {
        const errText = JSON.stringify(sendRes.errorResult || sendRes);
        if (attempt === 0 && (errText.includes("txBadSeq") || errText.includes("tx_bad_seq"))) {
          continue;
        }
        throw new Error(`${label} broadcast rejected: ${errText}`);
      }

      this._sessionSeqCache.set(sessionPub, effectiveSeq + 1n);
      const txHash = sendRes.hash;
      let finalTx = null;
      for (let poll = 0; poll < 20; poll++) {
        finalTx = await this.server.getTransaction(txHash);
        if (finalTx && finalTx.status !== "NOT_FOUND") break;
        await new Promise((r) => setTimeout(r, 750));
      }
      if (!finalTx || finalTx.status !== "SUCCESS") {
        throw new Error(`${label} transaction ${txHash} did not succeed (status=${finalTx?.status || "TIMEOUT"})`);
      }
      return { txHash, ledger: finalTx.ledger, status: finalTx.status };
    }
    throw new Error(`${label} failed after sequence retry`);
  }

  /**
   * Execute a direct Protocol 27 AgentSmartAccount SAC transfer using AgentSignature::Session.
   * When `muxedId` is provided for a `G...` recipient, encodes a CAP-0067 `M...` muxed destination.
   */
  async executePayment({ amount, currency = "USDC", depositAddress, sourceChain = "stellar", memo = "", muxedId } = {}) {
    if (sourceChain && !["stellar", "stellar:pubnet", "xlm"].includes(String(sourceChain).toLowerCase())) {
      throw new Error(`Unsupported sourceChain '${sourceChain}' for direct Smart Account execution`);
    }
    if (!depositAddress || (!StellarSdk.StrKey.isValidEd25519PublicKey(depositAddress) && !StellarSdk.StrKey.isValidContract(depositAddress) && !StellarSdk.StrKey.isValidMed25519PublicKey(depositAddress) && !StellarSdk.StrKey.isValidMuxedContract(depositAddress))) {
      throw new Error(`Invalid Stellar depositAddress: '${depositAddress}'`);
    }
    const tokenContract = this.resolveTokenContract(currency);
    const tokenDecimals =
      String(currency || "").trim().toUpperCase() === "XAUM" ||
      (this.contracts.xaum && tokenContract === this.contracts.xaum)
        ? 9
        : 7;
    const amountRaw = parseDecimalToStroops(amount, tokenDecimals);
    if (amountRaw <= 0n) {
      throw new Error("Payment amount must be > 0 stroops");
    }

    let effectiveDest = depositAddress;
    const rawMuxId = muxedId !== undefined && muxedId !== null ? String(muxedId).trim() : "";
    if (rawMuxId) {
      if (!/^\d+$/.test(rawMuxId) || BigInt(rawMuxId) > 18446744073709551615n) {
        throw new Error(`Invalid uint64 muxedId '${rawMuxId}'`);
      }
      if (StellarSdk.StrKey.isValidEd25519PublicKey(depositAddress)) {
        effectiveDest = new StellarSdk.MuxedAccount(new StellarSdk.Account(depositAddress, "0"), rawMuxId).accountId();
      } else if (StellarSdk.StrKey.isValidContract(depositAddress)) {
        const rawContract = StellarSdk.StrKey.decodeContract(depositAddress);
        const wBuf = new Uint8Array(40);
        wBuf.set(rawContract, 0);
        new DataView(wBuf.buffer).setBigUint64(32, BigInt(rawMuxId), false);
        effectiveDest = StellarSdk.StrKey.encodeMuxedContract(wBuf);
      }
    }

    const res = await this._executeSmartAccountOps({
      label: "agent_sdk_execute_payment",
      memo,
      ops: [
        new StellarSdk.Contract(tokenContract).call(
          "transfer",
          new StellarSdk.Address(this.agentAddress).toScVal(),
          new StellarSdk.Address(effectiveDest).toScVal(),
          StellarSdk.nativeToScVal(amountRaw, { type: "i128" })
        ),
      ],
    });

    return {
      status: res.status,
      txHash: res.txHash,
      ledger: res.ledger,
      amount: formatStroopsToDecimal(amountRaw, 7),
      currency: String(currency || "USDC").toUpperCase(),
      payer: this.agentAddress,
      recipient: depositAddress,
      muxedDestination: effectiveDest !== depositAddress ? effectiveDest : null,
      memo: formatMemoText28(memo) || null,
      sourceChain: "stellar",
      timestamp: Date.now(),
    };
  }

  /**
   * Two-Bucket Working Float Replenishment: atomically redeem XLD -> USTRY -> USDC
   * self-directed back into `this.agentAddress` via DepositRouter::withdraw_and_swap.
   */
  async replenishWorkingFloat({
    usdcTargetAmount,
    xldShares,
    recipient,
    slippageBps = 100,
    minBatchUsd = 25,
    forceCooldownOverride = false,
    findSwapPathImpl = this.findSwapPathImpl,
  } = {}) {
    if (!this.agentAddress || !StellarSdk.StrKey.isValidContract(this.agentAddress)) {
      throw new Error("Missing or invalid Smart Account C-address for replenishWorkingFloat");
    }
    if (recipient && recipient !== this.agentAddress) {
      throw new Error("SECURITY HALT: replenishWorkingFloat recipient is strictly hardcoded to this.agentAddress");
    }

    const cappedSlippageBps = Math.min(Math.max(Math.round(Number(slippageBps ?? 100)), 1), 150);
    const minBatchRaw = parseDecimalToStroops(String(Math.max(Number(minBatchUsd ?? 25), 25)), 7);

    const nowMs = Date.now();
    if (this._lastReplenishAt > 0 && nowMs - this._lastReplenishAt < REPLENISH_COOLDOWN_MS && !forceCooldownOverride) {
      throw new Error("CFO cooldown active (10-minute minimum between working-float replenishments)");
    }

    let vaultRateRaw = 10_000_000n;
    try {
      const dummy = new StellarSdk.Account("GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", "0");
      const rateTx = new StellarSdk.TransactionBuilder(dummy, { fee: "100", networkPassphrase: this.networkPassphrase })
        .addOperation(new StellarSdk.Contract(this.contracts.vault).call("vault_rate"))
        .setTimeout(30)
        .build();
      const rateSim = await this.server.simulateTransaction(rateTx);
      if (rateSim?.result?.retval !== undefined) {
        const candidateRate = BigInt(StellarSdk.scValToNative(rateSim.result.retval));
        if (candidateRate >= 10_000_000n && candidateRate <= 20_000_000n) {
          vaultRateRaw = candidateRate;
        }
      }
    } catch (_) {}

    const ignoreTokens = Array.from(new Set([...BANNED_SWAP_TOKENS, ...BLACKLISTED_POOLS]));
    const isFlagTrue = (val) => val === true || val === "true" || val === 1;
    const hasBlockedFlags = (obj) =>
      Boolean(
        obj &&
          typeof obj === "object" &&
          (isFlagTrue(obj.swap_killed ?? obj.swapKilled) ||
            isFlagTrue(obj.is_hidden ?? obj.isHidden) ||
            isFlagTrue(obj.emergency_mode ?? obj.emergencyMode))
      );
    const collectRoutePools = (routeObj) => {
      const out = new Set();
      const collectArr = (arr) => {
        if (!Array.isArray(arr)) return;
        for (const item of arr) {
          if (!item) continue;
          if (typeof item === "string") {
            const clean = item.trim();
            if (clean) out.add(clean);
          } else if (typeof item === "object") {
            for (const key of ["address", "pool_address", "poolId", "id", "index", "pool_hash", "poolHash", "hash"]) {
              const val = String(item[key] || "").trim();
              if (val) out.add(val);
            }
          }
        }
      };
      collectArr(routeObj?.pools);
      collectArr(routeObj?.pool_hashes);
      if (Array.isArray(routeObj?.stages)) {
        for (const stage of routeObj.stages) {
          const parts = Array.isArray(stage) ? stage : [stage];
          for (const part of parts) {
            if (!part || typeof part !== "object") continue;
            collectArr(part.pools);
            collectArr(part.pool_hashes);
            collectArr(part.pool_addresses);
          }
        }
      }
      return Array.from(out);
    };

    const fetchAndValidateUstryToUsdcRoute = async (amountUstryRaw) => {
      const amountBig = BigInt(amountUstryRaw);
      let data;
      if (typeof findSwapPathImpl === "function") {
        data = await findSwapPathImpl(this.contracts.ustry, this.contracts.usdc, amountBig);
      } else {
        const pathRes = await fetch("https://amm-api.aqua.network/api/external/v2/find-path/", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            token_in_address: this.contracts.ustry,
            token_out_address: this.contracts.usdc,
            amount: amountBig.toString(),
            ignore_tokens: ignoreTokens,
          }),
          redirect: "error",
        });
        if (!pathRes.ok) {
          throw new Error(`Aquarius pathfinder HTTP ${pathRes.status}`);
        }
        data = await pathRes.json();
      }

      if (!data?.success || !data?.swap_chain_xdr) {
        throw new Error("Aquarius pathfinder found no USTRY -> USDC liquidity route");
      }
      if (hasBlockedFlags(data) || (Array.isArray(data.pools) && data.pools.some((p) => hasBlockedFlags(p)))) {
        throw new Error("SECURITY HALT: Rejected replenish route referencing paused/killed/hidden Aquarius pool");
      }
      if (Array.isArray(data.stages)) {
        for (const stage of data.stages) {
          const parts = Array.isArray(stage) ? stage : [stage];
          for (const part of parts) {
            if (hasBlockedFlags(part) || (Array.isArray(part?.pools) && part.pools.some((p) => hasBlockedFlags(p)))) {
              throw new Error("SECURITY HALT: Rejected replenish stage referencing paused/killed/hidden Aquarius pool");
            }
          }
        }
      }

      const routeTokens = Array.isArray(data.tokens_addresses)
        ? data.tokens_addresses.map((t) => String(t || "").trim())
        : [];
      if (
        routeTokens.length < 2 ||
        routeTokens[0] !== this.contracts.ustry ||
        routeTokens[routeTokens.length - 1] !== this.contracts.usdc
      ) {
        throw new Error("SECURITY HALT: Rejected replenish route with invalid USTRY -> USDC endpoints");
      }
      for (const t of routeTokens) {
        if (BANNED_SWAP_TOKENS.has(t) || BLACKLISTED_POOLS.has(t)) {
          throw new Error(`SECURITY HALT: Rejected replenish route with banned asset/pool ${t}`);
        }
      }
      for (const poolId of collectRoutePools(data)) {
        if (BANNED_SWAP_TOKENS.has(poolId) || BLACKLISTED_POOLS.has(poolId)) {
          throw new Error(`SECURITY HALT: Rejected replenish route with blacklisted pool ${poolId}`);
        }
      }
      return data;
    };

    let xldSharesRaw;
    let expectedUstryRaw;
    if (xldShares !== undefined && xldShares !== null && String(xldShares).trim() !== "") {
      xldSharesRaw = parseDecimalToStroops(xldShares, 7);
      expectedUstryRaw = (xldSharesRaw * vaultRateRaw) / 10_000_000n;
    } else {
      const targetUsdcRaw = parseDecimalToStroops(usdcTargetAmount ?? "25", 7);
      const probeUstryRaw = 1_000_000_000n; // 100.0000000 USTRY probe
      const probeData = await fetchAndValidateUstryToUsdcRoute(probeUstryRaw);
      const probeUsdcRaw = BigInt(String(probeData.amount || "0"));
      if (probeUsdcRaw <= 0n || probeUsdcRaw < probeUstryRaw || probeUsdcRaw * 100n > probeUstryRaw * 125n) {
        throw new Error(
          `SECURITY HALT: USTRY -> USDC probe quote (${formatStroopsToDecimal(probeUsdcRaw, 7)} vs ${formatStroopsToDecimal(probeUstryRaw, 7)}) outside $1.00-$1.25 sanity collar`
        );
      }
      const denom = 10000n * probeUsdcRaw;
      const neededUstryRaw = (targetUsdcRaw * 10050n * probeUstryRaw + denom - 1n) / denom;
      xldSharesRaw = (neededUstryRaw * 10_000_000n + vaultRateRaw - 1n) / vaultRateRaw;
      expectedUstryRaw = (xldSharesRaw * vaultRateRaw) / 10_000_000n;
    }

    if (xldSharesRaw <= 0n || expectedUstryRaw <= 0n) {
      throw new Error("Calculated replenish shares/USTRY amount must be > 0");
    }

    const routeData = await fetchAndValidateUstryToUsdcRoute(expectedUstryRaw);

    const expectedUsdcRaw = BigInt(String(routeData.amount || "0"));
    if (expectedUsdcRaw < minBatchRaw) {
      throw new Error(
        `CFO min-batch rejected: expected ${formatStroopsToDecimal(expectedUsdcRaw, 7)} USDC is below $${formatStroopsToDecimal(minBatchRaw, 7)} minimum`
      );
    }
    if (expectedUsdcRaw < expectedUstryRaw || expectedUsdcRaw * 100n > expectedUstryRaw * 125n) {
      throw new Error(
        `SECURITY HALT: USTRY -> USDC quote (${formatStroopsToDecimal(expectedUsdcRaw, 7)} vs ${formatStroopsToDecimal(expectedUstryRaw, 7)}) outside $1.00-$1.25 sanity collar`
      );
    }

    const minOutRaw = (expectedUsdcRaw * BigInt(10000 - cappedSlippageBps)) / 10000n;
    if (minOutRaw <= 0n) {
      throw new Error("SECURITY HALT: min_token_out must be > 0");
    }

    await this.assertGasReserve(0.05);
    const swapChainScVal = StellarSdk.xdr.ScVal.fromXDR(routeData.swap_chain_xdr, "base64");
    const execRes = await this._executeSmartAccountOps({
      label: "replenish_working_float",
      memo: "float-refill",
      ops: [
        new StellarSdk.Contract(this.contracts.depositRouter).call(
          "withdraw_and_swap",
          new StellarSdk.Address(this.agentAddress).toScVal(),
          new StellarSdk.Address(this.agentAddress).toScVal(),
          new StellarSdk.Address(this.contracts.xld).toScVal(),
          StellarSdk.nativeToScVal(xldSharesRaw, { type: "i128" }),
          swapChainScVal,
          StellarSdk.nativeToScVal(minOutRaw, { type: "i128" })
        ),
      ],
    });

    this._lastReplenishAt = Date.now();
    return {
      status: execRes.status,
      txHash: execRes.txHash,
      ledger: execRes.ledger,
      recipient: this.agentAddress,
      xldSharesRedeemed: formatStroopsToDecimal(xldSharesRaw, 7),
      expectedUsdc: formatStroopsToDecimal(expectedUsdcRaw, 7),
      minUsdcOut: formatStroopsToDecimal(minOutRaw, 7),
      slippageBps: cappedSlippageBps,
    };
  }
}

function validateOriginBoundClaimUrl(candidate, validOrigins) {
  if (typeof candidate !== "string") return null;
  const trimmed = candidate.trim();
  if (!trimmed || trimmed.length > 2048 || /[\u0000-\u0020\u007f]/.test(trimmed)) {
    return null;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password) return null;
  if (parsed.protocol !== "https:") return null;
  if (parsed.port && parsed.port !== "443") return null;
  if (!validOrigins.has(parsed.origin)) return null;
  return parsed.toString();
}

function extractOriginBoundReceiptUrl(
  payloadOrText,
  expectedOrigin,
  fieldName,
  { allowedOrigins = [], paymentResponseHeader = null } = {}
) {
  let validOrigins;
  try {
    validOrigins = new Set([new URL(String(expectedOrigin || "")).origin]);
  } catch {
    return null;
  }
  if (Array.isArray(allowedOrigins)) {
    for (const orig of allowedOrigins) {
      try {
        validOrigins.add(new URL(String(orig)).origin);
      } catch {}
    }
  }

  let payload = null;
  if (payloadOrText && typeof payloadOrText === "object") {
    payload = payloadOrText;
  } else if (typeof payloadOrText === "string" && payloadOrText.trim().startsWith("{")) {
    try {
      payload = JSON.parse(payloadOrText);
    } catch {
      payload = null;
    }
  }

  const candidates = [];
  if (payload && typeof payload === "object") {
    if (typeof payload[fieldName] === "string") candidates.push(payload[fieldName]);
    if (typeof payload.order?.[fieldName] === "string") candidates.push(payload.order[fieldName]);
    if (typeof payload.receipt?.[fieldName] === "string") candidates.push(payload.receipt[fieldName]);
    if (typeof payload.data?.[fieldName] === "string") candidates.push(payload.data[fieldName]);
  }

  if (typeof paymentResponseHeader === "string" && paymentResponseHeader.trim()) {
    const hdrRaw = paymentResponseHeader.trim();
    for (const enc of ["base64url", "base64"]) {
      try {
        const hdrObj = JSON.parse(Buffer.from(hdrRaw, enc).toString("utf8"));
        if (typeof hdrObj?.[fieldName] === "string") {
          candidates.push(hdrObj[fieldName]);
        }
        break;
      } catch {}
    }
  }

  for (const cand of candidates) {
    const validated = validateOriginBoundClaimUrl(cand, validOrigins);
    if (validated) return validated;
  }
  return null;
}

/**
 * Extract and validate a Zero-PII post-payment `fulfillmentClaimUrl` from an x402 HTTP 200 receipt,
 * enforcing strict HTTPS, port 443, and same-origin / anchored-origin binding.
 */
export function extractFulfillmentClaimUrl(payloadOrText, expectedOrigin, opts = {}) {
  return extractOriginBoundReceiptUrl(payloadOrText, expectedOrigin, "fulfillmentClaimUrl", opts);
}

/**
 * Extract and validate a read-only Zero-PII `orderStatusUrl` from an x402 HTTP 200 receipt,
 * enforcing strict HTTPS, port 443, and same-origin / anchored-origin binding.
 */
export function extractOrderStatusUrl(payloadOrText, expectedOrigin, opts = {}) {
  return extractOriginBoundReceiptUrl(payloadOrText, expectedOrigin, "orderStatusUrl", opts);
}

export { createXLMDomainsTools } from './langchain.js';
export { stellarDomainsPlugin } from './eliza.js';
