import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import type { Endpoint, Permission } from "./config.js";

export class RpcError extends Error {
  /** notSent: the request certainly never reached the server, so nothing can have happened. */
  constructor(message: string, public readonly code?: number, public readonly notSent = false) {
    super(message);
  }
}

function authHeader(ep: Endpoint): Record<string, string> {
  if (!ep.user && !ep.password) return {};
  const b = Buffer.from(`${ep.user ?? ""}:${ep.password ?? ""}`).toString("base64");
  return { Authorization: `Basic ${b}` };
}

const NOT_SENT = new Set(["ECONNREFUSED", "ENOTFOUND", "EHOSTUNREACH", "ENETUNREACH"]);

// node:http rather than fetch: fetch gives up after 5 minutes without response headers
// whatever timeout is asked for, and walletd can grind a registration for longer.
function post(ep: Endpoint, path: string, body: unknown, timeoutMs: number): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const url = new URL(ep.url + path);
    const data = Buffer.from(JSON.stringify(body));
    const req = (url.protocol === "https:" ? httpsRequest : httpRequest)(
      url,
      { method: "POST", agent: false, headers: { "Content-Type": "application/json", "Content-Length": data.length, ...authHeader(ep) } },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("error", failed);
        res.on("aborted", () => failed(new Error("connection closed early")));
        res.on("end", () => {
          clearTimeout(t);
          const text = Buffer.concat(chunks).toString("utf8");
          const status = res.statusCode ?? 0;
          if (status === 401) return reject(new RpcError("Authentication failed (check *_USER / *_PASSWORD)", undefined, true));
          if (status < 200 || status > 299) return reject(new RpcError(`HTTP ${status} from ${path}: ${text.slice(0, 200)}`));
          try {
            resolve(JSON.parse(text));
          } catch {
            reject(new RpcError(`Non-JSON reply from ${path}: ${text.slice(0, 200)}`));
          }
        });
      },
    );
    const t = setTimeout(() => {
      reject(new RpcError(`Timed out after ${timeoutMs} ms calling ${ep.url}${path}`));
      req.destroy();
    }, timeoutMs);
    function failed(e: Error) {
      clearTimeout(t);
      const code = (e as NodeJS.ErrnoException).code;
      reject(new RpcError(`Cannot reach ${ep.url}: ${code ?? e.message}`, undefined, code !== undefined && NOT_SENT.has(code)));
    }
    req.on("error", failed);
    req.end(data);
  });
}

let nextId = 1;

async function jsonRpc(ep: Endpoint, method: string, params: unknown, timeoutMs: number): Promise<any> {
  const reply = (await post(ep, "/json_rpc", { jsonrpc: "2.0", id: nextId++, method, params }, timeoutMs)) as any;
  if (reply?.error) throw new RpcError(reply.error.message ?? JSON.stringify(reply.error), reply.error.code);
  return reply?.result;
}

const NO_PERMISSIONS: ReadonlySet<Permission> = new Set();

/**
 * Daemon (discreted) client. Only methods that read chain state are reachable, plus
 * sendrawtransaction with the "broadcast" permission. Enforced here, below the tool
 * layer, so a bug in a tool cannot reach anything else. Never reachable, with any
 * permission: start_mining (takes key material), stop_mining, stop_daemon, resync_to_majority.
 */
export const NODE_JSON_RPC_ALLOW = new Set([
  "getblockcount", "getblockhash", "getblockheaderbyhash", "getblockheaderbyheight",
  "getlastblockheader", "getblockbyheight", "getblockbyhash", "getblockslist",
  "gettransaction", "gettransactionspool", "getstatsinrange", "search",
  "validateaddress", "verifymessage", "checktransactionproof",
  "getaccountnumber", "resolveaccountnumber", "getcurrencyid",
  "getaltblockslist", "gettransactionhashesbypaymentid", "getblockshashesbytimestamps",
]);
export const NODE_HTTP_ALLOW = new Set(["/getinfo", "/getheight", "/getconnections", "/getpeers"]);
export const NODE_HTTP_GATED: Readonly<Record<string, Permission>> = { "/sendrawtransaction": "broadcast" };

export class NodeClient {
  constructor(private ep: Endpoint, private timeoutMs: number, private perms: ReadonlySet<Permission> = NO_PERMISSIONS) {}
  call(method: string, params: unknown = {}): Promise<any> {
    if (!NODE_JSON_RPC_ALLOW.has(method)) throw new RpcError(`Node method '${method}' is not allowed by this server`);
    return jsonRpc(this.ep, method, params, this.timeoutMs);
  }
  async get(path: string, body: unknown = {}): Promise<any> {
    const gate = Object.hasOwn(NODE_HTTP_GATED, path) ? NODE_HTTP_GATED[path] : undefined;
    if (!NODE_HTTP_ALLOW.has(path) && !(gate && this.perms.has(gate))) throw new RpcError(`Node path '${path}' is not allowed by this server`);
    const r = (await post(this.ep, path, body, this.timeoutMs)) as any;
    if (r && typeof r.status === "string" && r.status !== "OK") throw new RpcError(`${path}: ${r.status}`);
    return r;
  }
}

/**
 * walletd client. Reads are always allowed; each state-changing method needs its
 * permission. Never reachable, with any permission: getSpendKeys, getMnemonicSeed,
 * getViewKey, getTrackingKey, export, reset, createAddress, deleteAddress,
 * import/export/deletePaymentProof, registerAccountPaid, enableLegacyDepositRescan.
 */
export const WALLET_ALLOW = new Set([
  "getStatus", "getAddress", "getAddresses", "getAddressesCount", "getBalance", "getBalances",
  "getAccountStatus", "getTransactions", "getTransaction", "getTransactionHashes",
  "getUnconfirmedTransactionHashes", "getDepositScheme", "listDepositAddresses", "listDepositAddressesPage",
  "validateAddress", "verifyMessage", "hasAddress", "getPaymentProofs",
]);
export const WALLET_GATED: Readonly<Record<string, Permission>> = {
  createDepositAddress: "manage",
  registerAccount: "manage",
  save: "manage",
  rescan: "manage",
  signMessage: "sign",
  prepareTransaction: "send",
  sendTransaction: "send",
  consolidateOutputs: "send",
};
// These build, prove or grind before they answer. Giving up early would leave the outcome unknown.
const SLOW_MS: Readonly<Record<string, number>> = {
  prepareTransaction: 120_000, sendTransaction: 120_000, consolidateOutputs: 120_000,
  registerAccount: 6 * 3600_000, save: 120_000, rescan: 120_000,
};

export class WalletClient {
  constructor(private ep: Endpoint, private timeoutMs: number, private perms: ReadonlySet<Permission> = NO_PERMISSIONS) {}
  call(method: string, params: unknown = {}): Promise<any> {
    const gate = Object.hasOwn(WALLET_GATED, method) ? WALLET_GATED[method] : undefined;
    if (!WALLET_ALLOW.has(method) && !(gate && this.perms.has(gate))) {
      throw new RpcError(`walletd method '${method}' is not allowed by this server`);
    }
    const timeout = Math.max(this.timeoutMs, Object.hasOwn(SLOW_MS, method) ? SLOW_MS[method] : 0);
    return jsonRpc(this.ep, method, params, timeout);
  }
}
