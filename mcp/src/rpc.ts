import type { Endpoint } from "./config.js";

export class RpcError extends Error {
  constructor(message: string, public readonly code?: number) {
    super(message);
  }
}

function authHeader(ep: Endpoint): Record<string, string> {
  if (!ep.user && !ep.password) return {};
  const b = Buffer.from(`${ep.user ?? ""}:${ep.password ?? ""}`).toString("base64");
  return { Authorization: `Basic ${b}` };
}

async function post(ep: Endpoint, path: string, body: unknown, timeoutMs: number): Promise<unknown> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(ep.url + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...authHeader(ep) },
      body: JSON.stringify(body),
      signal: ctrl.signal,
    });
    const text = await res.text();
    if (res.status === 401) throw new RpcError("Authentication failed (check *_USER / *_PASSWORD)");
    if (!res.ok) throw new RpcError(`HTTP ${res.status} from ${path}: ${text.slice(0, 200)}`);
    try {
      return JSON.parse(text);
    } catch {
      throw new RpcError(`Non-JSON reply from ${path}: ${text.slice(0, 200)}`);
    }
  } catch (e) {
    if (e instanceof RpcError) throw e;
    if ((e as Error).name === "AbortError") throw new RpcError(`Timed out after ${timeoutMs} ms calling ${ep.url}${path}`);
    throw new RpcError(`Cannot reach ${ep.url}: ${(e as Error).message}`);
  }
}

let nextId = 1;

async function jsonRpc(ep: Endpoint, method: string, params: unknown, timeoutMs: number): Promise<any> {
  const reply = (await post(ep, "/json_rpc", { jsonrpc: "2.0", id: nextId++, method, params }, timeoutMs)) as any;
  if (reply?.error) throw new RpcError(reply.error.message ?? JSON.stringify(reply.error), reply.error.code);
  return reply?.result;
}

/**
 * Daemon (discreted) client. Only methods that read chain state are reachable;
 * the allowlist is enforced here, below the tool layer, so a bug in a tool
 * cannot reach start_mining, stop_daemon, sendrawtransaction, resync_to_majority, etc.
 */
export const NODE_JSON_RPC_ALLOW = new Set([
  "getblockcount", "getblockhash", "getblockheaderbyhash", "getblockheaderbyheight",
  "getlastblockheader", "getblockbyheight", "getblockbyhash", "getblockslist",
  "gettransaction", "gettransactionspool", "getstatsinrange", "search",
  "validateaddress", "verifymessage", "checktransactionproof",
  "getaccountnumber", "resolveaccountnumber", "getcurrencyid",
]);
export const NODE_HTTP_ALLOW = new Set(["/getinfo", "/getheight"]);

export class NodeClient {
  constructor(private ep: Endpoint, private timeoutMs: number) {}
  call(method: string, params: unknown = {}): Promise<any> {
    if (!NODE_JSON_RPC_ALLOW.has(method)) throw new RpcError(`Node method '${method}' is not allowed by this read-only server`);
    return jsonRpc(this.ep, method, params, this.timeoutMs);
  }
  async get(path: string): Promise<any> {
    if (!NODE_HTTP_ALLOW.has(path)) throw new RpcError(`Node path '${path}' is not allowed by this read-only server`);
    const r = (await post(this.ep, path, {}, this.timeoutMs)) as any;
    if (r && typeof r.status === "string" && r.status !== "OK") throw new RpcError(`${path}: ${r.status}`);
    return r;
  }
}

/**
 * walletd client. Read-only allowlist. Deliberately absent: sendTransaction,
 * prepareTransaction, consolidateOutputs, getSpendKeys, getMnemonicSeed,
 * getViewKey, getTrackingKey, export, reset, rescan, save, createAddress,
 * deleteAddress, createDepositAddress, registerAccount*, signMessage,
 * import/deletePaymentProof, enableLegacyDepositRescan.
 */
export const WALLET_ALLOW = new Set([
  "getStatus", "getAddress", "getAddresses", "getAddressesCount", "getBalance", "getBalances",
  "getAccountStatus", "getTransactions", "getTransaction", "getTransactionHashes",
  "getUnconfirmedTransactionHashes", "getDepositScheme", "listDepositAddressesPage",
  "validateAddress", "verifyMessage",
]);

export class WalletClient {
  constructor(private ep: Endpoint, private timeoutMs: number) {}
  call(method: string, params: unknown = {}): Promise<any> {
    if (!WALLET_ALLOW.has(method)) throw new RpcError(`walletd method '${method}' is not allowed by this read-only server`);
    return jsonRpc(this.ep, method, params, this.timeoutMs);
  }
}
