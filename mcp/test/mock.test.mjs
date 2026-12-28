// Runs the built server over stdio against a mock node + walletd and checks
// (1) every tool answers, (2) the allowlist blocks state-changing methods,
// (3) amounts are converted with 2 decimals.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const seen = [];
function mock() {
  return createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    const j = body ? JSON.parse(body) : {};
    seen.push(req.url === "/json_rpc" ? j.method : req.url);
    const r = (result) => res.end(JSON.stringify(req.url === "/json_rpc" ? { jsonrpc: "2.0", id: j.id, result } : result));
    if (req.url === "/getinfo") return r({ status: "OK", height: 200, difficulty: 9000, next_reward: 12345, min_fee: 1, already_generated_coins: 1000000, last_known_block_index: 200, version: "test" });
    switch (j.method) {
      case "getblockcount": return r({ count: 200, status: "OK" });
      case "getblockheaderbyheight": return r({ block_header: { height: 5, hash: "a".repeat(64), timestamp: 1700000000, depth: 195, difficulty: 7, reward: 250, major_version: 1, minor_version: 0 }, status: "OK" });
      case "getblockslist": return r({ blocks: [{ height: 199, hash: "b".repeat(64), timestamp: 1700000090, transactions_count: 1, cumulative_size: 100, difficulty: 9 }], status: "OK" });
      case "getstatsinrange": return r({ stats: [{ height: 0, timestamp: 5, difficulty: 1, reward: 1 }, { height: 198, timestamp: 1000, difficulty: 90, reward: 100 }, { height: 199, timestamp: 1090, difficulty: 270, reward: 100 }], status: "OK" });
      case "getStatus": return r({ blockCount: 200, knownBlockCount: 200, localDaemonBlockCount: 200, peerCount: 2, minimalFee: 1, version: "w" });
      case "getBalance": return r({ availableBalance: 150075, lockedAmount: 5, scannedHeight: 199, pqEnabled: true });
      case "getAddress": return r({ address: "tdisc1xyz", enabled: true });
      case "getAccountStatus": return r({ registered: true, accountNumber: "101-1-AB-C" });
      default: return res.end(JSON.stringify({ jsonrpc: "2.0", id: j.id, error: { code: -32601, message: "Method not found" } }));
    }
  });
}

test("tools over stdio against a mock node and walletd", async () => {
  const srv = mock();
  await new Promise((ok) => srv.listen(0, "127.0.0.1", ok));
  const url = `http://127.0.0.1:${srv.address().port}`;
  const client = new Client({ name: "test", version: "0" });
  await client.connect(new StdioClientTransport({
    command: process.execPath, args: ["dist/index.js"],
    env: { ...process.env, XDS_NETWORK: "testnet", XDS_NODE_URL: url, XDS_WALLETD_URL: url },
  }));
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name).sort();
  assert.equal(names.length, 22);
  for (const t of tools) assert.equal(t.annotations?.readOnlyHint, true, t.name);
  for (const n of names) assert.ok(!/send|transfer|sign|key|seed|export|mining|stop/.test(n), n);

  const status = await client.callTool({ name: "xds_network_status", arguments: {} });
  assert.match(status.content[0].text, /"next_reward_xds": "123.45"/);
  assert.match(status.content[0].text, /"est_hashrate_hs": 100/);

  const bal = await client.callTool({ name: "xds_wallet_balance", arguments: {} });
  assert.match(bal.content[0].text, /Available 1500.75 XDS/);

  const blk = await client.callTool({ name: "xds_get_block", arguments: { height: 5 } });
  assert.match(blk.content[0].text, /"reward_xds": "2.50"/);

  const stats = await client.callTool({ name: "xds_chain_stats", arguments: { blocks: 3 } });
  assert.match(stats.content[0].text, /"mean_block_seconds": 90/);

  const bad = await client.callTool({ name: "xds_get_block", arguments: {} });
  assert.equal(bad.isError, true);

  await client.close();
  srv.close();
  const forbidden = ["sendTransaction", "getSpendKeys", "getMnemonicSeed", "/start_mining", "/stop_daemon", "/sendrawtransaction", "resync_to_majority"];
  for (const f of forbidden) assert.ok(!seen.includes(f), `${f} was called`);
});

test("allowlist refuses state-changing RPC even if a tool asked for it", async () => {
  const { NodeClient, WalletClient } = await import("../dist/rpc.js");
  const n = new NodeClient({ url: "http://127.0.0.1:1" }, 1000);
  const w = new WalletClient({ url: "http://127.0.0.1:1" }, 1000);
  for (const m of ["resync_to_majority", "submitblock", "getblocktemplate"]) assert.throws(() => n.call(m), /not allowed/);
  for (const p of ["/start_mining", "/stop_daemon", "/sendrawtransaction"]) await assert.rejects(() => n.get(p), /not allowed/);
  for (const m of ["sendTransaction", "prepareTransaction", "getSpendKeys", "getMnemonicSeed", "getViewKey", "getTrackingKey", "export", "reset", "signMessage", "createDepositAddress", "registerAccount"]) assert.throws(() => w.call(m), /not allowed/);
});

test("HTTP mode refuses a public bind without a token, and wallet tools on a public bind", async () => {
  const { loadConfig } = await import("../dist/config.js");
  process.env.XDS_MCP_HTTP_HOST = "0.0.0.0";
  assert.throws(() => loadConfig(["--http"]), /without XDS_MCP_HTTP_TOKEN/);
  process.env.XDS_MCP_HTTP_TOKEN = "t";
  process.env.XDS_WALLETD_URL = "default";
  assert.throws(() => loadConfig(["--http"]), /wallet tools/);
  delete process.env.XDS_WALLETD_URL;
  assert.equal(loadConfig(["--http"]).http.host, "0.0.0.0");
  delete process.env.XDS_MCP_HTTP_HOST; delete process.env.XDS_MCP_HTTP_TOKEN;
});
