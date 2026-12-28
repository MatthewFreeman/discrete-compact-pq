// Manual smoke test against a real node (and optionally walletd):
//   XDS_NETWORK=testnet XDS_NODE_URL=... [XDS_WALLETD_URL=... XDS_WALLETD_USER=... XDS_WALLETD_PASSWORD=...] node test/live.mjs
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const client = new Client({ name: "live", version: "0" });
await client.connect(new StdioClientTransport({ command: process.execPath, args: ["dist/index.js"], env: process.env, stderr: "inherit" }));
const call = async (name, args = {}) => {
  const r = await client.callTool({ name, arguments: args });
  const text = r.content[0].text;
  console.log(`\n### ${name} ${JSON.stringify(args)}${r.isError ? "  [ERROR]" : ""}\n${text.length > 1500 ? text.slice(0, 1500) + "\n…" : text}`);
  return { r, data: (() => { try { return JSON.parse(text.slice(text.indexOf("{"))); } catch { return null; } })() };
};
const { tools } = await client.listTools();
console.log("tools:", tools.map((t) => t.name).join(", "));
const st = (await call("xds_network_status")).data;
const top = st.height - 1;
await call("xds_list_blocks", { count: 5 });
const blk = (await call("xds_get_block", { height: top, include_transactions: true })).data;
await call("xds_get_block", { hash: blk.hash });
const tx = blk.transactions?.[0]?.hash;
if (tx) { await call("xds_get_transaction", { hash: tx }); await call("xds_search", { query: tx }); }
await call("xds_search", { query: String(top) });
await call("xds_mempool");
await call("xds_chain_stats", { blocks: 20 });
await call("xds_validate_address", { address: "not-an-address" });
for (const extra of (process.env.LIVE_ADDRESSES ?? "").split(",").filter(Boolean)) await call("xds_validate_address", { address: extra });
for (const acct of (process.env.LIVE_ACCOUNTS ?? "").split(",").filter(Boolean)) await call("xds_resolve_account_number", { account_number: acct });
await call("xds_resolve_account_number", { account_number: "5-0-AAAA-B" });
if (tools.some((t) => t.name === "xds_wallet_status")) {
  await call("xds_wallet_status");
  const b = (await call("xds_wallet_balance")).data;
  if (b?.address) await call("xds_validate_address", { address: b.address });
  const h = (await call("xds_wallet_transactions", { last_blocks: 50 })).data;
  const wtx = h?.transactions?.[0]?.hash;
  if (wtx) await call("xds_wallet_transaction", { hash: wtx });
  await call("xds_wallet_deposits", { limit: 5 });
}
await client.close();
