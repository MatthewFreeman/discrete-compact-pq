// End-to-end check of the state-changing tools on a PRIVATE testnet chain with two
// walletds: one funded (XDS_WALLETD_URL), one receiving (SHOP_WALLETD_URL).
// It spends testnet coins and approves its own confirmations. Refuses mainnet.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";

if (process.env.XDS_NETWORK !== "testnet") throw new Error("testnet only");

async function open(name, url) {
  const c = new Client({ name, version: "0" }, { capabilities: { elicitation: {} } });
  c.setRequestHandler(ElicitRequestSchema, async (q) => {
    console.log(`[${name}] asked: ${q.params.message.replace(/\n+/g, " | ").replace(/(tdisc1\w{12})\w+/g, "$1…")}`);
    return { action: "accept", content: { approve: true } };
  });
  await c.connect(new StdioClientTransport({
    command: process.execPath, args: ["dist/index.js"], stderr: "ignore",
    env: {
      ...process.env, XDS_WALLETD_URL: url, XDS_MCP_PERMISSIONS: "manage,sign,send,broadcast",
      XDS_SEND_MAX_PER_PAYMENT: "50", XDS_SEND_MAX_PER_DAY: "100", XDS_MCP_STATE_DIR: mkdtempSync(join(tmpdir(), "xds-live-")),
    },
  }));
  return async (tool, args = {}, mayFail = false) => {
    const r = await c.callTool({ name: tool, arguments: args }, undefined, { timeout: 600_000 });
    const text = r.content[0].text;
    console.log(`[${name}] ${tool}: ${r.isError ? "ERROR " : ""}${text.split("\n")[0].replace(/(tdisc1\w{12})\w+/g, "$1…").slice(0, 220)}`);
    if (r.isError && !mayFail) throw new Error(text);
    return r.isError ? { error: text } : r.structuredContent;
  };
}
async function until(what, fn, ms = 600_000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 5000));
  }
}

const payer = await open("payer", process.env.XDS_WALLETD_URL);
const shop = await open("shop", process.env.SHOP_WALLETD_URL);

await until("a funded payer", async () => Number((await payer("xds_wallet_balance")).available_xds) > 60 && (await payer("xds_wallet_status")).synced);
const start = await shop("xds_wallet_balance");
const shopAddr = start.address;
const before = Number(start.available_xds) + Number(start.locked_xds);

// 1. Pay a PQ address, then verify the proof as a third party would.
const q = await payer("xds_wallet_prepare_payment", { recipients: [{ address: shopAddr, amount_xds: "12.34" }] });
const sent = await payer("xds_wallet_send_payment", { quote_id: q.quote_id });
await until("confirmation", async () => (Number((await shop("xds_wallet_balance")).available_xds) - before).toFixed(2) === "12.34");
const proof = await shop("xds_check_payment_proof", { transaction_hash: sent.transaction_hash, destination: shopAddr, proof: sent.payment_proofs[0].proof });
assert.equal(proof.received_xds, "12.34");
assert.equal((await payer("xds_wallet_payment_proofs", { hash: sent.transaction_hash })).proofs.length, 1);

// 2. Limits and traps against the real walletd.
assert.match((await payer("xds_wallet_prepare_payment", { recipients: [{ address: shopAddr, amount_xds: "50" }] }, true)).error, /per-payment/);
assert.match((await payer("xds_wallet_prepare_payment", { recipients: [{ address: "0", amount_xds: "1" }] }, true)).error, /bare number/);
if (before + 12.34 < 49) assert.ok((await shop("xds_wallet_prepare_payment", { recipients: [{ address: shopAddr, amount_xds: "49" }] }, true)).error);

// 3. Account number, deposit address, payment to it.
await shop("xds_wallet_register_account");
const number = await until("account number", async () => (await shop("xds_wallet_register_account", {}, true)).account_number, 5_400_000);
const beforeIssue = await shop("xds_wallet_deposits", { limit: 1 });
const dep = await shop("xds_wallet_create_deposit");
const page = await shop("xds_wallet_deposits", { offset: beforeIssue.deposit_count, limit: 1 });
assert.equal(page.account_number, number);
assert.equal(page.deposit_count, beforeIssue.deposit_count + 1);
assert.deepEqual(page.deposits, [dep]);
if (page.scheme === "aggregated-multikey") {
  const address = await payer("xds_validate_address", { address: dep.address });
  assert.equal(address.valid, true);
  assert.equal(address.kind, "pq_address");
} else {
  assert.equal(page.scheme, "single-key-index");
  const resolved = await payer("xds_resolve_account_number", { account_number: dep.address });
  assert.equal(resolved.payable, true);
  assert.equal(resolved.canonical_account_number, number);
  assert.equal(resolved.deposit_index, dep.index);
}
const q2 = await payer("xds_wallet_prepare_payment", { recipients: [{ address: dep.address, amount_xds: "3.00" }] });
await payer("xds_wallet_send_payment", { quote_id: q2.quote_id });
await until("deposit", async () => Number((await shop("xds_wallet_balance", { deposit: dep.address })).available_xds) === 3);

// 4. Signing, merging, saving.
const sig = await shop("xds_wallet_sign_message", { message: "hello" });
assert.equal((await payer("xds_verify_message", { address: sig.address, message: "hello", signature: sig.signature })).valid, true);
assert.equal((await payer("xds_verify_message", { address: sig.address, message: "hullo", signature: sig.signature })).valid, false);
await payer("xds_wallet_consolidate");
await payer("xds_wallet_save");
await payer("xds_wallet_spending");
for (const [t, a] of [["xds_peers"], ["xds_alt_blocks"], ["xds_find_by_payment_id", { payment_id: "1".repeat(64) }],
  ["xds_blocks_by_time", { from: new Date(Date.now() - 6e5).toISOString(), to: new Date().toISOString() }], ["xds_wallet_owns_address", { address: shopAddr }]]) await payer(t, a);
console.log("ALL LIVE CHECKS PASSED");
process.exit(0);
