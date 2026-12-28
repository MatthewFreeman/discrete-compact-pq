# discrete-mcp

MCP server for Discrete (XDS). It gives an AI agent access to a local `discreted`
node and, optionally, to one wallet through `walletd`.

Out of the box it only reads. Sending, signing and wallet management exist, but the
operator has to turn each one on (see Permissions). Whatever is turned on, it never
reveals keys or seeds, never exports, resets or deletes anything, and never starts
mining or controls the node: `src/rpc.ts` refuses those RPC methods below the tools.

## Build

    npm install
    npm run build
    npm test          # mock node + walletd, no network needed

Node 20 or newer. TypeScript, `@modelcontextprotocol/sdk` 1.32.

## Configure (environment only)

| Variable | Default | Meaning |
|---|---|---|
| `XDS_NETWORK` | `mainnet` | `mainnet` or `testnet` |
| `XDS_NODE_URL` | `http://127.0.0.1:9331` (testnet 19331) | discreted RPC |
| `XDS_NODE_USER` / `XDS_NODE_PASSWORD` | none | Basic auth, if the node uses it |
| `XDS_WALLETD_URL` | unset = no wallet tools | walletd JSON-RPC; `default` = 127.0.0.1:9335 (testnet 19335) |
| `XDS_WALLETD_USER` / `XDS_WALLETD_PASSWORD` | none | walletd `rpc-user` / `rpc-password` |
| `XDS_TIMEOUT_MS` | 15000 | per request |
| `XDS_MAX_RANGE` | 100 | max blocks per stats query (1..1000) |
| `XDS_MCP_PERMISSIONS` | none = read only | comma list of `manage`, `sign`, `send`, `broadcast` |
| `XDS_SEND_MAX_PER_PAYMENT` | required for `send` | XDS, fee included |
| `XDS_SEND_MAX_PER_DAY` | required for `send` | XDS over a rolling 24 hours, fees included |
| `XDS_SEND_ALLOW_TO` | unset = anyone | comma list of the only destinations that can be paid (exact text) |
| `XDS_CONFIRM` | `ask` | `ask` = this server asks the user; `client` = rely on the MCP client's own tool approval |
| `XDS_MCP_STATE_DIR` | `~/.discrete-mcp` | where the spending journal is kept |
| `XDS_MCP_HTTP_PORT` or `--http [port]` | off (stdio) | Streamable HTTP on `/mcp`, default port 9340 |
| `XDS_MCP_HTTP_HOST` | 127.0.0.1 | bind address |
| `XDS_MCP_HTTP_TOKEN` | none | bearer token; required for a non-loopback bind, and on any bind with permissions |

The agent cannot change these: endpoints come only from the environment.
Over HTTP on a non-loopback address the server refuses to start without a token,
and refuses to expose wallet tools at all.

If the agent only needs to look, use a view-only walletd container (`--view-key`).
If it needs to pay, give it a separate wallet that holds only what it may spend.

## Permissions

| Permission | Adds |
|---|---|
| (always) | all read tools |
| `manage` | issue deposit addresses, register the account number (free), save, rescan |
| `sign` | sign a message with the wallet key |
| `send` | pay, merge small outputs, see limits and the spending log |
| `broadcast` | relay a transaction signed elsewhere (limits do not apply to it) |

### How a payment works

1. `xds_wallet_prepare_payment` checks each destination on chain (an account number
   must match its registered fingerprint), the balance, the fee and the limits, and
   has walletd build the transaction without relaying it. It returns a `quote_id`
   that lasts 10 minutes. Nothing is sent.
2. `xds_wallet_send_payment` takes only the `quote_id`, so what is sent is what was
   quoted. With `XDS_CONFIRM=ask` this server first shows the user the exact
   destinations and total through MCP elicitation, and the agent cannot answer that.
   A client that cannot show the question gets a refusal. HTTP mode is stateless and
   cannot ask, so sending over HTTP needs `XDS_CONFIRM=client`.

The amount is written to the journal before walletd is asked to send. If the answer
is lost, the outcome is logged as `unknown`, stays counted against the limit, and the
agent is told to check the history instead of paying again. The same payment repeated
within 24 hours carries a warning. A damaged journal stops sending.

### What this does not protect against

The limits bind the agent only through this server. An agent that also has a shell on
the same machine can read the walletd password from the client's config, call walletd
directly or delete the journal. In that case keep walletd and this server on another
machine or user account, and keep the balance small.

### Claude Desktop / Claude Code

    {
      "mcpServers": {
        "discrete": {
          "command": "node",
          "args": ["/path/to/discrete-mcp/dist/index.js"],
          "env": {
            "XDS_NETWORK": "testnet",
            "XDS_NODE_URL": "http://127.0.0.1:19331",
            "XDS_WALLETD_URL": "default",
            "XDS_WALLETD_USER": "walletd",
            "XDS_WALLETD_PASSWORD": "..."
          }
        }
      }
    }

## Tools

Node, read (15): `xds_network_status`, `xds_get_block`, `xds_list_blocks`,
`xds_blocks_by_time`, `xds_get_transaction`, `xds_mempool`, `xds_search`,
`xds_find_by_payment_id`, `xds_validate_address`, `xds_resolve_account_number`,
`xds_check_payment_proof`, `xds_verify_message`, `xds_chain_stats`, `xds_peers`,
`xds_alt_blocks`.

Wallet, read (7, with `XDS_WALLETD_URL`): `xds_wallet_status`, `xds_wallet_balance`,
`xds_wallet_transactions`, `xds_wallet_transaction`, `xds_wallet_deposits`,
`xds_wallet_payment_proofs`, `xds_wallet_owns_address`.

`manage` (4): `xds_wallet_create_deposit`, `xds_wallet_register_account`,
`xds_wallet_save`, `xds_wallet_rescan`.

`sign` (1): `xds_wallet_sign_message`.

`send` (4): `xds_wallet_prepare_payment`, `xds_wallet_send_payment`,
`xds_wallet_consolidate`, `xds_wallet_spending`.

`broadcast` (1): `xds_broadcast_transaction`.

Amounts are returned in XDS (2 decimals). Amounts to send are given as strings.

## Live smoke test

    XDS_NETWORK=testnet XDS_NODE_URL=http://127.0.0.1:19331 \
    XDS_WALLETD_URL=default XDS_WALLETD_USER=walletd XDS_WALLETD_PASSWORD=... \
    node test/live.mjs

`test/live-write.mjs` exercises sending, deposits, proofs and signing. Run it only on
a private testnet chain, with a funded walletd in `XDS_WALLETD_URL` and an empty one
in `SHOP_WALLETD_URL`: it spends coins and approves its own confirmations.
