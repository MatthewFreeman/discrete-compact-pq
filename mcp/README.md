# discrete-mcp (prototype, read-only)

MCP server for Discrete (XDS). It talks to a local `discreted` node and, optionally,
to `walletd`. It can read the chain and a wallet. It cannot send, sign, export keys
or change anything: every RPC method it may call is on an allowlist in `src/rpc.ts`,
checked below the tools.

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
| `XDS_MCP_HTTP_PORT` or `--http [port]` | off (stdio) | Streamable HTTP on `/mcp`, default port 9340 |
| `XDS_MCP_HTTP_HOST` | 127.0.0.1 | bind address |
| `XDS_MCP_HTTP_TOKEN` | none | bearer token; required for a non-loopback bind |

The agent cannot change these: endpoints come only from the environment.
Over HTTP on a non-loopback address the server refuses to start without a token,
and refuses to expose wallet tools at all.

For a wallet, a view-only walletd container (`--view-key`) is the safe choice.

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

Node (11): `xds_network_status`, `xds_get_block`, `xds_list_blocks`,
`xds_get_transaction`, `xds_mempool`, `xds_search`, `xds_validate_address`,
`xds_resolve_account_number`, `xds_check_payment_proof`, `xds_verify_message`,
`xds_chain_stats`.

Wallet (5, only with `XDS_WALLETD_URL`): `xds_wallet_status`, `xds_wallet_balance`,
`xds_wallet_transactions`, `xds_wallet_transaction`, `xds_wallet_deposits`.

All are marked `readOnlyHint`. Amounts are returned in XDS (2 decimals).

## Live smoke test

    XDS_NETWORK=testnet XDS_NODE_URL=http://127.0.0.1:19331 \
    XDS_WALLETD_URL=default XDS_WALLETD_USER=walletd XDS_WALLETD_PASSWORD=... \
    node test/live.mjs
