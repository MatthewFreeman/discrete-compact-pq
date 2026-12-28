// Configuration comes only from the environment (or the MCP client's "env"
// block), never from tool arguments, so an agent cannot point the server at a
// different node or wallet.

export type Network = "mainnet" | "testnet";

export interface Endpoint {
  url: string;          // base URL, e.g. http://127.0.0.1:9331
  user?: string;        // HTTP Basic Auth (--rpc-user)
  password?: string;    // HTTP Basic Auth (--rpc-password)
}

export interface Config {
  network: Network;
  node: Endpoint;
  wallet?: Endpoint;     // unset = wallet tools are not registered at all
  timeoutMs: number;
  maxRange: number;      // upper bound on any list/range a tool will request
  http?: { host: string; port: number; token?: string };
}

const PORTS = {
  mainnet: { node: 9331, walletd: 9335 },
  testnet: { node: 19331, walletd: 19335 },
} as const;

function env(name: string): string | undefined {
  const v = process.env[name];
  return v === undefined || v === "" ? undefined : v;
}

function trimSlash(u: string): string {
  return u.replace(/\/+$/, "");
}

export function loadConfig(argv: string[] = process.argv.slice(2)): Config {
  const network: Network = (env("XDS_NETWORK") ?? "mainnet") === "testnet" ? "testnet" : "mainnet";
  const node: Endpoint = {
    url: trimSlash(env("XDS_NODE_URL") ?? `http://127.0.0.1:${PORTS[network].node}`),
    user: env("XDS_NODE_USER"),
    password: env("XDS_NODE_PASSWORD"),
  };

  let wallet: Endpoint | undefined;
  const walletUrl = env("XDS_WALLETD_URL");
  if (walletUrl) {
    wallet = {
      url: trimSlash(walletUrl === "default" ? `http://127.0.0.1:${PORTS[network].walletd}` : walletUrl),
      user: env("XDS_WALLETD_USER"),
      password: env("XDS_WALLETD_PASSWORD"),
    };
  }

  const cfg: Config = {
    network,
    node,
    wallet,
    timeoutMs: Number(env("XDS_TIMEOUT_MS") ?? 15000),
    maxRange: Math.max(1, Math.min(1000, Number(env("XDS_MAX_RANGE") ?? 100))),
  };

  const httpIdx = argv.indexOf("--http");
  if (httpIdx >= 0 || env("XDS_MCP_HTTP_PORT")) {
    const host = env("XDS_MCP_HTTP_HOST") ?? "127.0.0.1";
    const port = Number(env("XDS_MCP_HTTP_PORT") ?? argv[httpIdx + 1] ?? 9340);
    const token = env("XDS_MCP_HTTP_TOKEN");
    const loopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
    if (!loopback && !token) {
      throw new Error("Refusing to listen on a non-loopback address without XDS_MCP_HTTP_TOKEN");
    }
    if (!loopback && wallet) {
      throw new Error("Refusing to expose wallet tools on a non-loopback address; unset XDS_WALLETD_URL for a public node-only server");
    }
    cfg.http = { host, port, token };
  }
  return cfg;
}
