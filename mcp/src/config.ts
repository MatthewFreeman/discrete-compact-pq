// Configuration comes only from the environment (or the MCP client's "env"
// block), never from tool arguments, so an agent cannot point the server at a
// different node or wallet.

import { homedir } from "node:os";
import { join } from "node:path";
import { parseXds } from "./format.js";

export type Network = "mainnet" | "testnet";

/**
 * State-changing capabilities. All off by default; the operator turns each one on
 * with XDS_MCP_PERMISSIONS. Reading needs no permission.
 */
export const PERMISSIONS = ["manage", "sign", "send", "broadcast"] as const;
export type Permission = (typeof PERMISSIONS)[number];

export interface SendPolicy {
  maxPerPayment: bigint;  // atomic units, fee included
  maxPerDay: bigint;      // atomic units over a rolling 24 h, fees included
  allowTo?: Set<string>;  // if set, the only destinations that can be paid
  stateDir: string;       // where the spending journal lives
}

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
  permissions: Set<Permission>;
  confirm: "ask" | "client";  // who gets the human's yes: this server (elicitation) or the MCP client
  send?: SendPolicy;     // present exactly when "send" is enabled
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

function list(name: string): string[] {
  return (env(name) ?? "").split(",").map((x) => x.trim()).filter(Boolean);
}

function loadPermissions(): Set<Permission> {
  const out = new Set<Permission>();
  for (const p of list("XDS_MCP_PERMISSIONS")) {
    if (p === "read") continue;  // always on
    if (!(PERMISSIONS as readonly string[]).includes(p)) {
      throw new Error(`Unknown permission '${p}' in XDS_MCP_PERMISSIONS (known: ${PERMISSIONS.join(", ")})`);
    }
    out.add(p as Permission);
  }
  return out;
}

function loadSendPolicy(): SendPolicy {
  const limit = (name: string): bigint => {
    const v = env(name);
    if (!v) throw new Error(`The "send" permission needs ${name} (an amount in XDS)`);
    return parseXds(v);
  };
  const allow = list("XDS_SEND_ALLOW_TO");
  return {
    maxPerPayment: limit("XDS_SEND_MAX_PER_PAYMENT"),
    maxPerDay: limit("XDS_SEND_MAX_PER_DAY"),
    allowTo: env("XDS_SEND_ALLOW_TO") !== undefined ? new Set(allow) : undefined,
    stateDir: env("XDS_MCP_STATE_DIR") ?? join(homedir(), ".discrete-mcp"),
  };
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

  const permissions = loadPermissions();
  for (const p of ["manage", "sign", "send"] as const) {
    if (permissions.has(p) && !wallet) throw new Error(`The "${p}" permission needs a wallet: set XDS_WALLETD_URL`);
  }
  const confirm = env("XDS_CONFIRM") ?? "ask";
  if (confirm !== "ask" && confirm !== "client") throw new Error("XDS_CONFIRM must be 'ask' or 'client'");

  const cfg: Config = {
    network,
    node,
    wallet,
    permissions,
    confirm,
    send: permissions.has("send") ? loadSendPolicy() : undefined,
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
    // Any local program or web page can reach a loopback port, so changing state needs the token there too.
    if (permissions.size && !token) {
      throw new Error("XDS_MCP_PERMISSIONS over HTTP needs XDS_MCP_HTTP_TOKEN, also on loopback");
    }
    cfg.http = { host, port, token };
  }
  return cfg;
}
