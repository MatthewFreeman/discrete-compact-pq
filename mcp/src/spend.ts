// Spending limits, payment quotes and the journal behind them.
//
// The journal is append-only JSON lines on disk, because an MCP client may start a
// fresh server process for every chat: a limit kept in memory would reset each time.
// An amount is written down BEFORE walletd is asked to send, and stays counted
// unless the request certainly never left. A crash or timeout therefore makes the
// limit tighter, never looser.
import { createHash, randomBytes } from "node:crypto";
import { closeSync, fsyncSync, mkdirSync, openSync, readFileSync, statSync, unlinkSync, writeSync } from "node:fs";
import { join } from "node:path";
import type { Config, SendPolicy } from "./config.js";
import { xds } from "./format.js";

const DAY_MS = 24 * 3600 * 1000;
const LOCK_STALE_MS = 10_000;
export const QUOTE_TTL_MS = 10 * 60 * 1000;

type Event =
  | { event: "reserve"; id: string; t: number; atomic: string; kind: string; to: { address: string; atomic: string }[] }
  | { event: "sent"; id: string; t: number; hash: string }
  | { event: "unknown"; id: string; t: number; error: string }
  | { event: "released"; id: string; t: number };

export interface Spend {
  id: string;
  time: number;
  atomic: bigint;
  kind: string;
  to: { address: string; atomic: string }[];
  state: "sent" | "unknown" | "released";
  hash?: string;
}

export class Ledger {
  private file: string;
  constructor(private policy: SendPolicy, cfg: Config) {
    const key = createHash("sha256").update(`${cfg.network}|${cfg.wallet?.url}`).digest("hex").slice(0, 12);
    mkdirSync(policy.stateDir, { recursive: true, mode: 0o700 });
    this.file = join(policy.stateDir, `spend-${cfg.network}-${key}.jsonl`);
  }

  /** Every recorded spend, oldest first. An unreadable journal stops sending instead of reading as zero. */
  all(): Spend[] {
    let text: string;
    try {
      text = readFileSync(this.file, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw e;
    }
    const by = new Map<string, Spend>();
    for (const [k, line] of text.split("\n").entries()) {
      if (!line) continue;
      try {
        const e = JSON.parse(line) as Event;
        if (e.event === "reserve") {
          by.set(e.id, { id: e.id, time: e.t, atomic: BigInt(e.atomic), kind: e.kind, to: e.to, state: "unknown" });
        } else {
          const s = by.get(e.id);
          if (!s) throw new Error("no matching reservation");
          s.state = e.event;
          if (e.event === "sent") s.hash = e.hash;
        }
      } catch (e) {
        throw new Error(`Spending journal ${this.file} is damaged at line ${k + 1}; sending is off until the operator repairs it`);
      }
    }
    return [...by.values()];
  }

  last24h(now = Date.now()): Spend[] {
    return this.all().filter((s) => s.state !== "released" && s.time > now - DAY_MS);
  }

  spent24h(): bigint {
    return this.last24h().reduce((a, s) => a + s.atomic, 0n);
  }

  /** Throws if this amount would break a limit. */
  check(atomic: bigint) {
    if (atomic > this.policy.maxPerPayment) {
      throw new Error(`${xds(atomic)} XDS with fee is over the per-payment limit of ${xds(this.policy.maxPerPayment)} XDS. Only the operator can change it.`);
    }
    const left = this.policy.maxPerDay - this.spent24h();
    if (atomic > left) {
      throw new Error(`${xds(atomic)} XDS with fee is over what is left of the 24-hour limit (${xds(left > 0n ? left : 0n)} of ${xds(this.policy.maxPerDay)} XDS). Only the operator can change it.`);
    }
  }

  /** Atomically re-check the limits and record the amount, across processes. Returns the entry id. */
  async reserve(atomic: bigint, kind: string, to: { address: string; atomic: string }[]): Promise<string> {
    const unlock = await this.lock();
    try {
      this.check(atomic);
      const id = randomBytes(8).toString("hex");
      this.append({ event: "reserve", id, t: Date.now(), atomic: atomic.toString(), kind, to });
      return id;
    } finally {
      unlock();
    }
  }

  sent(id: string, hash: string) { this.append({ event: "sent", id, t: Date.now(), hash }); }
  unknown(id: string, error: string) { this.append({ event: "unknown", id, t: Date.now(), error: error.slice(0, 300) }); }
  release(id: string) { this.append({ event: "released", id, t: Date.now() }); }

  private append(e: Event) {
    const fd = openSync(this.file, "a", 0o600);
    try {
      writeSync(fd, JSON.stringify(e) + "\n");
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  }

  private async lock(): Promise<() => void> {
    const path = this.file + ".lock";
    for (let i = 0; i < 100; i++) {
      try {
        closeSync(openSync(path, "wx", 0o600));
        return () => { try { unlinkSync(path); } catch { /* already gone */ } };
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
        // The lock is held for one check and one append. Anything older is a crash.
        try { if (Date.now() - statSync(path).mtimeMs > LOCK_STALE_MS) unlinkSync(path); } catch { /* raced */ }
        await new Promise((r) => setTimeout(r, 50));
      }
    }
    throw new Error("Could not lock the spending journal");
  }
}

export interface Quote {
  id: string;
  expires: number;
  total: bigint;
  fee: bigint;
  request: Record<string, unknown>;  // exactly what goes to walletd
  to: { address: string; atomic: string }[];
  lines: string[];                   // what the human is shown
}

/** Single-use, short-lived. Kept for the life of the process, shared by all HTTP requests. */
export class Quotes {
  private m = new Map<string, Quote>();
  add(q: Omit<Quote, "id" | "expires">): Quote {
    const now = Date.now();
    for (const [k, v] of this.m) if (v.expires < now) this.m.delete(k);
    if (this.m.size >= 100) throw new Error("Too many open quotes; wait for some to expire");
    const full = { ...q, id: randomBytes(12).toString("hex"), expires: now + QUOTE_TTL_MS };
    this.m.set(full.id, full);
    return full;
  }
  peek(id: string): Quote {
    const q = this.m.get(id);
    if (!q || q.expires < Date.now()) throw new Error("No such open quote: it was used, has expired (10 minutes) or never existed. Prepare the payment again.");
    return q;
  }
  take(id: string): Quote {
    const q = this.peek(id);
    this.m.delete(id);
    return q;
  }
}

/** Process-wide state behind the write tools. */
export interface Runtime {
  ledger?: Ledger;
  quotes: Quotes;
  registration?: { started: number; done?: { hash?: string; error?: string } };
}

export function makeRuntime(cfg: Config): Runtime {
  return { ledger: cfg.send ? new Ledger(cfg.send, cfg) : undefined, quotes: new Quotes() };
}
