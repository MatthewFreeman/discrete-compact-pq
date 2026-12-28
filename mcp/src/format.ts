// XDS has 2 decimal places: 1 XDS = 100 atomic units (CryptoNoteConfig COIN = 100).
export const DECIMALS = 2;
export const TARGET_SECONDS = 90;

export function xds(atomic: number | bigint | string | null | undefined): string | null {
  if (atomic === null || atomic === undefined || atomic === "") return null;
  // Some daemon fields (getinfo.already_generated_coins) arrive pre-formatted in XDS.
  if (typeof atomic === "string" && atomic.includes(".")) return atomic;
  const n = BigInt(atomic);
  const neg = n < 0n;
  const a = neg ? -n : n;
  const whole = a / 100n;
  const frac = (a % 100n).toString().padStart(DECIMALS, "0");
  return `${neg ? "-" : ""}${whole}.${frac}`;
}

/** Exact decimal XDS -> atomic units. No floats, no exponents, no signs, at most 2 decimals. */
export function parseXds(s: string): bigint {
  const m = /^(\d{1,12})(?:\.(\d{1,2}))?$/.exec(s.trim());
  if (!m) throw new Error(`'${s}' is not an XDS amount (use digits with at most ${DECIMALS} decimals, e.g. 12.50)`);
  const v = BigInt(m[1]) * 100n + BigInt((m[2] ?? "").padEnd(DECIMALS, "0"));
  if (v <= 0n) throw new Error("Amount must be greater than zero");
  return v;
}

export function iso(ts: number | null | undefined): string | null {
  if (!ts) return null;
  return new Date(ts * 1000).toISOString();
}

/** Parse an H-I-A-C / H-I-A-T-C account number into its on-chain coordinates. */
export function parseAccountNumber(s: string): { height: number; txIndex: number } | null {
  const parts = s.trim().split("-");
  if (parts.length < 3) return null;
  const h = Number(parts[0]);
  const i = Number(parts[1]);
  if (!Number.isInteger(h) || !Number.isInteger(i) || h < 0 || i < 0 || h > 0xffffffff || i > 0xffffffff) return null;
  return { height: h, txIndex: i };
}

export function ok(data: unknown, summary?: string) {
  const text = (summary ? summary + "\n\n" : "") + JSON.stringify(data, null, 2);
  return { content: [{ type: "text" as const, text }], structuredContent: data as Record<string, unknown> };
}

export function fail(err: unknown) {
  return { isError: true, content: [{ type: "text" as const, text: (err as Error).message ?? String(err) }] };
}
