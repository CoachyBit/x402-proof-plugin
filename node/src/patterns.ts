/** What a usable value looks like. The same rules hold when settings are made and when receipts are read. */
import { isIP } from "node:net";
import { X402ProofError } from "./errors.ts";

export const TEXT = /^[\x20-\x7e]{1,512}$/;
export const HEX64 = /^[0-9a-f]{64}$/;
export const ATOMIC = /^(0|[1-9][0-9]{0,38})$/;
export const CAIP2 = /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/;
/** No percent-encoding, so that the path in a receipt has one spelling only. */
export const PATH = /^\/[A-Za-z0-9._~!$&'()*+,;=:@/-]{0,511}$/;

/** A hundred years, the same limit as in Python. */
export const MAX_AGE_SECONDS = 3_153_600_000;

/** True for a whole number that every JSON reader sees the same way. */
export function isWhole(value: unknown, low = 0): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= low;
}

/** `pattern.test(value)` alone turns a number, null or undefined into text first, and `undefined` looks like a name. */
export function matches(pattern: RegExp, value: unknown): value is string {
  return typeof value === "string" && pattern.test(value);
}

/**
 * True for `https://name` or `https://name:port` in the one spelling that a buyer compares a receipt with. So no upper
 * case, no default port, no dot at the end, no percent sign, and no number that is not a plain address.
 */
export function isOrigin(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 300) return false;
  const found = /^(https?):\/\/([a-z0-9._-]+|\[[0-9a-f:]+\])(?::([1-9][0-9]{0,4}))?$/.exec(value);
  if (found === null) return false;
  const [, scheme, host = "", port] = found;
  if (port !== undefined && (Number(port) > 65_535 || port === (scheme === "http" ? "80" : "443"))) return false;
  if (host.startsWith("[")) {
    const mapped = /^\[::ffff:[0-9a-f]{1,4}:[0-9a-f]{1,4}\]$/.test(host); // an IPv4 address in another spelling
    return isIP(host.slice(1, -1)) === 6 && !mapped && new URL(`https://${host}/`).hostname === host;
  }
  const labels = host.split(".");
  return !labels.includes("") && (!/^([0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1) ?? "") || isIP(host) === 4);
}

/** False when nobody can pay this wallet in this token, for example a placeholder or the zero address. */
export function canBePaid(network: string, asset: unknown, wallet: unknown): boolean {
  const kind = network.startsWith("eip155:") ? /^0x(?!0{40})[0-9a-fA-F]{40}$/ : TEXT;
  return matches(kind, asset) && matches(kind, wallet);
}

/** Refuses a name that nobody would read, for example a misspelled option. */
export function onlyNames(given: object, names: readonly string[], what: string): void {
  for (const name in given) {
    if (!names.includes(name)) throw new X402ProofError("malformed_input", `${what}: there is a name that is not known`);
  }
}
