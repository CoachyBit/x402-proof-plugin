/** Response headers: names used by the live gateway, and values that cannot break out of their line. */
import { X402ProofError } from "./errors.ts";
import { matches } from "./patterns.ts";

export const PROOF_HEADER = "X-x402-Proof";
export const PAYMENT_REQUIRED_HEADER = "PAYMENT-REQUIRED";
export const PAYMENT_HEADER = "payment-signature";
export const PAYMENT_RESPONSE_HEADER = "PAYMENT-RESPONSE";

const NAME = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$/;
const VALUE = /^[\x20-\x7e]{0,16384}$/;

/** Returns the value, or throws when the header could start a new line or a second header. */
export function safeHeader(name: string, value: string): string {
  if (!matches(NAME, name) || !matches(VALUE, value)) {
    throw new X402ProofError("unsafe_header", "header has characters that are not allowed");
  }
  return value;
}

/** Makes untrusted text safe for one log line. Letters of any language stay, as in Python; what cannot be printed goes. */
export function sanitizeForLog(text: string, limit = 200): string {
  const all = Array.from(text.slice(0, 2 * limit + 1)); // whole characters, so that none is cut in half
  const cut = all.slice(0, limit).join("");
  const safe = cut.replace(/(?! )[\p{C}\p{Z}]/gu, (c) => `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`);
  return all.length > limit ? `${safe}...` : safe;
}

const ADDRESS = /([a-z][a-z0-9+.-]{0,20}:\/\/)([^\s/?#@"'<>]*@)?([^\s?#"'<>]*)([?#][^\s"'<>]*)?/gi;
/** The same rules, letter for letter, as in the Python package. */
const SECRETS: readonly (readonly [RegExp, string])[] = [
  [/\b((?:set-)?cookie["']?\s{0,5}[:=]\s{0,5})[^\r\n]+/gi, "$1[redacted]"],
  [/\b(bearer|basic)\s{1,5}[^\s"',;]{6,}/gi, "$1 [redacted]"],
  [
    new RegExp(
      "((?:api[_-]?key|secret|token|passw(?:or)?d|pwd|passphrase|authorization|credentials?|private[_-]?key" +
        "|signature|session[_-]?id|x-payment)[\\w-]{0,40}[\"']?\\s{0,5}[:=]\\s{0,5})" +
        "(?:\"[^\"]*\"?|'[^']*'?|[^\\s,;&)}\\]]+)",
      "gi",
    ),
    "$1[redacted]",
  ],
  [
    /\b(?:(?:sk|pk|rk|whsec|gh[a-z]|github_pat|npm|xox[a-z]|x402[a-z])[_-]|AKIA|ASIA|AIza|ya29\.|eyJ)[A-Za-z0-9_.-]{8,}/g,
    "[redacted]",
  ],
  // Long and with a digit: a key, a signature, a nonce or a wallet.
  [/(?=[A-Za-z_=+/-]{0,200}[0-9])[A-Za-z0-9_=+/-]{32,}/g, "[redacted]"],
];

/** Leaves out what looks like a key, a token, a signature or a signed address. Errors of other services hold these. */
export function redact(text: string): string {
  // Host and path stay. Logins, queries and long parts of the path go: many services take their key there.
  const address = (_all: string, scheme: string, login: string | undefined, rest: string, query: string | undefined): string => {
    const path = rest.split("/").map((part, n) => (n > 0 && part.length >= 16 ? "[redacted]" : part));
    return `${scheme}${login === undefined ? "" : "[redacted]@"}${path.join("/")}${query === undefined ? "" : "?[redacted]"}`;
  };
  return SECRETS.reduce((kept, [rule, instead]) => kept.replace(rule, instead), text.slice(0, 4_000).replace(ADDRESS, address));
}

/** Kind and text of an error on one clean line without secrets, also when the error cannot make its own text. */
export function describeError(error: unknown): string {
  try {
    return sanitizeForLog(redact(error instanceof Error ? `${error.name}: ${error.message}` : typeof error));
  } catch {
    return "an error without a text";
  }
}

function ms(value: number): string {
  if (!Number.isFinite(value) || value < 0) {
    throw new X402ProofError("malformed_input", "a duration must be a number of 0 or more");
  }
  return String(Math.round(value));
}

/** The three parts of the time a paid call took, in whole milliseconds. */
export function timingHeaders(handlerMs: number, precheckMs: number, settlementMs: number): Record<string, string> {
  return {
    "X-Handler-Latency-Ms": ms(handlerMs),
    "X-Precheck-Latency-Ms": ms(precheckMs),
    "X-Settlement-Latency-Ms": ms(settlementMs),
  };
}
