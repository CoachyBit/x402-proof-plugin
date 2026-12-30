/** JSON reading that refuses what parsers disagree about: duplicate names, huge numbers, very deep input. */
import { X402ProofError } from "./errors.ts";

export type JsonObject = Record<string, unknown>;

const DEFAULT_MAX_BYTES = 65_536;
const MAX_DEPTH = 200;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Runs only on text that JSON.parse has already accepted, so the scan can stay simple. */
function hasDuplicateNames(text: string): boolean {
  const open: (Set<string> | null)[] = [];
  let expectName = false;
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (char === '"') {
      const start = i;
      for (i++; text[i] !== '"'; i++) if (text[i] === "\\") i++;
      const names = open.at(-1);
      if (expectName && names) {
        const name = JSON.parse(text.slice(start, i + 1)) as string;
        if (names.has(name)) return true;
        names.add(name);
        expectName = false;
      }
    } else if (char === "{") {
      open.push(new Set());
      expectName = true;
    } else if (char === "[") {
      open.push(null);
      expectName = false;
    } else if (char === "}" || char === "]") {
      open.pop();
      expectName = false;
    } else if (char === ",") {
      expectName = Boolean(open.at(-1));
    }
  }
  return false;
}

/** The same limits as in the Python package: finite numbers and at most 200 levels. */
function checkLimits(value: unknown): void {
  let level = [value];
  for (let depth = 0; level.length > 0; depth++) {
    if (level.some((v) => typeof v === "number" && !Number.isFinite(v))) {
      throw new X402ProofError("non_finite_number", "JSON has a number that is too large");
    }
    const open = level.filter((v): v is object => typeof v === "object" && v !== null);
    if (open.length > 0 && depth >= MAX_DEPTH) {
      throw new X402ProofError("malformed_input", "JSON is nested too deeply");
    }
    level = open.flatMap((v) => Object.values(v) as unknown[]);
  }
}

export function parseJson(raw: Uint8Array, maxBytes = DEFAULT_MAX_BYTES): unknown {
  if (raw.byteLength > maxBytes) throw new X402ProofError("too_large", "JSON is larger than allowed");
  let text: string;
  let value: unknown;
  try {
    text = utf8.decode(raw);
    value = JSON.parse(text);
  } catch {
    // Without the cause, because its message quotes the input, which can be private or hostile.
    throw new X402ProofError("malformed_input", "not valid JSON");
  }
  if (hasDuplicateNames(text)) {
    throw new X402ProofError("duplicate_json_name", "JSON object has the same name twice");
  }
  checkLimits(value);
  return value;
}

export function parseObject(raw: Uint8Array, maxBytes = DEFAULT_MAX_BYTES): JsonObject {
  const value = parseJson(raw, maxBytes);
  if (!isObject(value)) throw new X402ProofError("malformed_input", "JSON object expected");
  return value;
}

/**
 * The same document again, once `parseObject` has accepted it, but a number that is written as 1.0 or 1e4 is the text
 * of it. JSON.parse makes one number of 10000, 10000.0 and 1e4. The Python package takes only the first one in a signed
 * payment.
 */
export function withSpelledNumbers(raw: Uint8Array): JsonObject {
  return JSON.parse(utf8.decode(raw), (_name, value: unknown, context?: { readonly source?: string }) => {
    const spelled = context?.source ?? "";
    return typeof value === "number" && !/^-?[0-9]+$/.test(spelled) ? spelled : value;
  }) as JsonObject;
}

function sorted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sorted);
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new X402ProofError("malformed_input", "value cannot be written as JSON");
  }
  if (!isObject(value)) return value;
  const names = Object.keys(value).filter((name) => value[name] !== undefined);
  return Object.fromEntries(names.sort().map((name) => [name, sorted(value[name])]));
}

/** Compact JSON with sorted names. The same bytes are hashed and sent. */
export function writeJson(value: unknown): Buffer {
  return Buffer.from(JSON.stringify(sorted(value)), "utf8");
}
