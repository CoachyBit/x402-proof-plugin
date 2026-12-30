/** Decides whether an answer is worth money. If not, the buyer pays $0 and reads one fixed reason. */
import { X402ProofError } from "./errors.ts";
import { isWhole, MAX_AGE_SECONDS } from "./patterns.ts";
import { isObject, parseJson, type JsonObject } from "./strict-json.ts";

/** The six values of x402QA v1. */
export const REFUND_REASONS = [
  "empty_result",
  "degraded_upstream",
  "stale_data",
  "upstream_error",
  "schema_mismatch",
  "unsafe_quote",
] as const;
export type RefundReason = (typeof REFUND_REASONS)[number];

export function isRefundReason(value: unknown): value is RefundReason {
  return REFUND_REASONS.some((reason) => reason === value);
}

/** The only way in for a reason: exactly one of the six texts, or an error. Nothing is trimmed or guessed. */
export function readRefundReason(value: unknown): RefundReason {
  if (isRefundReason(value)) return value;
  throw new X402ProofError("bad_refund_reason", "refund_reason is not one of the six values");
}

/**
 * What the seller's own handler produced, before any money moves.
 *
 * `generatedAt`: when the data was made. An answer without it costs $0 (`stale_data`), because nobody could tell the
 * buyer how old it is. For something that is made during the call, that is now.
 *
 * `refundReason`: the handler itself says that this answer is worth nothing, and why. It is the only way to
 * `unsafe_quote`, because only the handler knows its own checks.
 */
export interface SellerResponse {
  readonly status: number;
  readonly body: Uint8Array;
  readonly contentType?: string;
  readonly generatedAt?: Date;
  readonly degraded?: boolean;
  readonly refundReason?: RefundReason;
}

/**
 * `resultKeys`: names whose values hold the results. An answer in which none of them holds anything is empty. They are
 * looked for in the outermost object and, if none is there, in the objects inside it, level by level.
 *
 * Without it, `results`, `result`, `items`, `data` and `rows` are looked for. An answer that has none of those is only
 * empty when all its values are, so name your own: `{"city":"Berlin","forecasts":[]}` is charged unless
 * `resultKeys: ["forecasts"]`.
 *
 * An answer with `"ok": false` or `"success": false` costs $0. If that is what you sell, name it: `resultKeys: ["ok"]`.
 *
 * `schema`: what a good answer looks like, as JSON Schema with `type`, `properties`, `required` and `items`. An answer
 * that is not JSON, lacks a required field or has one of another type costs $0 (`schema_mismatch`).
 */
export interface QualityPolicy {
  readonly maxAgeSeconds: number;
  readonly resultKeys?: readonly string[];
  readonly maxBodyBytes?: number;
  readonly schema?: Readonly<Record<string, unknown>>;
}

/** Why an answer costs $0. `reason` is one of our own sentences, with names from the seller's schema at most. */
export interface Refusal {
  readonly refundReason: RefundReason;
  readonly reason: string;
}

/** What a probe reads. */
export interface CrawlVerdict {
  readonly verdict: "PASS" | "FAIL" | "UNKNOWN";
  readonly reason: string | null;
  readonly quarantine_eligible: boolean;
}

/** The part of a JSON Schema that is checked. */
interface Shape {
  readonly types: readonly string[];
  readonly required: readonly string[];
  readonly properties: readonly (readonly [string, Shape])[];
  readonly items: Shape | null;
}

const DEFAULT_RESULT_KEYS = ["results", "result", "items", "data", "rows"];
const MAX_FUTURE_SKEW_MS = 60_000;

const ANSWER_NAMES = ["status", "body", "contentType", "generatedAt", "degraded", "refundReason"];
/** The names of the Python package and of the receipt. Not to be overlooked, wherever they come from. */
const OTHER_SPELLINGS = ["refund_reason", "generated_at", "content_type"];

/**
 * A frozen copy of what a handler returned, or an error. Every field is read once, so what is checked is also what is
 * charged and delivered, even when the handler changes its object later.
 */
export function readAnswer(value: unknown): SellerResponse {
  const answer = isObject(value) ? value : {};
  for (const name in answer) {
    if (!ANSWER_NAMES.includes(name)) throw new X402ProofError("malformed_input", "an answer has a field with another name");
  }
  if (OTHER_SPELLINGS.some((name) => name in answer)) {
    throw new X402ProofError("malformed_input", "the names are refundReason, generatedAt and contentType");
  }
  const { status, body, contentType, generatedAt, degraded, refundReason } = answer;
  const good =
    isWhole(status, 200) &&
    status <= 599 &&
    body instanceof Uint8Array &&
    (contentType === undefined || typeof contentType === "string") &&
    (generatedAt === undefined || generatedAt instanceof Date) &&
    (degraded === undefined || typeof degraded === "boolean");
  if (!good) throw new X402ProofError("malformed_input", "an answer needs a status from 200 to 599 and a body of bytes");
  return Object.freeze({
    status,
    body: Uint8Array.from(body),
    ...(contentType === undefined ? {} : { contentType }),
    ...(generatedAt === undefined ? {} : { generatedAt: new Date(generatedAt.getTime()) }),
    ...(degraded === undefined ? {} : { degraded }),
    ...(refundReason === undefined ? {} : { refundReason: readRefundReason(refundReason) }),
  });
}

/** A frozen copy, so that a change while the handler runs has no effect on this call. */
export function readPolicy(policy: QualityPolicy): QualityPolicy {
  const { maxAgeSeconds, resultKeys, maxBodyBytes, schema } = policy;
  const copy = Object.freeze({
    maxAgeSeconds,
    ...(resultKeys === undefined ? {} : { resultKeys: Array.isArray(resultKeys) ? Object.freeze([...resultKeys]) : resultKeys }),
    ...(maxBodyBytes === undefined ? {} : { maxBodyBytes }),
    ...(schema === undefined ? {} : { schema: copySchema(schema) }),
  });
  checkPolicy(copy);
  return copy;
}

const TYPES = ["object", "array", "string", "number", "integer", "boolean", "null"];
const NOTES = ["$schema", "$id", "$comment", "title", "description", "examples", "default", "format", "deprecated"];
const SCHEMA_WORDS = ["type", "properties", "required", "items", ...NOTES];
const isNames = (value: unknown): value is string[] => Array.isArray(value) && value.every((v) => typeof v === "string");

/** A copy that nobody else holds. Something that is no data, such as a function, is refused. */
function copySchema(schema: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>> {
  try {
    return structuredClone(schema);
  } catch {
    throw new X402ProofError("malformed_input", "a schema is an object of plain data");
  }
}

/** A schema that is checked in full, or an error: a rule that nobody checks must not look as if somebody did. */
function readSchema(given: unknown, depth = 0): Shape {
  const refuse = (rule: string): never => {
    throw new X402ProofError("malformed_input", rule);
  };
  if (!isObject(given) || depth > 50) return refuse("a schema is an object, at most 50 levels deep");
  if (!Object.keys(given).every((word) => SCHEMA_WORDS.includes(word))) {
    return refuse("a schema has only type, properties, required and items, and notes such as title");
  }
  const { type, properties = {}, required = [], items } = given;
  const types = type === undefined ? [] : typeof type === "string" ? [type] : type;
  if (!isNames(types) || !types.every((name) => TYPES.includes(name)) || (type !== undefined && types.length === 0)) {
    return refuse("type is one or more of the seven names of JSON Schema");
  }
  if (!isObject(properties)) return refuse("properties is an object");
  if (!isNames(required)) return refuse("required is a list of names");
  const inner = Object.entries(properties).map(([name, value]) => [name, readSchema(value, depth + 1)] as const);
  return { types, required, properties: inner, items: Object.hasOwn(given, "items") ? readSchema(items, depth + 1) : null };
}

function isType(value: unknown, name: string): boolean {
  if (name === "null") return value === null;
  if (name === "array") return Array.isArray(value);
  if (name === "object") return isObject(value);
  if (name === "integer") return typeof value === "number" && Number.isInteger(value);
  return typeof value === name;
}

/** The first difference, or null. The path is made of names from the schema only. */
function schemaProblem(value: unknown, shape: Shape, where = ""): string | null {
  if (shape.types.length > 0 && !shape.types.some((name) => isType(value, name))) {
    return `wrong_type: ${where || "the answer"} is not ${shape.types.join(" or ")}`;
  }
  if (isObject(value)) {
    const prefix = where === "" ? "" : `${where}.`;
    const missing = shape.required.find((name) => !Object.hasOwn(value, name));
    if (missing !== undefined) return `missing_field: ${prefix}${missing}`;
    for (const [name, inner] of shape.properties) {
      const problem = Object.hasOwn(value, name) ? schemaProblem(value[name], inner, prefix + name) : null;
      if (problem !== null) return problem;
    }
  }
  if (Array.isArray(value) && shape.items !== null) {
    for (const item of value) {
      const problem = schemaProblem(item, shape.items, `${where}[]`);
      if (problem !== null) return problem;
    }
  }
  return null;
}

function checkPolicy(policy: QualityPolicy): void {
  if (policy.schema !== undefined) readSchema(policy.schema);
  if (!isWhole(policy.maxAgeSeconds) || !isWhole(policy.maxBodyBytes ?? 1, 1)) {
    throw new X402ProofError("malformed_input", "limits must be whole numbers and not negative");
  }
  if (policy.maxAgeSeconds > MAX_AGE_SECONDS) {
    throw new X402ProofError("malformed_input", "maxAgeSeconds is too large");
  }
  const keys: unknown = policy.resultKeys ?? DEFAULT_RESULT_KEYS;
  if (!Array.isArray(keys) || !keys.every((key) => typeof key === "string" && key !== "")) {
    throw new X402ProofError("malformed_input", "resultKeys is a list of names");
  }
}

/** Nothing in it, however deep: null, an empty text, or a list or object of only such values. 0 and false count. */
function isEmpty(value: unknown): boolean {
  if (Array.isArray(value)) return value.every(isEmpty);
  return isObject(value) ? Object.values(value).every(isEmpty) : value === null || value === "";
}

function valuesOf(value: JsonObject, names: readonly string[]): unknown[] {
  return names.filter((name) => Object.hasOwn(value, name)).map((name) => value[name]);
}

function hasNoResults(value: unknown, keys: readonly string[]): boolean {
  if (isEmpty(value)) return true;
  const present = isObject(value) ? valuesOf(value, keys) : [];
  return present.length > 0 && present.every((inner) => hasNoResults(inner, keys));
}

/** The values of the fields with these names. The outermost level that has one decides: many APIs wrap the answer. */
function named(value: unknown, keys: readonly string[]): unknown[] {
  let level = [value];
  while (level.length > 0) {
    const found = level.flatMap((v) => (isObject(v) ? valuesOf(v, keys) : []));
    if (found.length > 0) return found;
    level = level.flatMap((v): unknown[] => (Array.isArray(v) ? v : isObject(v) ? Object.values(v) : []));
  }
  return [];
}

/** A number is no error here: it can be a margin of error. */
function namesAnError(value: JsonObject): boolean {
  return valuesOf(value, ["error", "errors"]).some(
    (error) => error === true || (["string", "object"].includes(typeof error) && !isEmpty(error)),
  );
}

// Error pages. The same rules, letter for letter, as in the Python package. Everything is compared in lower case.
const GAP = /[ \t\n\r\f\v\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/g;
/** Letters that nobody sees. Without this, a soft hyphen in "Not Fo-und" would hide it. */
const UNSEEN =
  // eslint-disable-next-line no-control-regex, no-misleading-character-class
  /[\0\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff]/g;
const APOSTROPHE = /[\u0091\u0092\u02bc\u2018\u2019]/g;
const ENTITY = /&(?:#([0-9]{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,6}));?/g;
const ENTITIES = new Map(
  Object.entries({
    ...{ nbsp: " ", ensp: " ", emsp: " ", thinsp: " ", shy: "", zwnj: "", zwj: "", amp: "&", lt: "<" },
    ...{ gt: ">", quot: '"', apos: "'", lsquo: "'", rsquo: "'", ndash: "\u2013", mdash: "\u2014" },
    ...{ middot: "\u00b7", hellip: "..." },
  }),
);
type Coding = "utf8" | "latin1" | "utf16le" | "utf16be" | "utf32le" | "utf32be";
const MARKS: readonly (readonly [readonly number[], Coding])[] = [
  [[0xef, 0xbb, 0xbf], "utf8"],
  [[0xff, 0xfe, 0, 0], "utf32le"],
  [[0, 0, 0xfe, 0xff], "utf32be"],
  [[0xff, 0xfe], "utf16le"],
  [[0xfe, 0xff], "utf16be"],
];
const CHARSET = /charset *= *["']?([a-z0-9_-]+)/;
const CODINGS = new Map<string, Coding>([
  ...([["utf-8", "utf8"], ["utf8", "utf8"], ["utf-16", "utf16le"], ["utf-16le", "utf16le"], ["utf-16be", "utf16be"]] as const),
  ...([["ucs-2", "utf16le"], ["utf-32", "utf32le"], ["utf-32le", "utf32le"], ["utf-32be", "utf32be"]] as const),
]);
const NOT_FOUND =
  "(?:not|n't)(?: be| been)? (?:found|available)|(?:does not|doesn't|do not|don't|did not|didn't|no longer) exist" +
  "|no longer (?:exists|available|here)|no such |cannot (?:get|post) /" +
  "|(?:can't|can not|cannot|couldn't|could not) find (?:that|this|the|your|what) ";
const BROKEN =
  "internal server error|server error|bad gateway|gateway time-?out|no healthy upstream|upstream connect error" +
  "|(?:temporarily|currently) unavailable|service unavailable|access (?:is |was )?denied|permission denied|forbidden" +
  "|unauthori[sz]ed|too many requests|rate limit|something went wrong|error (?:has )?occurred" +
  "|application error|under maintenance|just a moment|attention required|checking your browser";
/** How such a line begins: "Oops! 404 - The page you are looking for could not be found" */
const START =
  "(?:(?:oops|sorry|error|http|status|code|we're sorry|we are sorry)\\b[^a-z0-9]*)*(?:[45][0-9]{2}\\b[^a-z0-9]*)?" +
  "(?:error\\b[^a-z0-9]*)?(?:(?:the|this|that|your|requested|page|url|address|resource|file|route|endpoint|site|document" +
  "|path|content|service|website|was|is|could|can|has|been|we|you|are|were|looking|for)\\b[ ,]*)*";
const SAYS_NOT_FOUND = new RegExp(NOT_FOUND);
const SAYS_BROKEN = new RegExp(BROKEN);
const NOT_FOUND_LINE = new RegExp(`^(?:(?:error )?404(?: error)?$|${START}(?:${NOT_FOUND}))`);
const BROKEN_LINE = new RegExp(`^(?:(?:error )?[45][0-9]{2}(?: error)?$|${START}(?:an? |unexpected |unknown )*(?:${BROKEN}))`);
const LOOKS_LIKE_HTML = /^[ \t\r\n]*<(?:!doctype html|html)/;
const PICTURES = ["<img", "<svg", "<video", "<audio", "<canvas", "<table", "<iframe", "<object", "<embed", "<picture"];
const SHORT_TEXT = 200;
const ERROR_PAGE_TEXT = 5_000;

const SOFT_404 = "soft_404: the answer says that something was not found, with a status that says it is good";
const ERROR_PAGE = "error_page: the answer is an error message, with a status that says it is good";
const NO_RESULTS: Refusal = { refundReason: "empty_result", reason: "no_results: the answer holds no result" };
const SAYS_FAILED = "says_failed: the answer itself says that the call failed";
const NAMES_AN_ERROR = "names_an_error: the answer names an error and has no result";
const EMPTY_BODY: Refusal = { refundReason: "empty_result", reason: "empty_body: the answer is empty" };

/** Letters, and not the halves that JavaScript counts. */
const lengthOf = (text: string): number => (text.length > 2 * ERROR_PAGE_TEXT ? text.length : [...text].length);

/** One letter for each code, or a mark where there is none. */
const letterOf = (code: number): string =>
  (code > 0 && code < 0xd800) || (code > 0xdfff && code <= 0x10ffff) ? String.fromCodePoint(code) : "\ufffd";

function readBytes(body: Buffer, coding: Coding): string {
  if (coding === "utf8" || coding === "latin1" || coding === "utf16le") return body.toString(coding);
  if (coding === "utf16be") return Buffer.from(body.subarray(0, body.length & ~1)).swap16().toString("utf16le");
  const letters: string[] = [];
  for (let at = 0; at + 4 <= body.length; at += 4) {
    letters.push(letterOf(coding === "utf32le" ? body.readUInt32LE(at) : body.readUInt32BE(at)));
  }
  return letters.join("");
}

/** The text of a body: by its byte order mark, or else by the charset in its content type. Never an error. */
function decoded(body: Buffer, kind: string): string {
  for (const [mark, coding] of MARKS) {
    if (body.subarray(0, mark.length).equals(Buffer.from(mark))) return readBytes(body.subarray(mark.length), coding);
  }
  // Every other charset in use writes English letters as ASCII does, and these are all that the rules look for.
  return readBytes(body, CODINGS.get(CHARSET.exec(kind)?.[1] ?? "utf-8") ?? "latin1");
}

/** As a reader sees it, in lower case: entities, full-width letters, unseen letters and gaps in one plain form. */
function clean(given: string): string {
  const text = given
    .toLowerCase()
    .replace(ENTITY, (all: string, ten?: string, sixteen?: string, name?: string) =>
      name === undefined ? letterOf(ten === undefined ? parseInt(sixteen ?? "", 16) : Number(ten)) : (ENTITIES.get(name) ?? all),
    )
    .replace(APOSTROPHE, "'")
    .normalize("NFKC");
  return text.replace(UNSEEN, "").replace(APOSTROPHE, "'").replace(GAP, " ").replace(/^ | $/g, "").toLowerCase();
}

/** For a title or a short text: does it, or a part of it as in "Not Found | Shop", begin as an error does? */
function lineProblem(line: string): string | null {
  for (const part of lengthOf(line) <= SHORT_TEXT ? line.split(/ [|\u0096\u0097\u2013\u2014\u00b7-] /) : []) {
    if (NOT_FOUND_LINE.test(part)) return SOFT_404;
    if (BROKEN_LINE.test(part)) return ERROR_PAGE;
  }
  return null;
}

/** For the message of an object that holds nothing else: the words may stand anywhere. */
function messageProblem(message: string): string | null {
  const text = clean(message);
  if (lengthOf(text) > SHORT_TEXT) return null;
  return SAYS_NOT_FOUND.test(text) ? SOFT_404 : SAYS_BROKEN.test(text) ? ERROR_PAGE : null;
}

/** Leaves out everything from `start` to `end`, or to the last letter. One pass, also for a page made to be slow. */
function without(html: string, start: string, end: string): string {
  const kept: string[] = [];
  let at = 0;
  for (let begin = html.indexOf(start); begin >= 0; begin = html.indexOf(start, at)) {
    kept.push(html.slice(at, begin));
    at = html.indexOf(end, begin + start.length);
    if (at < 0) return kept.join("");
  }
  return kept.join("") + html.slice(at);
}

function textOf(html: string): string {
  return clean(html.replace(/<[^<>]*>/g, " "));
}

/** The text of the first element with this name. */
function inside(html: string, name: string): string {
  const begin = html.indexOf(`<${name}`);
  const opened = begin >= 0 ? html.indexOf(">", begin) : -1;
  const end = opened >= 0 ? html.indexOf(`</${name}`, opened) : -1;
  return end >= 0 ? textOf(html.slice(opened + 1, end)) : "";
}

/** `page` in lower case. */
function pageProblem(page: string): Refusal | null {
  const html = without(page.replace(UNSEEN, "").replace(GAP, " "), "<!--", "-->");
  let body = html;
  for (const name of ["title", "script", "style", "noscript", "template"]) {
    body = without(without(body, `<${name}>`, `</${name}`), `<${name} `, `</${name}`);
  }
  const text = textOf(body);
  if (text === "" && !PICTURES.some((tag) => body.includes(tag))) {
    return { refundReason: "empty_result", reason: "empty_page: the page has no content" };
  }
  // A long page is an article about errors rather than an error.
  for (const line of lengthOf(text) <= ERROR_PAGE_TEXT ? [inside(html, "title"), inside(body, "h1"), text] : []) {
    const reason = lineProblem(line);
    if (reason !== null) return { refundReason: "upstream_error", reason };
  }
  return null;
}

/** An answer that is not JSON: is it an error page, or a page without content? Other files are not read. */
function textProblem(response: SellerResponse, kind: string): Refusal | null {
  const body = Buffer.from(response.body);
  if (kind.includes("html") || LOOKS_LIKE_HTML.test(decoded(body.subarray(0, 800), kind).replace(UNSEEN, "").toLowerCase())) {
    return pageProblem(decoded(body, kind).toLowerCase());
  }
  if (!kind.startsWith("text/") || body.byteLength > 4_000) return null;
  const text = decoded(body, kind);
  if (clean(text) === "") return EMPTY_BODY;
  const reason = failure(text) ?? (/^\s*[{[]/.test(text) ? failure(jsonOrNull(text)) : null); // also JSON that is sent as text
  return reason === null ? null : { refundReason: "upstream_error", reason };
}

const MESSAGE_KEYS = ["message", "msg", "detail", "title", "description", "reason"];
const STATUS_KEYS = ["status", "statusCode", "status_code"];
const ERROR_KEYS = new Set([
  ...[...MESSAGE_KEYS, ...STATUS_KEYS, "code"],
  ...["error", "errors", "details", "type", "instance", "path", "method", "timestamp", "time", "success", "ok", "hint"],
  ...["requestId", "request_id", "traceId", "trace_id", "correlationId", "documentation_url"],
]);
const isText = (value: unknown): value is string => typeof value === "string";
/** Fields that say something about the answer and are no answer. */
const META_KEYS = new Set([
  ...["meta", "metadata", "cached", "took", "took_ms", "duration", "duration_ms", "elapsed", "elapsed_ms"],
  ...["version", "api_version", "source", "provider", "server"],
]);
const WRAPPERS = [...DEFAULT_RESULT_KEYS, "response", "output", "body", "payload", "content"];

function jsonOrNull(text: string): unknown {
  try {
    return parseJson(Buffer.from(text), 65_536);
  } catch {
    return null;
  }
}

/** `{"status":404,"message":"Not Found"}`. Only for an object that has no field beside those of an error message. */
function objectProblem(value: JsonObject): string | null {
  if (!Object.keys(value).every((name) => ERROR_KEYS.has(name))) return null;
  const messages = valuesOf(value, MESSAGE_KEYS).filter(isText).filter((text) => text !== "");
  // A code alone can be what was sold, for example an area code. A status that is an error cannot.
  const names = messages.length > 0 || Object.hasOwn(value, "error") ? [...STATUS_KEYS, "code"] : STATUS_KEYS;
  const codes = valuesOf(value, names).filter((code) => typeof code === "number" || isText(code)).map(String);
  if (codes.includes("404") || codes.includes("410")) return SOFT_404;
  for (const text of [...messages, ...valuesOf(value, ["status", "error"]).filter(isText)]) {
    const problem = messageProblem(text);
    if (problem !== null) return problem;
  }
  const broken = codes.some((code) => /^[45][0-9]{2}$/.test(code));
  return broken || (messages.length > 0 && valuesOf(value, ["status"])[0] === "error") ? ERROR_PAGE : null;
}

const saysFailed = (value: JsonObject): boolean => valuesOf(value, ["ok", "success"]).includes(false);

/**
 * For an answer, or a part of one, that is an error and nothing else: a line, an object, or a list of only such.
 *
 * A row of a list may name an error of its own, as in `{"url": ..., "error": "timeout"}`. That can be what was sold.
 */
function failure(value: unknown, row = false, depth = 0): string | null {
  if (isText(value)) {
    const text = clean(value);
    return /^[0-9]+$/.test(text) ? null : lineProblem(text); // 404 alone can be the number that was sold
  }
  if (depth > 10) return null;
  if (Array.isArray(value)) {
    const found = value.filter((inner) => !isEmpty(inner)).map((inner) => failure(inner, true, depth + 1));
    return found.includes(null) ? null : (found[0] ?? null);
  }
  if (!isObject(value)) return null;
  const own = Object.entries(value).filter(([name, inner]) => !ERROR_KEYS.has(name) && !META_KEYS.has(name) && !isEmpty(inner));
  // A text counts only when it stands alone: {"domain": "a.example", "result": "not available"} was sold.
  const parts = own.map(([name, inner]): [string, string | null] => {
    const counts = (typeof inner === "object" && inner !== null) || (own.length === 1 && WRAPPERS.includes(name));
    return [name, counts ? failure(inner, false, depth + 1) : null];
  });
  const results = DEFAULT_RESULT_KEYS.flatMap((key) => parts.filter(([name]) => name === key).map(([, problem]) => problem));
  if (results.includes(null)) return null;
  if (!row || own.length === 0) {
    const problem = objectProblem(value) ?? (saysFailed(value) ? SAYS_FAILED : namesAnError(value) ? NAMES_AN_ERROR : null);
    if (problem !== null) return problem;
  }
  const found = results.length > 0 ? results : parts.map(([, problem]) => problem);
  return found.includes(null) ? null : (found[0] ?? null);
}

function judgeJson(value: unknown, resultKeys: readonly string[] | undefined): Refusal | null {
  const keys = resultKeys ?? DEFAULT_RESULT_KEYS;
  const because = (reason: string): Refusal => ({ refundReason: "upstream_error", reason });
  if (isObject(value)) {
    // Also with results beside it. A door that sells such a yes or no names it in `resultKeys`.
    if (["ok", "success"].some((name) => !keys.includes(name) && valuesOf(value, [name])[0] === false)) {
      return because(objectProblem(value) ?? SAYS_FAILED);
    }
    const chosen = resultKeys !== undefined && resultKeys.length > 0;
    const present = chosen ? named(value, keys) : valuesOf(value, keys);
    const whole = failure(value);
    for (const inner of present) {
      // A text in a field that the seller named is what the seller sells.
      const failed = !chosen ? whole : typeof inner === "object" && inner !== null ? failure(inner) : null;
      if (failed === null && !hasNoResults(inner, keys)) return null;
    }
    const reason = whole ?? (namesAnError(value) ? NAMES_AN_ERROR : null);
    if (reason !== null) return because(reason);
    if (present.length > 0 || chosen) return NO_RESULTS;
  } else {
    const reason = failure(value);
    if (reason !== null) return because(reason);
  }
  return isEmpty(value) ? NO_RESULTS : null;
}

/** For an answer that was found empty: it holds something, but no field named in `resultKeys`. A wrong name? */
export function missesResultKeys(answer: SellerResponse, { resultKeys, maxBodyBytes }: QualityPolicy): boolean {
  if (!resultKeys?.length || answer.refundReason !== undefined || answer.status === 204 || answer.status === 404) return false;
  if (!(answer.contentType ?? "application/json").toLowerCase().includes("json")) return false;
  if (Buffer.from(answer.body).toString("latin1").trim() === "") return false;
  const value = parseJson(answer.body, maxBodyBytes ?? 5_000_000);
  return !isEmpty(value) && named(value, resultKeys).length === 0;
}

/** Checks in a fixed order, so the same answer always gives the same reason. Null: the answer may be charged. */
export function judge(answer: SellerResponse, policy: QualityPolicy, now: Date): Refusal | null {
  checkPolicy(policy);
  const response = readAnswer(answer);
  const maxBody = policy.maxBodyBytes ?? 5_000_000;
  const because = (refundReason: RefundReason, reason: string): Refusal => ({ refundReason, reason });
  if (response.refundReason !== undefined) {
    return because(response.refundReason, "own_check: a check of the seller refused this answer");
  }
  if (response.status === 204 || response.status === 404) {
    return because("empty_result", "nothing_found: there is nothing for this request");
  }
  if (response.status < 200 || response.status >= 300) {
    return because("upstream_error", "error_status: the answer has the status of an error");
  }
  if (response.body.byteLength > maxBody) return because("upstream_error", "too_large: the answer is larger than allowed");
  if (response.degraded === true) {
    return because("degraded_upstream", "degraded: the seller marked the answer as degraded");
  }
  if (/^[ \t\n\r\v\f]*$/.test(Buffer.from(response.body).toString("latin1"))) {
    return EMPTY_BODY;
  }
  const shape = policy.schema === undefined ? null : readSchema(policy.schema);
  const kind = (response.contentType ?? "application/json").toLowerCase();
  let found: Refusal | null;
  let problem: string | null;
  if (kind.includes("json")) {
    let value: unknown;
    try {
      value = parseJson(response.body, maxBody);
    } catch (error) {
      if (error instanceof X402ProofError) return because("upstream_error", "broken_json: the answer is not readable JSON");
      throw error;
    }
    found = judgeJson(value, policy.resultKeys);
    problem = shape === null ? null : schemaProblem(value, shape);
  } else {
    found = textProblem(response, kind);
    problem = shape === null ? null : "not_json: the answer is not JSON";
  }
  if (found !== null) return found;
  if (problem !== null) return because("schema_mismatch", problem);
  if (response.generatedAt === undefined) {
    return because("stale_data", "age_missing: the answer does not say when its data was made");
  }
  const ageMs = now.getTime() - response.generatedAt.getTime();
  if (ageMs < -MAX_FUTURE_SKEW_MS) return because("stale_data", "from_the_future: the data says that it was made later than now");
  // Written this way round, so that a time that is no number counts as too old.
  if (!(ageMs <= policy.maxAgeSeconds * 1000)) return because("stale_data", "too_old: the data is older than the seller stands by");
  return null;
}

/** The reason alone. Null: the answer may be charged. */
export function qualityCheck(answer: SellerResponse, policy: QualityPolicy, now: Date): RefundReason | null {
  return judge(answer, policy, now)?.refundReason ?? null;
}

/**
 * `quarantine_eligible`: broken in a way that no buyer can use. Nothing found, an old answer and a degraded one can be
 * good again at the next call, so they never count against the seller.
 */
export function verdictOf(found: Refusal | null): CrawlVerdict {
  const broken = found?.refundReason === "upstream_error" || found?.refundReason === "schema_mismatch";
  return { verdict: found === null ? "PASS" : "FAIL", reason: found?.reason ?? null, quarantine_eligible: broken };
}

/**
 * For a crawler that already has the answer: the same check as before a payment, and nothing else. No money, no
 * receipt, no call to anybody.
 */
export function crawlVerifyHook(answer: SellerResponse, policy: QualityPolicy, now: Date): CrawlVerdict {
  return verdictOf(judge(answer, policy, now));
}
