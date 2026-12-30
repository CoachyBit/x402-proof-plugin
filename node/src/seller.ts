/**
 * The paid door: 402 first, then the request check, the seller's own work, the quality check and only then the money.
 *
 * 1. no payment, or one whose signed wallet, amount or times do not fit the terms: 402, whatever the body looks like
 * 2. the nonce is claimed until the payment has expired, so a second copy gets 409 and a late copy gets 402
 * 3. the payment service verifies the payment
 * 4. the request itself is checked: 400, nothing charged
 * 5. the handler runs, and qualityCheck decides whether the answer may be charged
 * 6. $0 with a signed reason, or settlement and then a signed receipt
 */
import { randomBytes } from "node:crypto";
import { X402ProofError } from "./errors.ts";
import {
  describeError,
  PAYMENT_HEADER,
  PAYMENT_REQUIRED_HEADER,
  PAYMENT_RESPONSE_HEADER,
  PROOF_HEADER,
  safeHeader,
  sanitizeForLog,
  timingHeaders,
} from "./headers.ts";
import type { SigningKey } from "./jws.ts";
import { canBePaid, isOrigin, matches, PATH, TEXT } from "./patterns.ts";
import {
  judge,
  missesResultKeys,
  readAnswer,
  readPolicy,
  verdictOf,
  type CrawlVerdict,
  type QualityPolicy,
  type Refusal,
  type RefundReason,
  type SellerResponse,
} from "./quality.ts";
import { issueReceipt } from "./receipt.ts";
import { isObject, writeJson } from "./strict-json.ts";
import {
  decodePayment,
  matchTerms,
  MAX_CLOCK_SKEW_SECONDS,
  paymentRequired,
  readTerms,
  timeProblem,
  type PaymentPayload,
  type PaymentTerms,
} from "./terms.ts";

/** A request without any framework. Upper and lower case in header names make no difference. */
export interface HttpRequest {
  readonly method: string;
  readonly path: string;
  readonly query: string;
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly body: Uint8Array;
  /** False when the buyer has hung up. It is asked just before the settlement, and then nothing is charged. */
  readonly connected?: () => boolean;
}

export interface HttpResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
}

/** `unknown` means that the answer did not arrive: the money may have moved. */
export type SettleResult =
  | { readonly state: "settled"; readonly paymentRef: string }
  | { readonly state: "refused" | "unknown" };

/**
 * The seller's payment service. This package never holds a wallet and never moves money itself.
 *
 * `terms` is a copy of the terms of the door, and not the same object. Choose by a field, for example `network`.
 */
export interface PaymentBackend {
  /**
   * True when the signature is good and the payment would settle now, in full, for exactly these terms. Check the
   * signature, the payer's balance, and that the nonce is unused. Wallet, amount and times in `payment` were compared
   * with the terms, but only a good signature makes them true. Anything else than true or false, for example the whole
   * answer of a payment service, counts as a service that failed: 503.
   */
  verify(payment: PaymentPayload, terms: PaymentTerms): Promise<boolean>;
  /**
   * Move the money, then return `{ state: "settled", paymentRef: transaction }`. Say `refused` only when it is certain
   * that no money moved, and `unknown` for everything else. An error, or an answer of another form, counts as
   * `unknown`: the buyer then gets no data, although the money may have moved.
   */
  settle(payment: PaymentPayload, terms: PaymentTerms): Promise<SettleResult>;
}

/** Remembers payments. Use a shared store when more than one process serves the same door. */
export interface NonceStore {
  /** True for the first caller, false for every other. Anything else counts as a store that failed. */
  claim(identifier: string, ttlSeconds: number): Promise<boolean>;
  release(identifier: string): Promise<void>;
}

/** For one process. When it is full it refuses new payments instead of forgetting old ones. */
export class MemoryNonceStore implements NonceStore {
  readonly #until = new Map<string, number>();
  readonly #max: number;
  readonly #clock: () => number;

  constructor(maxEntries = 100_000, clock: () => number = () => performance.now() / 1000) {
    this.#max = maxEntries;
    this.#clock = clock;
  }

  claim(identifier: string, ttlSeconds: number): Promise<boolean> {
    const now = this.#clock();
    if (!Number.isFinite(now) || !Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
      return Promise.reject(new X402ProofError("malformed_input", "a payment is remembered for a time above 0"));
    }
    if ((this.#until.get(identifier) ?? 0) > now) return Promise.resolve(false);
    if (this.#until.size >= this.#max) {
      for (const [key, until] of this.#until) if (until <= now) this.#until.delete(key);
      if (this.#until.size >= this.#max) {
        return Promise.reject(new X402ProofError("nonce_store_full", "too many payments are remembered"));
      }
    }
    this.#until.set(identifier, now + ttlSeconds);
    return Promise.resolve(true);
  }

  release(identifier: string): Promise<void> {
    this.#until.delete(identifier);
    return Promise.resolve();
  }
}

export interface RetryLimits {
  /** Runs of one signed payment. Default: 3. */
  readonly perPayment?: number;
  /** Runs for one wallet. Default: 50. */
  readonly perWallet?: number;
  /** How long each run counts. Default: an hour. */
  readonly windowSeconds?: number;
  readonly maxEntries?: number;
  readonly clock?: () => number;
}

/**
 * How often your code may run for answers that nobody pays for. In memory, so each process counts for itself.
 *
 * A payment that was not charged stays good, and the buyer can send it again. Without a limit, one signature could run a
 * handler that finds nothing as often as somebody likes.
 */
export class RetryLimit {
  readonly #limits: readonly [number, number];
  readonly #window: number;
  readonly #max: number;
  readonly #clock: () => number;
  #free = new Map<string, number[]>();
  readonly #running = new Map<string, number>();

  constructor({ perPayment = 3, perWallet = 50, windowSeconds = 3_600, maxEntries = 100_000, clock }: RetryLimits = {}) {
    if (![perPayment, perWallet, maxEntries].every((n) => Number.isSafeInteger(n) && n >= 1)) {
      throw new X402ProofError("malformed_input", "a retry limit is a whole number above 0");
    }
    if (!Number.isFinite(windowSeconds) || windowSeconds <= 0) {
      throw new X402ProofError("malformed_input", "windowSeconds is a number above 0");
    }
    this.#limits = [perPayment, perWallet];
    this.#window = windowSeconds;
    this.#max = maxEntries;
    this.#clock = clock ?? (() => performance.now() / 1000);
  }

  #recent(key: string, now: number): number[] {
    return (this.#free.get(key) ?? []).filter((at) => at > now - this.#window);
  }

  /** Seconds until this payment may run again. 0: now. */
  wait(payment: string, wallet: string | null): number {
    const now = this.#clock();
    const waits = [payment, wallet].map((key, n) => {
      const limit = this.#limits[n] ?? 1;
      const free = key === null ? [] : this.#recent(key, now);
      // Many calls at once are fine for a wallet whose answers were all paid. For another one they count too.
      const count = free.length === 0 ? 0 : free.length + (this.#running.get(key ?? "") ?? 0);
      return count >= limit ? (free[Math.max(0, free.length - limit)] ?? now) + this.#window - now : 0;
    });
    return Math.max(...waits);
  }

  /** As `wait`. If it is 0, the run has begun, and `finish` has to follow. */
  start(payment: string, wallet: string | null): number {
    const wait = this.wait(payment, wallet);
    if (wait <= 0 && wallet !== null) this.#running.set(wallet, (this.#running.get(wallet) ?? 0) + 1);
    return wait;
  }

  /** The run is over. `free`: certainly not charged. */
  finish(payment: string, wallet: string | null, free: boolean): void {
    const now = this.#clock();
    if (wallet !== null) {
      const left = (this.#running.get(wallet) ?? 1) - 1;
      if (left > 0) this.#running.set(wallet, left);
      else this.#running.delete(wallet);
    }
    for (const key of free ? [payment, wallet] : []) {
      if (key === null) continue;
      if (!this.#free.has(key) && this.#free.size >= this.#max) {
        this.#free = new Map([...this.#free].filter(([, times]) => (times.at(-1) ?? 0) > now - this.#window));
        for (const oldest of this.#free.keys()) {
          if (this.#free.size < this.#max) break;
          this.#free.delete(oldest);
        }
      }
      const times = [...this.#recent(key, now), now];
      this.#free.delete(key); // at the end again
      this.#free.set(key, times);
    }
  }
}

/** One paid endpoint. `validate` returns what is wrong with a request, or null. */
export interface Door {
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly description: string;
  readonly terms: readonly PaymentTerms[];
  readonly quality: QualityPolicy;
  readonly handler: (request: HttpRequest) => Promise<SellerResponse>;
  readonly validate?: (request: HttpRequest) => string | null;
}

export interface GateOptions {
  /** The public address, for example https://seller.example */
  readonly origin: string;
  readonly key: SigningKey;
  readonly backend: PaymentBackend;
  readonly nonces?: NonceStore;
  /** Default: `new RetryLimit()`, so 3 runs for a payment and 50 for a wallet in an hour, if nobody pays for them. */
  readonly retries?: RetryLimit;
  readonly now?: () => Date;
  /**
   * Gets errors of the handler and of the payment service. May be async. Default: one line on stderr. The error is the
   * original one: use `redact` before you write its text anywhere.
   */
  readonly onError?: (where: string, error: unknown) => unknown;
}

function logError(where: string, error: unknown): void {
  process.stderr.write(`x402-proof-plugin ${where}: ${describeError(error)}\n`);
}

/** After these two the money may have moved: the first copy of a payment may have been charged. */
const UNCLEAR = ["settlement_unknown", "payment_already_used"];

function errorAnswer(status: number, code: string, detail?: string): HttpResponse {
  return {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    body: writeJson({ error: code, ...(UNCLEAR.includes(code) ? { charged: null } : { charged: false, zero_burn: true }), detail }),
  };
}

function readProblem(found: unknown): string | null {
  if (found === undefined || found === null || typeof found === "string") return found ?? null;
  // An async validate that fails must not end the process.
  Promise.resolve(found).catch(() => undefined);
  throw new X402ProofError("bad_validate", "validate has to return a text or null");
}

function walletOf(payment: PaymentPayload): string | null {
  const { authorization } = payment.payload;
  const payer = isObject(authorization) ? authorization["from"] : undefined;
  return typeof payer === "string" && payer.length <= 128 ? payer.toLowerCase() : null;
}

function tooMany(wait: number): HttpResponse {
  const detail = "nothing was charged; this payment or wallet had too many $0 answers";
  const answer = errorAnswer(429, "too_many_free_answers", detail);
  return { ...answer, headers: { ...answer.headers, "Retry-After": String(Math.ceil(Math.min(wait, 86_400))) } };
}

/** Everything that is not one of the known answers counts as unknown. */
function readSettlement(value: unknown): SettleResult {
  const { state, paymentRef } = isObject(value) ? value : {};
  if (state === "settled" && typeof paymentRef === "string" && paymentRef !== "") return { state, paymentRef };
  if (state === "refused" || state === "unknown") return { state };
  const forms = '{ state: "settled", paymentRef: transaction }, { state: "refused" } or { state: "unknown" }';
  throw new X402ProofError("malformed_input", `settle has to return ${forms}`);
}

/** The standard confirmation of a settlement. Buyers and the services in between read the transaction in it. */
function paymentResponse(payment: PaymentPayload, terms: PaymentTerms, transaction: string): string {
  if (!matches(TEXT, transaction)) {
    throw new X402ProofError("malformed_input", "the transaction has to be 1 to 512 printable ASCII characters");
  }
  const { authorization } = payment.payload;
  const payer = isObject(authorization) ? authorization["from"] : undefined;
  const named = canBePaid(terms.network, payer, payer) ? { payer } : {};
  return writeJson({ success: true, transaction, network: terms.network, ...named }).toString("base64");
}

export class SellerGate {
  readonly origin: string;
  readonly key: SigningKey;
  readonly #backend: PaymentBackend;
  readonly #nonces: NonceStore;
  readonly #retries: RetryLimit;
  readonly #now: () => Date;
  readonly #onError: (where: string, error: unknown) => unknown;

  constructor(options: GateOptions) {
    if (!isOrigin(options.origin)) {
      const rule = "in lower case, without a default port, a path or a slash or dot at the end";
      throw new X402ProofError("malformed_input", `origin is https://name ${rule}`);
    }
    this.origin = options.origin;
    this.key = options.key;
    this.#backend = options.backend;
    this.#nonces = options.nonces ?? new MemoryNonceStore();
    this.#retries = options.retries ?? new RetryLimit();
    this.#now = options.now ?? (() => new Date());
    this.#onError = options.onError ?? logError;
  }

  #report(where: string, error: unknown): void {
    const failed = () => logError(`onError failed for ${where}`, error);
    try {
      // An async function that fails must not end the process.
      Promise.resolve(this.#onError(where, error)).catch(failed);
    } catch {
      failed();
    }
  }

  /** Answers one request to a paid door. The door is copied first: a change while this runs counts for the next call. */
  async handle(given: Door, request: HttpRequest): Promise<HttpResponse> {
    const door = readDoor(given); // also here, for sellers who use the gate without createApp
    const started = performance.now();
    // The receipt would name the path of the door, and the buyer asked for another one.
    if (request.path !== door.path) return errorAnswer(404, "not_found");
    const raw = headerValue(request, PAYMENT_HEADER) || headerValue(request, "x-payment");
    if (!raw) return this.#challenge(door, "Payment required");
    let payment: PaymentPayload;
    try {
      payment = decodePayment(raw);
    } catch (error) {
      if (error instanceof X402ProofError) return this.#challenge(door, `invalid payment: ${error.code}`);
      throw error;
    }
    const terms = matchTerms(payment, door.terms);
    if (terms === undefined) return this.#challenge(door, "invalid payment: it does not match the terms");
    const problem = timeProblem(payment, terms, this.#now());
    if (problem !== null) return this.#challenge(door, `invalid payment: ${problem}`);
    // The claim outlives the authorization. After that the time check above refuses every late copy.
    const lifetime = Number(payment.validBefore) - this.#now().getTime() / 1000 + 2 * MAX_CLOCK_SKEW_SECONDS;
    let claimed: boolean;
    try {
      const answer: unknown = await this.#nonces.claim(payment.identifier, lifetime);
      if (typeof answer !== "boolean") throw new X402ProofError("malformed_input", "claim has to return true or false");
      claimed = answer;
    } catch (error) {
      this.#report("nonce store; nothing was charged", error);
      return errorAnswer(503, "payment_service_unavailable", "nothing was charged; try again");
    }
    if (!claimed) {
      return errorAnswer(409, "payment_already_used", "this payment may have been charged; do not sign a new one");
    }
    const outcome = { chargedOrUnclear: false, running: false };
    try {
      const wait = this.#retries.wait(payment.identifier, walletOf(payment));
      return wait > 0 ? tooMany(wait) : await this.#serve(door, request, payment, terms, started, outcome);
    } finally {
      if (outcome.running) this.#retries.finish(payment.identifier, walletOf(payment), !outcome.chargedOrUnclear);
      if (!outcome.chargedOrUnclear) await this.#release(payment.identifier);
    }
  }

  async #release(identifier: string): Promise<void> {
    try {
      await this.#nonces.release(identifier);
    } catch (error) {
      this.#report("nonce store, release; the payment stays locked until it expires", error);
    }
  }

  async #serve(
    door: Door,
    request: HttpRequest,
    payment: PaymentPayload,
    terms: PaymentTerms,
    started: number,
    outcome: { chargedOrUnclear: boolean; running: boolean },
  ): Promise<HttpResponse> {
    let verified: boolean;
    try {
      const answer: unknown = await this.#backend.verify(payment, terms);
      if (typeof answer !== "boolean") throw new X402ProofError("malformed_input", "verify has to return true or false");
      verified = answer;
    } catch (error) {
      this.#report("payment service, verify", error);
      return errorAnswer(503, "payment_service_unavailable", "nothing was charged; try again");
    }
    if (!verified) return this.#challenge(door, "invalid payment: refused by the payment service");
    let problem: string | null;
    try {
      problem = readProblem(door.validate?.(request));
    } catch (error) {
      this.#report(`validate of ${door.path}; nothing was charged`, error);
      return errorAnswer(500, "internal_error", "nothing was charged");
    }
    if (problem !== null) return errorAnswer(400, "invalid_request", sanitizeForLog(problem));

    const wait = this.#retries.start(payment.identifier, walletOf(payment)); // only now is the wallet known to be the payer
    if (wait > 0) return tooMany(wait);
    outcome.running = true;
    const handlerStarted = performance.now();
    const precheckMs = handlerStarted - started;
    const answer = await this.#run(door, request);
    const handlerMs = performance.now() - handlerStarted;
    const refusal = this.#judge(door, answer);
    if (refusal !== null) return this.#skip(door, payment, terms, refusal, handlerMs, precheckMs);

    // Nobody would get the answer. The payment stays good, so the buyer can send it again.
    if (request.connected?.() === false) return errorAnswer(499, "client_closed_request", "nothing was charged");

    outcome.chargedOrUnclear = true;
    const settleStarted = performance.now();
    let result: SettleResult;
    try {
      result = readSettlement(await this.#backend.settle(payment, terms));
    } catch (error) {
      this.#report("payment service, settle; the payment stays locked", error);
      result = { state: "unknown" };
    }
    if (result.state === "refused") {
      outcome.chargedOrUnclear = false;
      return this.#challenge(door, "invalid payment: not settled");
    }
    if (result.state !== "settled") {
      return errorAnswer(502, "settlement_unknown", "do not pay again; check the nonce on chain first");
    }
    const headers: Record<string, string> = {
      "Content-Type": answer.contentType ?? "application/json",
      "Cache-Control": "no-store",
      ...timingHeaders(handlerMs, precheckMs, performance.now() - settleStarted),
    };
    try {
      headers[PAYMENT_RESPONSE_HEADER] = paymentResponse(payment, terms, result.paymentRef);
      headers[PROOF_HEADER] = this.#receipt(door, payment, terms, answer.body, answer.generatedAt, result.paymentRef, null);
    } catch (error) {
      // The money has moved, so the buyer gets the answer in any case.
      this.#report("receipt of a settled call; the answer is delivered without one", error);
    }
    return { status: answer.status, headers, body: answer.body };
  }

  async #run(door: Door, request: HttpRequest): Promise<SellerResponse> {
    try {
      const answer = readAnswer(await door.handler(request));
      safeHeader("Content-Type", answer.contentType ?? "application/json");
      return answer;
    } catch (error) {
      this.#report(`handler of ${door.path}; the buyer is not charged`, error);
      return { status: 500, body: new Uint8Array() };
    }
  }

  /**
   * For your own probe: runs the handler and the check of a paid call, and gives `verdict` (PASS, FAIL or UNKNOWN),
   * `reason` and `quarantine_eligible`. $0: no payment is read, verified or settled, no receipt is signed, and the data
   * stays here. `handle` never comes here, so no buyer can. Do not put it behind a public address.
   */
  async crawlVerifyHook(given: Door, request: HttpRequest): Promise<CrawlVerdict> {
    const door = readDoor(given);
    const unknown = (reason: string): CrawlVerdict => ({ verdict: "UNKNOWN", reason, quarantine_eligible: false });
    if (request.path !== door.path) return unknown("wrong_path: not the path of this door");
    let problem: string | null;
    try {
      problem = readProblem(door.validate?.(request));
    } catch (error) {
      this.#report(`validate of ${door.path}, in a probe`, error);
      // A wrong kind of answer is a slip in the seller's code. Nobody pays for it, so it counts for nothing.
      const slip = error instanceof X402ProofError && error.code === "bad_validate";
      return { verdict: "FAIL", reason: "validate_failed: the door cannot check a request", quarantine_eligible: !slip };
    }
    if (problem !== null) return unknown("invalid_request: the door refuses this probe");
    return verdictOf(this.#judge(door, await this.#run(door, request)));
  }

  #judge(door: Door, answer: SellerResponse): Refusal | null {
    try {
      const refusal = judge(answer, door.quality, this.#now());
      if (refusal?.refundReason === "empty_result" && missesResultKeys(answer, door.quality)) {
        const problem = "the answer has none of the fields in resultKeys, so it counts as empty";
        this.#report(`answer of ${door.path}; the buyer is not charged`, new X402ProofError("malformed_input", problem));
      }
      return refusal;
    } catch (error) {
      this.#report(`quality check of ${door.path}; the buyer is not charged`, error);
      return { refundReason: "upstream_error", reason: "not_checked: the answer could not be checked" };
    }
  }

  #receipt(
    door: Door,
    payment: PaymentPayload,
    terms: PaymentTerms,
    body: Uint8Array,
    generatedAt: Date | undefined,
    paymentRef: string | null,
    refundReason: RefundReason | null,
  ): string {
    const now = this.#now();
    return issueReceipt(
      {
        issuer: this.origin,
        resource: door.path,
        orderId: `ord_${randomBytes(12).toString("hex")}`,
        rail: "x402_exact",
        chain: terms.network,
        asset: terms.asset,
        amountAtomic: refundReason === null ? terms.amountAtomic : "0",
        paymentIdentifier: payment.identifier,
        paymentRef,
        generatedAt: refundReason === null ? (generatedAt ?? null) : now, // a $0 notice was made just now
        maxAgeSeconds: door.quality.maxAgeSeconds,
        refundReason,
      },
      body,
      this.key,
      now,
    );
  }

  #skip(
    door: Door,
    payment: PaymentPayload,
    terms: PaymentTerms,
    { refundReason, reason }: Refusal,
    handlerMs: number,
    precheckMs: number,
  ): HttpResponse {
    const body = writeJson({ ok: false, charged: false, zero_burn: true, refund_reason: refundReason, reason });
    return {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        [PROOF_HEADER]: this.#receipt(door, payment, terms, body, undefined, null, refundReason),
        "X-Refund-Reason": refundReason,
        "X-Charged-Usd": "0.000000",
        ...timingHeaders(handlerMs, precheckMs, 0),
      },
      body,
    };
  }

  #challenge(door: Door, error: string): HttpResponse {
    const body = paymentRequired(this.origin + door.path, door.description, door.terms, error);
    return {
      status: 402,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        [PAYMENT_REQUIRED_HEADER]: body.toString("base64"),
      },
      body,
    };
  }
}

function headerValue(request: HttpRequest, wanted: string): string | undefined {
  return Object.entries(request.headers).find(([name]) => name.toLowerCase() === wanted)?.[1];
}

/** A frozen copy of a door that can be used, or an error. The two functions still run as methods of the seller's object. */
export function readDoor(given: Door): Door {
  const { method, path, description, terms, quality, handler, validate } = given;
  if (typeof handler !== "function" || (validate !== undefined && typeof validate !== "function")) {
    throw new X402ProofError("malformed_input", "a door needs a handler, and validate is a function");
  }
  const door: Door = Object.freeze({
    method,
    path,
    description,
    terms: Object.freeze([...terms].map(readTerms)),
    quality: readPolicy(quality),
    handler: (request: HttpRequest) => handler.call(given, request),
    validate: (request: HttpRequest) => validate?.call(given, request) ?? null,
  });
  if (door.terms.length === 0 || !matches(PATH, door.path) || !["GET", "POST"].includes(door.method)) {
    throw new X402ProofError("malformed_input", "a paid door needs GET or POST, a path without a query, and terms");
  }
  if (!/^(?: |[^\p{C}\p{Z}]){1,512}$/u.test(door.description)) {
    throw new X402ProofError("malformed_input", "a description is one line of up to 512 characters");
  }
  return door;
}
