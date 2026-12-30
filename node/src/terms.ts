/** Payment terms of one door and the payment a buyer sends for it (x402 version 2, scheme `exact`). */
import { X402ProofError } from "./errors.ts";
import { ATOMIC, CAIP2, canBePaid, isWhole, matches, onlyNames, TEXT } from "./patterns.ts";
import { isObject, parseObject, withSpelledNumbers, writeJson, type JsonObject } from "./strict-json.ts";

const MAX_PAYMENT_CHARS = 16_384;
export const MAX_CLOCK_SKEW_SECONDS = 60;

/** `name()` and `version()` of USDC, as its contracts give them. A buyer signs them: a wrong one is a bad signature. */
const KNOWN_TOKENS: Readonly<Record<string, readonly [string, string]>> = {
  "eip155:1 0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": ["USD Coin", "2"], // Ethereum
  "eip155:10 0x0b2c639c533813f4aa9d7837caf62653d097ff85": ["USD Coin", "2"], // Optimism
  "eip155:137 0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": ["USD Coin", "2"], // Polygon
  "eip155:480 0x79a02482a880bce3f13e09da970dc34db4cd24d1": ["USDC", "2"], // World Chain
  "eip155:4801 0x66145f38cbac35ca6f1dfb4914df98f1614aea88": ["USDC", "2"], // World Chain Sepolia
  "eip155:8453 0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": ["USD Coin", "2"], // Base
  "eip155:42161 0xaf88d065e77c8cc2239327c5edb3a432268e5831": ["USD Coin", "2"], // Arbitrum
  "eip155:43113 0x5425890298aed601595a70ab815c96711a31bc65": ["USD Coin", "2"], // Avalanche Fuji
  "eip155:43114 0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e": ["USD Coin", "2"], // Avalanche
  "eip155:80002 0x41e94eb019c0762f9bfcf9fb1e58725bfb0e7582": ["USDC", "2"], // Polygon Amoy
  "eip155:84532 0x036cbd53842c5426634e7929541ec2318f3dcf7e": ["USDC", "2"], // Base Sepolia
  "eip155:421614 0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d": ["USD Coin", "2"], // Arbitrum Sepolia
  "eip155:11155111 0x1c7d4b196cb0c7b01d743fbc6116a902379c7238": ["USDC", "2"], // Ethereum Sepolia
};

/**
 * One way to pay: network (CAIP-2), token contract, amount in its smallest unit and the receiving wallet.
 *
 * `assetName` and `assetVersion` are what the token contract answers to `name()` and `version()`. For USDC on the
 * networks in the list above they are filled in. For any other token they are needed.
 */
export interface PaymentTerms {
  readonly network: string;
  readonly asset: string;
  readonly amountAtomic: string;
  readonly payTo: string;
  readonly maxTimeoutSeconds?: number;
  readonly assetName?: string;
  readonly assetVersion?: string;
}

/**
 * `identifier` is the nonce the payer signed, so it can only be used once.
 *
 * `to`, `value`, `validAfter` and `validBefore` come from the signed authorization. The signature itself has not been
 * checked: that is the work of the payment service.
 */
export interface PaymentPayload {
  readonly accepted: JsonObject;
  readonly payload: JsonObject;
  readonly identifier: string;
  readonly to: string;
  readonly value: bigint;
  readonly validAfter: bigint;
  readonly validBefore: bigint;
  readonly raw: string;
}

export function timeoutSeconds(terms: PaymentTerms): number {
  return terms.maxTimeoutSeconds ?? 300;
}

/** Name and version of the token: what the seller says, or what is known. Undefined when neither is there. */
function tokenDomain(terms: PaymentTerms): readonly [string | undefined, string | undefined] {
  const key = `${terms.network} ${String(terms.asset).toLowerCase()}`;
  const known = Object.hasOwn(KNOWN_TOKENS, key) ? KNOWN_TOKENS[key] : undefined;
  return [terms.assetName || known?.[0], terms.assetVersion || known?.[1]];
}

const TERMS_NAMES = ["network", "asset", "amountAtomic", "payTo", "maxTimeoutSeconds", "assetName", "assetVersion"];

/** A frozen copy, so that what a buyer accepted is also what is settled and signed. A field that it would lose is refused. */
export function readTerms(terms: PaymentTerms): PaymentTerms {
  onlyNames(terms, TERMS_NAMES, "terms");
  const { network, asset, amountAtomic, payTo, maxTimeoutSeconds, assetName, assetVersion } = terms;
  const copy = Object.freeze({
    network,
    asset,
    amountAtomic,
    payTo,
    ...(maxTimeoutSeconds === undefined ? {} : { maxTimeoutSeconds }),
    ...(assetName === undefined ? {} : { assetName }),
    ...(assetVersion === undefined ? {} : { assetVersion }),
  });
  checkTerms(copy);
  return copy;
}

function checkTerms(terms: PaymentTerms): void {
  const seconds = timeoutSeconds(terms);
  if (!matches(ATOMIC, terms.amountAtomic) || terms.amountAtomic === "0") {
    throw new X402ProofError("malformed_input", "amountAtomic must be a whole number above 0");
  }
  if (!matches(CAIP2, terms.network)) {
    throw new X402ProofError("malformed_input", "network must be a CAIP-2 id, for example eip155:8453");
  }
  if (!isWhole(seconds, 1) || seconds > 3600) {
    throw new X402ProofError("malformed_input", "maxTimeoutSeconds must be 1 to 3600");
  }
  if (!canBePaid(terms.network, terms.asset, terms.payTo)) {
    const rule = "on an eip155 network 0x and 40 hex characters, and not the zero address";
    throw new X402ProofError(
      "malformed_input",
      `asset and payTo must be the addresses of a token contract and of your wallet: ${rule}`,
    );
  }
  if (!tokenDomain(terms).every((text) => matches(TEXT, text))) {
    const rule = "in printable ASCII: what its contract answers to name() and version()";
    throw new X402ProofError(
      "malformed_input",
      `assetName and assetVersion are needed for a token that is not in the list, ${rule}`,
    );
  }
}

/** The entry in `accepts`, and what a payment service wants as `paymentRequirements`. */
export function termsJson(terms: PaymentTerms): JsonObject {
  const [name, version] = tokenDomain(terms);
  return {
    scheme: "exact",
    network: terms.network,
    asset: terms.asset,
    amount: terms.amountAtomic,
    payTo: terms.payTo,
    maxTimeoutSeconds: timeoutSeconds(terms),
    extra: { name, version },
  };
}

/** The body of a 402. The same bytes go base64 encoded into the PAYMENT-REQUIRED header. */
export function paymentRequired(
  url: string,
  description: string,
  terms: readonly PaymentTerms[],
  error: string,
): Buffer {
  return writeJson({
    x402Version: 2,
    error,
    resource: { url, description, mimeType: "application/json" },
    accepts: terms.map(termsJson),
  });
}

function signedNumber(authorization: JsonObject, name: string): bigint {
  const value = authorization[name];
  if (typeof value === "string" && /^[0-9]{1,78}$/.test(value)) return BigInt(value);
  if (isWhole(value)) return BigInt(value);
  throw new X402ProofError("bad_authorization", "the authorization is not complete");
}

export function decodePayment(header: string): PaymentPayload {
  const raw = Buffer.from(header, "base64");
  if (header.length > MAX_PAYMENT_CHARS || header === "" || raw.toString("base64") !== header) {
    throw new X402ProofError("malformed_input", "payment header is too large or not base64");
  }
  const { x402Version, accepted, payload } = parseObject(raw);
  if (x402Version !== 2 || !isObject(accepted) || !isObject(payload)) {
    throw new X402ProofError("malformed_input", "payment is not an x402 version 2 payload");
  }
  const authorization = payload["authorization"];
  const nonce = isObject(authorization) ? authorization["nonce"] : undefined;
  if (!isObject(authorization) || !matches(/^0x[0-9a-fA-F]{64}$/, nonce)) {
    throw new X402ProofError("missing_nonce", "payment has no EIP-3009 nonce");
  }
  const to = authorization["to"];
  if (typeof to !== "string") throw new X402ProofError("bad_authorization", "the authorization is not complete");
  const spelled = (withSpelledNumbers(raw)["payload"] as JsonObject)["authorization"] as JsonObject;
  return Object.freeze({
    accepted,
    payload,
    identifier: nonce.toLowerCase(),
    to,
    value: signedNumber(spelled, "value"),
    validAfter: signedNumber(spelled, "validAfter"),
    validBefore: signedNumber(spelled, "validBefore"),
    raw: header,
  });
}

/** The offer that this payment names exactly, with the same wallet and amount in the authorization. */
export function matchTerms(payment: PaymentPayload, terms: readonly PaymentTerms[]): PaymentTerms | undefined {
  const { scheme, network, amount, asset, payTo } = payment.accepted;
  if (scheme !== "exact" || typeof asset !== "string" || typeof payTo !== "string") return undefined;
  return terms.find(
    (t) =>
      network === t.network &&
      amount === t.amountAtomic &&
      asset.toLowerCase() === t.asset.toLowerCase() &&
      payTo.toLowerCase() === t.payTo.toLowerCase() &&
      payment.to.toLowerCase() === t.payTo.toLowerCase() &&
      payment.value === BigInt(t.amountAtomic),
  );
}

/** Why the signed times do not fit, or null. A payment that is valid for too long could be replayed for too long. */
export function timeProblem(payment: PaymentPayload, terms: PaymentTerms, now: Date): string | null {
  const seconds = now.getTime() / 1000;
  if (!Number.isFinite(seconds)) return "the time is not known";
  if (Number(payment.validBefore) <= seconds) return "the payment has expired";
  if (Number(payment.validBefore) > seconds + timeoutSeconds(terms) + MAX_CLOCK_SKEW_SECONDS) {
    return "the payment is valid for longer than maxTimeoutSeconds";
  }
  return Number(payment.validAfter) > seconds + MAX_CLOCK_SKEW_SECONDS ? "the payment is not valid yet" : null;
}
