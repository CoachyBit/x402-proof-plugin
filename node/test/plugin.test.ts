import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import * as x from "../src/index.ts";
import { b64uDecode, b64uEncode, RECEIPT_TYP, signClaims, verifyClaims } from "../src/jws.ts";
import { parseJson, type JsonObject } from "../src/strict-json.ts";

const NOW = new Date("2026-01-02T03:04:05Z");
const SECONDS = NOW.getTime() / 1000;
const ORIGIN = "https://seller.example";
const TERMS: x.PaymentTerms = {
  network: "eip155:84532",
  asset: `0x${"ab".repeat(20)}`,
  amountAtomic: "10000",
  payTo: `0x${"cd".repeat(20)}`,
  assetName: "USD Coin",
  assetVersion: "2",
};
const newKey = (kid = "test-key-1"): x.SigningKey => new x.SigningKey(kid, generateKeyPairSync("ed25519").privateKey);
const KEY = newKey();
const KEYS = x.readJwks(x.jwksDocument(ORIGIN, [KEY]));
const code = (wanted: string) => (error: unknown) => error instanceof x.X402ProofError && error.code === wanted;

function forge(header: JsonObject, claims: JsonObject = { n: 1 }, signer: x.SigningKey | null = KEY): string {
  const input = [header, claims].map((part) => b64uEncode(Buffer.from(JSON.stringify(part)))).join(".");
  return `${input}.${b64uEncode(signer ? signer.sign(Buffer.from(input)) : Buffer.alloc(64, 1))}`;
}
const header = (more: JsonObject = {}): JsonObject => ({ alg: "EdDSA", kid: KEY.kid, typ: RECEIPT_TYP, ...more });

test("jws: every other alg is refused, even with a good signature", () => {
  assert.deepEqual(verifyClaims(signClaims({ n: 1 }, KEY), KEYS), { kid: KEY.kid, claims: { n: 1 } });
  for (const alg of ["none", "None", "NONE", "nOnE", "eddsa", "EDDSA", "HS256", "", null, 1, ["EdDSA"]]) {
    assert.throws(() => verifyClaims(forge(header({ alg })), KEYS), code("alg_rejected"));
  }
  assert.throws(() => verifyClaims(forge(header({ alg: "none" }), { n: 1 }, null), KEYS), code("alg_rejected"));
});

test("jws: keys from the token itself are refused", () => {
  const own = newKey("own");
  const extras: JsonObject = { jwk: own.publicJwk(), jku: "https://evil.example/k", x5u: "x", x5c: [], crit: ["b64"], b64: false };
  for (const [name, value] of Object.entries(extras)) {
    assert.throws(() => verifyClaims(forge(header({ [name]: value }), { n: 1 }, own), KEYS), code("header_rejected"));
  }
  assert.throws(() => verifyClaims(signClaims({ n: 1 }, own), KEYS), code("unknown_kid"));
  assert.throws(() => verifyClaims(signClaims({ n: 1 }, newKey(KEY.kid)), KEYS), code("bad_signature"));
  assert.throws(() => verifyClaims(signClaims({ n: 1 }, KEY, "JWT"), KEYS), code("typ_rejected"));
});

test("jws: malformed tokens and other spellings are refused", () => {
  for (const token of ["", "a.b", "a.b.c.d", "..", "a b.c.d", "x".repeat(9000)]) {
    assert.throws(() => verifyClaims(token, KEYS), x.X402ProofError);
  }
  assert.equal(b64uDecode("QQ").toString(), "A");
  for (const other of ["QR", "QQ==", "Q", "Q+", "QQ\n", ""]) assert.throws(() => b64uDecode(other), x.X402ProofError);
});

test("json: duplicate names are found and good JSON is left alone", () => {
  for (const bad of ['{"a":1,"a":2}', '{"a":{"b":1,"\\u0062":2}}', '[{"x":[1,{"y":1}],"x":2}]']) {
    assert.throws(() => parseJson(Buffer.from(bad)), code("duplicate_json_name"));
  }
  for (const good of ['{"a":"a","b":["a","a"],"c":{"a":1}}', '["a,b","{",{"}\\"":1,"]":2}]', '[[],{},{"a":[]}]', "1"]) {
    assert.deepEqual(parseJson(Buffer.from(good)), JSON.parse(good));
  }
  for (const bad of [`${"[".repeat(201)}${"]".repeat(201)}`, "[1e999]", `[${"9".repeat(4400)}]`]) {
    assert.throws(() => parseJson(Buffer.from(bad)), x.X402ProofError);
  }
  parseJson(Buffer.from(`${"[".repeat(200)}${"]".repeat(200)}`));
  assert.throws(() => parseJson(Buffer.from([0x22, 0xff, 0x22])), code("malformed_input"));
});

test("jwks: private keys, doubles and size are refused, other key types are skipped", () => {
  const pub = KEY.publicJwk();
  const read = (...keys: JsonObject[]) => x.readJwks(Buffer.from(JSON.stringify({ keys })));
  assert.throws(() => read({ ...pub, d: "AA" }), code("private_key_in_jwks"));
  assert.throws(() => read(pub, pub), code("bad_jwks"));
  assert.throws(() => read({ ...pub, x: "AA" }), code("bad_jwks"));
  assert.throws(() => read(), code("bad_jwks"));
  assert.throws(() => read({ ...pub, note: "x".repeat(70_000) }), code("too_large"));
  assert.throws(() => read({ ...pub, alg: null }), code("bad_jwks"));
  assert.throws(() => read({ ...pub, use: null }), code("bad_jwks"));
  assert.deepEqual([...read({ kty: "RSA", kid: "r" }, pub).keys()], [KEY.kid]);
  assert.throws(() => new x.SigningKey("k", generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey), code("wrong_key_type"));
  assert.ok(!x.jwksDocument(ORIGIN, [KEY]).includes('"d"'));
});

interface Vector {
  readonly expect: "accept" | "reject";
  readonly code: string | null;
  readonly now: string;
  readonly body: string;
  readonly receipt: string;
  readonly amount_atomic: string;
  readonly refund_reason: string | null;
}

test("vectors: the frozen set gives the same result as in Python", () => {
  const folder = new URL("../../docs/examples/", import.meta.url);
  const keys = x.readJwks(readFileSync(new URL("jwks.json", folder)));
  const names = readdirSync(folder).filter((name) => name.endsWith(".vector.json"));
  assert.equal(names.length, 24);
  for (const name of names) {
    const v = JSON.parse(readFileSync(new URL(name, folder), "utf8")) as Vector;
    const run = () => x.verifyReceipt(v.receipt, keys, { body: Buffer.from(v.body), now: new Date(v.now) });
    if (v.expect === "accept") {
      const got = run();
      assert.deepEqual([got.amountAtomic, got.refundReason], [v.amount_atomic, v.refund_reason], name);
    } else {
      assert.throws(run, code(v.code ?? ""), name);
    }
  }
});

const BODY = Buffer.from('{"results":[1]}');
const PAID: x.ReceiptInput = {
  issuer: ORIGIN,
  resource: "/weather",
  orderId: "ord_1",
  rail: "x402_exact",
  chain: TERMS.network,
  asset: TERMS.asset,
  amountAtomic: "10000",
  paymentIdentifier: `0x${"22".repeat(32)}`,
  paymentRef: `0x${"11".repeat(32)}`,
  generatedAt: NOW,
  maxAgeSeconds: 300,
  refundReason: null,
};

test("receipt: body, claims, age and expectations", () => {
  const token = x.issueReceipt(PAID, BODY, KEY, NOW);
  const later = (seconds: number) => new Date(NOW.getTime() + seconds * 1000);
  assert.equal(x.verifyReceipt(token, KEYS, { body: BODY, now: later(360) }).amountAtomic, "10000");
  assert.throws(() => x.verifyReceipt(token, KEYS, { body: Buffer.from("{}"), now: NOW }), code("payload_mismatch"));
  assert.throws(() => x.verifyReceipt(token, KEYS, { body: BODY, now: later(361) }), code("expired"));
  assert.throws(() => x.verifyReceipt(token, KEYS, { body: BODY, now: later(-61) }), code("from_the_future"));
  const expectations = {
    issuer: "issuer_mismatch",
    resource: "resource_mismatch",
    chain: "chain_mismatch",
    asset: "asset_mismatch",
    amountAtomic: "amount_atomic_mismatch",
    paymentIdentifier: "payment_identifier_mismatch",
  };
  for (const [name, wanted] of Object.entries(expectations)) {
    const check = (value: string) => x.verifyReceipt(token, KEYS, { body: BODY, now: NOW, expected: { [name]: value } });
    check(PAID[name as keyof x.Expected]);
    assert.throws(() => check("other"), code(wanted));
  }
});

test("receipt: well-signed nonsense is refused, contradicting input is not signed", () => {
  const { claims } = verifyClaims(x.issueReceipt(PAID, BODY, KEY, NOW), KEYS);
  const change = (part: string, more: JsonObject) => signClaims({ ...claims, [part]: { ...(claims[part] as JsonObject), ...more } }, KEY);
  const bad = [
    signClaims({ ...claims, iat: "1" }, KEY),
    signClaims({ ...claims, proof_of_data: [] }, KEY),
    change("proof_of_payment", { amount_atomic: 10000 }),
    change("proof_of_payment", { amount_atomic: "0" }),
    change("proof_of_sale", { refund_reason: "because" }),
    change("proof_of_sale", { refund_reason: "empty_result" }),
    change("proof_of_data", { generated_at: "2026-02-30T00:00:00Z" }),
    change("proof_of_data", { generated_at: "2026-01-02T03:04:05+02:00" }),
    change("proof_of_data", { payload_sha256: "A".repeat(64) }),
    change("proof_of_data", { max_age_seconds: 0.5 }),
    change("proof_of_payment", { rail: undefined }),
    change("proof_of_payment", { chain: undefined }),
    change("proof_of_payment", { asset: undefined }),
    change("proof_of_payment", { payment_ref: undefined }),
    change("proof_of_sale", { settled_at: undefined }),
  ];
  for (const token of bad) {
    assert.throws(
      () => x.verifyReceipt(token, KEYS, { body: BODY, now: NOW }),
      (error) => error instanceof x.X402ProofError && ["bad_claim", "missing_claim"].includes(error.code),
    );
  }
  const inputs: Partial<x.ReceiptInput>[] = [{ amountAtomic: "0" }, { paymentRef: null }, { paymentRef: "a\nb" }, { orderId: "a\nb" }, { chain: "base" }, { maxAgeSeconds: 1.5 }];
  for (const more of inputs) assert.throws(() => x.issueReceipt({ ...PAID, ...more }, BODY, KEY, NOW), code("malformed_input"));
});

test("refund reasons: the shared schema and refused values give the same result as in Python", () => {
  const read = (name: string) => JSON.parse(readFileSync(new URL(`../../docs/schemas/${name}`, import.meta.url), "utf8")) as JsonObject;
  const values = read("refund-reason.schema.json")["enum"] as string[];
  const refused = read("refund-reason.refused.json")["refused"] as unknown[];
  assert.deepEqual([...x.REFUND_REASONS], values);
  assert.ok(values.length === 6 && refused.length >= 20);
  const free = { ...PAID, amountAtomic: "0", paymentRef: null };
  const issue = (refundReason: unknown) => x.issueReceipt({ ...free, refundReason } as x.ReceiptInput, BODY, KEY, NOW);
  const { claims } = verifyClaims(issue("empty_result"), KEYS);
  const signedWith = (refund_reason: unknown) =>
    signClaims({ ...claims, proof_of_sale: { ...(claims["proof_of_sale"] as JsonObject), refund_reason } }, KEY);
  const check = (token: string) => x.verifyReceipt(token, KEYS, { body: BODY, now: NOW }).refundReason;
  for (const value of values) {
    assert.deepEqual([x.readRefundReason(value), check(issue(value)), check(signedWith(value))], [value, value, value]);
  }
  for (const value of refused) {
    const label = JSON.stringify(value);
    assert.throws(() => x.readRefundReason(value), code("bad_refund_reason"), label);
    assert.throws(() => issue(value), code("bad_refund_reason"), label);
    assert.throws(() => check(signedWith(value)), code("bad_claim"), label);
  }
  assert.throws(() => issue(undefined), code("bad_refund_reason"));
});

test("receipt: an unknown age is left out", () => {
  const token = x.issueReceipt({ ...PAID, generatedAt: null }, BODY, KEY, NOW);
  assert.deepEqual(Object.keys(verifyClaims(token, KEYS).claims["proof_of_data"] as JsonObject), ["payload_sha256"]);
  assert.equal(x.verifyReceipt(token, KEYS, { body: BODY, now: new Date("2030-01-01") }).generatedAt, null);
});

test("headers: no value can start a new line", () => {
  for (const bad of ["a\r\nSet-Cookie: x=1", "a\nb", "a\n", "a\0b", "caf\u00e9", "a\u2028b"]) {
    assert.throws(() => x.safeHeader("X-Test", bad), code("unsafe_header"));
    assert.throws(() => x.safeHeader(bad, "x"), code("unsafe_header"));
  }
  assert.ok(!/[\r\n\x1b]/.test(x.sanitizeForLog("ok\r\n\x1b[31mERROR forged")));
  for (const bad of [-1, Number.NaN, Number.POSITIVE_INFINITY]) assert.throws(() => x.timingHeaders(bad, 0, 0));
});

test("quality: the same answer always gives the same reason", () => {
  const ago = (seconds: number) => new Date(NOW.getTime() - seconds * 1000);
  const answer = (body: string, more: Partial<x.SellerResponse> = {}): x.SellerResponse => ({
    status: 200,
    body: Buffer.from(body),
    generatedAt: NOW,
    ...more,
  });
  const cases: [x.SellerResponse, x.RefundReason | null][] = [
    [answer('{"results":[1]}'), null],
    [answer('{"results":[],"items":[2]}'), null],
    [answer('{"results":0}'), null],
    [answer("plain", { contentType: "text/plain" }), null],
    [answer("", { contentType: "text/plain", body: Buffer.from([0xa0]) }), null],
    [answer(`{"results":${"[".repeat(200)}1${"]".repeat(200)}}`), "upstream_error"],
    [answer("", { status: 204 }), "empty_result"],
    [answer(" \n"), "empty_result"],
    [answer("null"), "empty_result"],
    [answer('{"results":[],"data":{}}'), "empty_result"],
    [answer('{"results":[1]}', { status: 500 }), "upstream_error"],
    [answer("", { status: 302 }), "upstream_error"],
    [answer('{"results":'), "upstream_error"],
    [answer("[1]", { degraded: true }), "degraded_upstream"],
    [answer("[1]", { generatedAt: ago(60) }), null],
    [answer("[1]", { generatedAt: ago(61) }), "stale_data"],
    [answer("[1]", { generatedAt: ago(-61) }), "stale_data"],
    [answer("[1]", { generatedAt: new Date(Number.NaN) }), "stale_data"],
    ...x.REFUND_REASONS.map((reason): [x.SellerResponse, x.RefundReason] => [answer("[1]", { refundReason: reason }), reason]),
    [answer("", { status: 500, refundReason: "schema_mismatch" }), "schema_mismatch"],
  ];
  for (const [given, reason] of cases) assert.equal(x.qualityCheck(given, { maxAgeSeconds: 60 }, NOW), reason);
  const six = ["empty_result", "degraded_upstream", "stale_data", "upstream_error", "schema_mismatch", "unsafe_quote"];
  assert.deepEqual([...x.REFUND_REASONS], six);
});

function paymentHeader(accepted: JsonObject = {}, nonce = `0x${randomBytes(32).toString("hex")}`, signed: JsonObject = {}): string {
  const terms = { scheme: "exact", network: TERMS.network, asset: TERMS.asset, amount: "10000", payTo: TERMS.payTo };
  const authorization = {
    from: `0x${"ee".repeat(20)}`,
    to: TERMS.payTo,
    value: TERMS.amountAtomic,
    validAfter: "0",
    validBefore: String(SECONDS + 300),
    nonce,
    ...signed,
  };
  const doc = { x402Version: 2, accepted: { ...terms, ...accepted }, payload: { signature: "0x00", authorization } };
  return Buffer.from(JSON.stringify(doc)).toString("base64");
}

interface Shop {
  readonly calls: string[];
  readonly errors: string[];
  readonly options: x.AppOptions;
  call(payment?: string, body?: string): Promise<x.HttpResponse>;
}

function makeShop(handler?: x.Door["handler"], settle?: () => Promise<x.SettleResult>): Shop {
  const calls: string[] = [];
  const errors: string[] = [];
  const gate = new x.SellerGate({
    origin: ORIGIN,
    key: KEY,
    now: () => NOW,
    onError: (where) => errors.push(where),
    backend: {
      verify: () => Promise.resolve(calls.push("verify") > 0),
      settle: () => {
        calls.push("settle");
        return settle ? settle() : Promise.resolve({ state: "settled", paymentRef: `0x${"11".repeat(32)}` });
      },
    },
  });
  const door: x.Door = {
    method: "POST",
    path: "/ask",
    description: "Answers one question.",
    terms: [TERMS],
    quality: { maxAgeSeconds: 3600 },
    handler: handler ?? (() => Promise.resolve({ status: 200, body: BODY, generatedAt: NOW })),
    validate: ({ body }) => (Buffer.from(body).toString().startsWith("{}") ? null : "bad body\r\nX-Evil: 1"),
  };
  const options = { gate, doors: [door], service: { name: "Example", version: "1.0.0", origin: ORIGIN, description: "Sells examples." } };
  const app = x.createApp(options);
  const call = (payment?: string, body = "{}") =>
    app({ method: "POST", path: "/ask", query: "", headers: { "payment-signature": payment }, body: Buffer.from(body) });
  return { calls, errors, options, call };
}

test("seller: 402 before 400, then 400 for free, then one paid answer with a receipt that fits", async () => {
  const shop = makeShop();
  const unpaid = await shop.call(undefined, "broken");
  assert.deepEqual([unpaid.status, shop.calls], [402, []]);
  assert.deepEqual(JSON.parse(Buffer.from(unpaid.headers["PAYMENT-REQUIRED"] ?? "", "base64").toString()), JSON.parse(Buffer.from(unpaid.body).toString()));
  const payment = paymentHeader();
  const broken = await shop.call(payment, "broken");
  assert.equal(broken.status, 400);
  assert.ok(!Buffer.from(broken.body).includes("\r\n"));
  const paid = await shop.call(payment);
  assert.equal(paid.status, 200);
  const receipt = x.verifyReceipt(paid.headers["X-x402-Proof"] ?? "", KEYS, {
    body: paid.body,
    now: NOW,
    expected: { issuer: ORIGIN, resource: "/ask", chain: TERMS.network, asset: TERMS.asset, amountAtomic: "10000" },
  });
  assert.equal(receipt.refundReason, null);
  const copy = await shop.call(payment);
  assert.equal(copy.status, 409);
  assert.equal((JSON.parse(Buffer.from(copy.body).toString()) as JsonObject)["charged"], null);
  assert.deepEqual(shop.calls, ["verify", "verify", "settle"]);
});

test("seller: payments that do not fit reach no one", async () => {
  const changes: JsonObject[] = [{ amount: "9999" }, { amount: 10000 }, { asset: "0x99" }, { network: "eip155:1" }, { payTo: "0x99" }, { scheme: "upto" }];
  const signed: JsonObject[] = [
    { to: `0x${"99".repeat(20)}` },
    { to: null },
    { value: "1" },
    { value: null },
    { validBefore: null },
    { validBefore: String(SECONDS) },
    { validBefore: String(SECONDS + 1_000_000) },
    { validAfter: String(SECONDS + 61) },
    { validAfter: "soon" },
  ];
  const headers = [...changes.map((c) => paymentHeader(c)), ...signed.map((s) => paymentHeader({}, undefined, s))];
  for (const header of ["%%%", "e30=", paymentHeader({}, "0x12"), "A".repeat(20_000), ...headers]) {
    const shop = makeShop();
    assert.deepEqual([(await shop.call(header)).status, shop.calls], [402, []]);
  }
});

test("seller: a bad answer costs nothing and says why", async () => {
  const cases: [x.Door["handler"], x.RefundReason][] = [
    [() => Promise.resolve({ status: 200, body: Buffer.from("[]") }), "empty_result"],
    [() => Promise.resolve({ status: 200, body: BODY, degraded: true }), "degraded_upstream"],
    [() => Promise.resolve({ status: 200, body: BODY, generatedAt: new Date(0) }), "stale_data"],
    [() => Promise.reject(new Error("down")), "upstream_error"],
    [() => Promise.resolve({ status: 200, body: BODY, refundReason: "schema_mismatch" }), "schema_mismatch"],
    [() => Promise.resolve({ status: 200, body: BODY, refundReason: "unsafe_quote" }), "unsafe_quote"],
    [() => Promise.resolve({ status: 200, body: BODY, contentType: "a\r\nX-Evil: 1" }), "upstream_error"],
    ...[null, "text", { status: "200", body: BODY }, { status: 200, body: "text" }, { status: 200 }, ...["because", "SCHEMA_MISMATCH", "unsafe_quote ", "", 0, null, true, ["schema_mismatch"]].map((refundReason) => ({ status: 200, body: BODY, refundReason }))].map(
      (bad): [x.Door["handler"], x.RefundReason] => [() => Promise.resolve(bad as x.SellerResponse), "upstream_error"],
    ),
  ];
  for (const [handler, reason] of cases) {
    const shop = makeShop(handler);
    const answer = await shop.call(paymentHeader());
    assert.deepEqual([answer.status, answer.headers["X-Refund-Reason"], shop.calls], [200, reason, ["verify"]]);
    const receipt = x.verifyReceipt(answer.headers["X-x402-Proof"] ?? "", KEYS, { body: answer.body, now: NOW });
    assert.deepEqual([receipt.amountAtomic, receipt.refundReason], ["0", reason]);
  }
});

test("seller: an unclear settlement stays locked, a refused one can be sent again, parallel copies settle once", async () => {
  const unusable = [{ state: "unknown" }, { state: "pending" }, { state: "settled", paymentRef: "" }, null, true];
  const settles = unusable.map((value) => () => Promise.resolve(value as x.SettleResult));
  for (const settle of [...settles, () => Promise.reject(new Error("timeout"))]) {
    const shop = makeShop(undefined, settle);
    const payment = paymentHeader();
    const answer = await shop.call(payment);
    assert.equal(answer.status, 502);
    assert.equal((JSON.parse(Buffer.from(answer.body).toString()) as JsonObject)["charged"], null);
    assert.equal((await shop.call(payment)).status, 409);
  }
  const refused = makeShop(undefined, () => Promise.resolve({ state: "refused" }));
  const again = paymentHeader();
  assert.deepEqual([(await refused.call(again)).status, (await refused.call(again)).status], [402, 402]);
  const shop = makeShop();
  const payment = paymentHeader();
  const all = await Promise.all(Array.from({ length: 8 }, () => shop.call(payment)));
  assert.deepEqual(all.map((r) => r.status).sort(), [200, ...Array<number>(7).fill(409)]);
});

test("seller: a paid answer is delivered even when no receipt can be made", async () => {
  const shop = makeShop(undefined, () => Promise.resolve({ state: "settled", paymentRef: "bad\nref" }));
  const answer = await shop.call(paymentHeader());
  assert.deepEqual([answer.status, "X-x402-Proof" in answer.headers, shop.errors.length], [200, false, 1]);
});

test("seller: a broken error function does not cost the answer", async () => {
  const { options } = makeShop(undefined, () => Promise.resolve({ state: "settled", paymentRef: "bad\nref" }));
  const onError = () => {
    throw new Error("disk full");
  };
  const backend: x.PaymentBackend = {
    verify: () => Promise.resolve(true),
    settle: () => Promise.resolve({ state: "settled", paymentRef: "bad\nref" }),
  };
  const gate = new x.SellerGate({ origin: ORIGIN, key: KEY, now: () => NOW, onError, backend });
  const app = x.createApp({ ...options, gate });
  const headers = { "payment-signature": paymentHeader() };
  const answer = await app({ method: "POST", path: "/ask", query: "", headers, body: Buffer.from("{}") });
  assert.equal(answer.status, 200);
});

interface Shared {
  readonly origins: [string, boolean][];
  readonly numbers: [string, string, boolean][];
}
const SHARED = JSON.parse(readFileSync(new URL("../../docs/examples/addresses.json", import.meta.url), "utf8")) as Shared;

test("seller: a signed number is whole or a text, the same as in Python", async () => {
  assert.ok(SHARED.numbers.length > 15 && SHARED.origins.length > 40);
  for (const [name, written, fits] of SHARED.numbers) {
    const raw = Buffer.from(paymentHeader({}, undefined, { [name]: "HERE" }), "base64").toString().replace('"HERE"', written);
    const shop = makeShop();
    const answer = await shop.call(Buffer.from(raw).toString("base64"));
    assert.deepEqual([answer.status, shop.calls], fits ? [200, ["verify", "settle"]] : [402, []], `${name} ${written}`);
    if (!fits) assert.match(Buffer.from(answer.body).toString(), /invalid payment: bad_authorization/);
  }
});

test("seller: unusable settings are refused at the start", () => {
  const { options } = makeShop();
  const [door] = options.doors;
  assert.ok(door);
  const refused = (more: Partial<x.Door>) =>
    assert.throws(() => x.createApp({ ...options, doors: [{ ...door, ...more }] }), code("malformed_input"));
  for (const path of ["ask", "/a b", "/a%20b", "/a?b", "/a#b", "/\r\nX: 1"]) refused({ path });
  for (const maxAgeSeconds of [1.5, -1, Number.NaN]) refused({ quality: { maxAgeSeconds } });
  const terms: Partial<x.PaymentTerms>[] = [{ network: "base" }, { asset: "a\nb" }, { payTo: "" }, { amountAtomic: "0" }, { maxTimeoutSeconds: 60.5 }];
  for (const more of terms) refused({ terms: [{ ...TERMS, ...more }] });
  refused({ description: "two\nlines" });
  assert.throws(() => x.createApp({ ...options, doors: [door, door] }), code("malformed_input"));
  const backend: x.PaymentBackend = { verify: () => Promise.resolve(true), settle: () => Promise.resolve({ state: "unknown" }) };
  for (const [origin, fits] of SHARED.origins) {
    const make = () => new x.SellerGate({ origin, key: KEY, backend });
    if (fits) assert.equal(make().origin, origin);
    else assert.throws(make, code("malformed_input"), JSON.stringify(origin));
  }
});

test("nonce store: forgets only what is over", async () => {
  let clock = 0;
  const store = new x.MemoryNonceStore(2, () => clock);
  assert.deepEqual([await store.claim("a", 10), await store.claim("b", 20), await store.claim("a", 10)], [true, true, false]);
  await assert.rejects(store.claim("c", 10), code("nonce_store_full"));
  clock = 11;
  assert.deepEqual([await store.claim("c", 10), await store.claim("b", 1)], [true, false]);
});

test("http: documents, doors, limits and methods over a real local server", async (t) => {
  const server = createServer(x.createListener({ ...makeShop().options, maxBodyBytes: 100 }));
  await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const ask = (path: string, init: RequestInit = {}) => fetch(base + path, { ...init, signal: AbortSignal.timeout(5000) });
  const [one, two] = await Promise.all(["/.well-known/x402", "/.well-known/x402.json"].map(async (p) => (await ask(p)).text()));
  assert.equal(one, two);
  assert.equal(x.readJwks(Buffer.from(await (await ask("/.well-known/jwks.json")).arrayBuffer())).size, 1);
  const paid = await ask("/ask?x=1", { method: "POST", body: "{}", headers: { "PAYMENT-SIGNATURE": paymentHeader() } });
  assert.equal(paid.status, 200);
  x.verifyReceipt(paid.headers.get("x-x402-proof") ?? "", KEYS, { body: new Uint8Array(await paid.arrayBuffer()), now: NOW });
  const statuses = await Promise.all([
    ask("/ask", { method: "POST" }),
    ask("/ask", { method: "POST", body: "x".repeat(101) }),
    ask("/ask"),
    ask("/nothing"),
    ask("/openapi.json", { method: "DELETE" }),
    ask("/%61sk", { method: "POST", body: "{}", headers: { "PAYMENT-SIGNATURE": paymentHeader() } }),
  ]);
  assert.deepEqual(statuses.map((r) => r.status), [402, 413, 405, 404, 405, 404]);
});

const REASON = "X-Refund-Reason";
/** For values that the types refuse, but that plain JavaScript can still send. */
const answers = (value: unknown): x.Door["handler"] => () => Promise.resolve(value as x.SellerResponse);
const good = { status: 200, body: BODY };

test("hardening: what a handler changes after the check is not charged and not delivered", async () => {
  const body = Buffer.from('{"results":[1]}');
  const live: Record<string, unknown> = { status: 200, body, contentType: "application/json", generatedAt: new Date(NOW) };
  const shop = makeShop(answers(live), async () => {
    body.fill(0);
    (live["generatedAt"] as Date).setTime(0);
    Object.assign(live, { status: 503, body: Buffer.from(""), contentType: "a\r\nX-Evil: 1", degraded: true, refundReason: "degraded_upstream" });
    return Promise.resolve({ state: "settled", paymentRef: "0x11" });
  });
  const answer = await shop.call(paymentHeader());
  assert.deepEqual([answer.status, Buffer.from(answer.body).toString(), answer.headers["Content-Type"]], [200, '{"results":[1]}', "application/json"]);
  const receipt = x.verifyReceipt(answer.headers["X-x402-Proof"] ?? "", KEYS, { body: answer.body, now: NOW });
  assert.equal(receipt.refundReason, null);
  assert.deepEqual(shop.errors, []);
});

test("hardening: every field of an answer is read once", async () => {
  let reads = 0;
  const shop = makeShop(answers({ ...good, get refundReason() { return reads++ === 0 ? "unsafe_quote" : undefined; } }));
  assert.equal((await shop.call(paymentHeader())).headers[REASON], "unsafe_quote");
  assert.deepEqual([reads, shop.calls], [1, ["verify"]]);
});

test("hardening: other names and types in an answer cost nothing and are reported", async () => {
  const inherited: unknown = Object.create({ refund_reason: "unsafe_quote" }, { status: { value: 200 }, body: { value: BODY } });
  const wrong: unknown[] = [
    ...[1, 0, "true", "false", null, []].map((degraded) => ({ ...good, degraded })),
    { ...good, refund_reason: "unsafe_quote" },
    { ...good, generated_at: NOW },
    { ...good, content_type: "text/plain" },
    { ...good, refundreason: "unsafe_quote" },
    inherited,
  ];
  for (const value of wrong) {
    const shop = makeShop(answers(value));
    assert.equal((await shop.call(paymentHeader())).headers[REASON], "upstream_error");
    assert.deepEqual([shop.calls, shop.errors.length], [["verify"], 1]);
  }
});

test("hardening: qualityCheck never says that an unusable reason may be charged", () => {
  for (const refundReason of [null, "because", "", 0]) {
    const answer = { ...good, refundReason } as unknown as x.SellerResponse;
    assert.throws(() => x.qualityCheck(answer, { maxAgeSeconds: 60 }, NOW), code("bad_refund_reason"));
  }
  assert.throws(() => x.qualityCheck(good, { maxAgeSeconds: Number.NaN }, NOW), code("malformed_input"));
});

function gateWith(more: Partial<x.GateOptions>): { gate: x.SellerGate; calls: string[] } {
  const calls: string[] = [];
  const backend: x.PaymentBackend = {
    verify: () => Promise.resolve(calls.push("verify") > 0),
    settle: () => Promise.resolve({ state: "settled", paymentRef: calls.push("settle") > 0 ? "0x11" : "" }),
  };
  return { calls, gate: new x.SellerGate({ origin: ORIGIN, key: KEY, now: () => NOW, onError: () => undefined, backend, ...more }) };
}

const paidRequest = (): x.HttpRequest => ({ method: "POST", path: "/ask", query: "", headers: { "payment-signature": paymentHeader() }, body: Buffer.from("{}") });

test("hardening: the gate checks a door itself, before any money moves", async () => {
  const [door] = makeShop().options.doors;
  assert.ok(door);
  const wrong: Partial<x.Door>[] = [
    { terms: [{ ...TERMS, network: "base" }] },
    ...[{ maxAgeSeconds: 0.5 }, { maxAgeSeconds: 1e14 }, { maxAgeSeconds: 1, maxBodyBytes: Number.NaN }].map((quality) => ({ quality })),
    ...["results", [""], [1], {}].map((keys) => ({ quality: { maxAgeSeconds: 1, resultKeys: keys as unknown as string[] } })),
    ...["a\u00a0b", "a\u3000b", "a\u2028b", ""].map((description) => ({ description })),
  ];
  for (const more of wrong) {
    const { gate, calls } = gateWith({});
    await assert.rejects(gate.handle({ ...door, ...more }, paidRequest()), code("malformed_input"));
    assert.deepEqual(calls, []);
  }
  const { gate } = gateWith({});
  assert.equal((await gate.handle({ ...door, description: "20 °C, now" }, paidRequest())).status, 200);
});

test("hardening: an unusable nonce store or clock lets no copy through", async () => {
  const [door] = makeShop().options.doors;
  assert.ok(door);
  for (const value of [1, "yes", null, undefined, {}]) {
    const nonces = { claim: () => Promise.resolve(value as unknown as boolean), release: () => Promise.resolve() };
    const { gate, calls } = gateWith({ nonces });
    assert.equal((await gate.handle(door, paidRequest())).status, 503);
    assert.deepEqual(calls, []);
  }
  const { gate, calls } = gateWith({ now: () => new Date(Number.NaN) });
  assert.equal((await gate.handle(door, paidRequest())).status, 402);
  assert.deepEqual(calls, []);
  for (const ttl of [Number.NaN, Infinity, 0, -1]) await assert.rejects(new x.MemoryNonceStore().claim("a", ttl), code("malformed_input"));
});

test("hardening: validate that returns something else is reported and free", async () => {
  const [door] = makeShop().options.doors;
  assert.ok(door);
  for (const value of [true, false, 0, Promise.resolve("bad")]) {
    const errors: string[] = [];
    const { gate, calls } = gateWith({ onError: (where) => errors.push(where) });
    const answer = await gate.handle({ ...door, validate: () => value as unknown as string }, paidRequest());
    assert.deepEqual([answer.status, calls, errors.length], [500, ["verify"], 1]);
  }
});

test("hardening: an async error function that fails does not end the process", async () => {
  const [door] = makeShop().options.doors;
  assert.ok(door);
  const lost: unknown[] = [];
  const listen = (reason: unknown) => lost.push(reason);
  process.on("unhandledRejection", listen);
  const { gate } = gateWith({ onError: () => Promise.reject(new Error("tracker is down")) });
  const bad = { ...door, handler: () => Promise.reject(new Error("handler")) };
  assert.equal((await gate.handle(bad, paidRequest())).headers[REASON], "upstream_error");
  await new Promise((done) => setTimeout(done, 20));
  process.off("unhandledRejection", listen);
  assert.deepEqual(lost, []);
});

test("vectors: the second set, for rules that the first one does not notice", () => {
  const folder = new URL("../../docs/examples/strict/", import.meta.url);
  const keys = x.readJwks(readFileSync(new URL("jwks.json", folder)));
  const names = readdirSync(folder).filter((name) => name.endsWith(".vector.json"));
  assert.equal(names.length, 12);
  for (const name of names) {
    const v = JSON.parse(readFileSync(new URL(name, folder), "utf8")) as Vector;
    assert.equal(v.expect, "reject");
    const run = () => x.verifyReceipt(v.receipt, keys, { body: Buffer.from(v.body), now: new Date(v.now) });
    assert.throws(run, code(v.code ?? ""), name);
  }
});

test("hardening: issueReceipt signs only texts, and not what JavaScript would turn into text", () => {
  const names = ["issuer", "resource", "orderId", "rail", "chain", "asset", "amountAtomic", "paymentIdentifier"];
  for (const name of names) {
    for (const value of [undefined, null, 5, true, ["x"], ""]) {
      const data = { ...PAID, [name]: value } as unknown as x.ReceiptInput;
      assert.throws(() => x.issueReceipt(data, BODY, KEY, NOW), code("malformed_input"), `${name} ${String(value)}`);
    }
  }
  assert.throws(() => x.issueReceipt({ ...PAID, paymentRef: 7 as unknown as string }, BODY, KEY, NOW), code("malformed_input"));
});

test("hardening: an async validate that fails does not end the process", async () => {
  const [door] = makeShop().options.doors;
  assert.ok(door);
  const { gate, calls } = gateWith({});
  const validate = () => Promise.reject(new Error("late")) as unknown as string;
  assert.equal((await gate.handle({ ...door, validate }, paidRequest())).status, 500);
  await new Promise((done) => setTimeout(done, 5));
  assert.deepEqual(calls, ["verify"]);
});

test("hardening: the same buffer filled again during the settlement does not change the answer", async () => {
  const [door] = makeShop().options.doors;
  assert.ok(door);
  const body = Buffer.from(good.body);
  const before = body.toString();
  const { gate } = gateWith({
    backend: {
      verify: () => Promise.resolve(true),
      settle: () => Promise.resolve({ state: "settled", paymentRef: body.fill(" ").length > 0 ? "0x11" : "" }),
    },
  });
  const answer = await gate.handle({ ...door, handler: () => Promise.resolve({ status: 200, body, generatedAt: NOW }) }, paidRequest());
  assert.deepEqual([answer.status, Buffer.from(answer.body).toString()], [200, before]);
});

test("hardening: a token that is too long for a header is not signed", () => {
  assert.ok(signClaims({ n: "x".repeat(5_000) }, KEY).length < 8_192);
  assert.throws(() => signClaims({ n: "x".repeat(8_192) }, KEY), code("too_large"));
});

test("hardening: a misspelled expectation is an error and not a match", () => {
  const token = x.issueReceipt(PAID, BODY, KEY, NOW);
  const expected = { amount_atomic: "999999" } as x.Expected;
  assert.throws(() => x.verifyReceipt(token, KEYS, { body: BODY, now: NOW, expected }), code("malformed_input"));
  const misspelled = { body: BODY, now: NOW, expect: { issuer: "https://other.example" } } as unknown as Parameters<typeof x.verifyReceipt>[2];
  assert.throws(() => x.verifyReceipt(token, KEYS, misspelled), code("malformed_input"));
});

test("hardening: what changes in a door while its handler runs is not settled and not signed", async () => {
  const changes: ((door: Record<string, unknown>, terms: Record<string, unknown>) => void)[] = [
    (_door, terms) => void (terms["amountAtomic"] = "99999"),
    (_door, terms) => void (terms["amountAtomic"] = "0"),
    (_door, terms) => void (terms["payTo"] = `0x${"99".repeat(20)}`),
    (_door, terms) => void (terms["asset"] = `0x${"99".repeat(20)}`),
    (_door, terms) => void (terms["network"] = "eip155:1"),
    (door) => void (door["path"] = "/other"),
    (door) => void ((door["quality"] as Record<string, unknown>)["maxAgeSeconds"] = 1),
    (door) => void (door["quality"] = null),
    (door) => void (door["terms"] as unknown[]).pop(),
    (door) => void (door["handler"] = () => assert.fail("another handler")),
    (door) => void (door["validate"] = () => "refused"),
  ];
  for (const change of changes) {
    const [first] = makeShop().options.doors;
    assert.ok(first);
    const terms = { ...TERMS };
    const door = { ...first, terms: [terms], quality: { maxAgeSeconds: 3600 } } as x.Door;
    const settled: unknown[] = [];
    const { gate } = gateWith({
      backend: {
        verify: () => Promise.resolve(true),
        settle: (_payment, agreed) => Promise.resolve({ state: "settled", paymentRef: settled.push({ ...agreed }) > 0 ? "0x11" : "" }),
      },
    });
    const handler = () => {
      change(door as unknown as Record<string, unknown>, terms);
      return Promise.resolve({ status: 200, body: BODY, generatedAt: NOW });
    };
    const answer = await gate.handle(Object.assign(door, { handler }), paidRequest());
    assert.deepEqual([answer.status, settled], [200, [TERMS]], String(change));
    const expected = { issuer: ORIGIN, resource: "/ask", chain: TERMS.network, asset: TERMS.asset, amountAtomic: "10000" };
    const receipt = x.verifyReceipt(answer.headers["X-x402-Proof"] ?? "", KEYS, { body: answer.body, now: NOW, expected });
    assert.equal(receipt.maxAgeSeconds, 3600);
  }
});

test("hardening: a door that is changed while its payment is checked gives what was paid for", async () => {
  const [first] = makeShop().options.doors;
  assert.ok(first);
  const door = { ...first, validate: () => null } as { -readonly [name in keyof x.Door]: x.Door[name] };
  const { gate } = gateWith({
    backend: {
      verify: () => {
        door.terms = [{ ...TERMS, amountAtomic: "1" }];
        door.handler = () => Promise.resolve({ status: 200, body: Buffer.from('{"summary":1}'), generatedAt: NOW });
        door.validate = () => "refused";
        return Promise.resolve(true);
      },
      settle: () => Promise.resolve({ state: "settled", paymentRef: "0x11" }),
    },
  });
  const answer = await gate.handle(door, paidRequest());
  assert.equal(answer.status, 200);
  assert.ok(!Buffer.from(answer.body).toString().includes("summary"));
});

test("hardening: a door without a handler and terms with a field that would be lost are refused at the start", () => {
  const { options } = makeShop();
  const [door] = options.doors;
  assert.ok(door);
  const facilitator = [{ ...TERMS, facilitator: "https://pay.example" }];
  for (const change of [{ handler: undefined }, { handler: "x" }, { validate: 5 }, { terms: facilitator }]) {
    const doors = [{ ...door, ...change } as unknown as x.Door];
    assert.throws(() => x.createApp({ ...options, doors }), code("malformed_input"), JSON.stringify(change));
  }
});

test("hardening: a new price counts from the next call on, and a door may be an object with methods", async () => {
  class Shelf implements x.Door {
    readonly method = "POST";
    readonly path = "/ask";
    readonly description = "Answers one question.";
    readonly quality = { maxAgeSeconds: 60 };
    price = "10000";
    get terms(): x.PaymentTerms[] {
      return [{ ...TERMS, amountAtomic: this.price }];
    }
    handler(): Promise<x.SellerResponse> {
      return Promise.resolve({ status: 200, body: Buffer.from(`{"price":${this.price}}`), generatedAt: NOW });
    }
    validate(): string | null {
      return this.price === "" ? "no price" : null;
    }
  }
  const { gate } = gateWith({});
  const shelf = new Shelf();
  const answer = await gate.handle(shelf, paidRequest());
  assert.deepEqual([answer.status, Buffer.from(answer.body).toString()], [200, '{"price":10000}']);
  shelf.price = "20000";
  assert.equal((await gate.handle(shelf, paidRequest())).status, 402, "the old price is not enough any more");
});

test("hardening: the payment is found under both names in any case, and a path with a percent sign is never paid", async () => {
  const [door] = makeShop().options.doors;
  assert.ok(door);
  const cases: [readonly string[], number][] = [
    [["payment-signature"], 200],
    [["PAYMENT-SIGNATURE"], 200],
    [["Payment-Signature"], 200],
    [["X-PAYMENT"], 200],
    [["", "x-payment"], 200],
    [["x-payment2"], 402],
  ];
  for (const [names, status] of cases) {
    const headers = Object.fromEntries(names.map((name) => [name || "PAYMENT-SIGNATURE", name === "" ? "" : paymentHeader()]));
    assert.equal((await gateWith({}).gate.handle(door, { ...paidRequest(), headers })).status, status, names.join());
  }
  const { gate, calls } = gateWith({});
  for (const path of ["/%61sk", "/Ask", "/ask/", "/shop/ask", "/ask?a=b", ""]) {
    assert.equal((await gate.handle(door, { ...paidRequest(), path })).status, 404, path);
  }
  assert.deepEqual(calls, []);
});
