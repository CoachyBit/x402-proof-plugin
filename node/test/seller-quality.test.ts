/** Error pages with status 200, wrong field types, a missing age, zero_burn, and the check for a probe. */
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import * as x from "../src/index.ts";

interface Case {
  readonly name: string;
  readonly status: number;
  readonly content_type: string;
  readonly body?: string;
  readonly body_base64?: string;
  readonly result_keys: string[] | null;
  readonly schema: Record<string, unknown> | null;
  readonly age_seconds: number | null;
  readonly refund_reason: x.RefundReason | null;
  readonly reason: string | null;
  readonly quarantine_eligible: boolean;
}
const CASES = JSON.parse(readFileSync(new URL("../../docs/examples/answer-cases.json", import.meta.url), "utf8")) as Case[];
const NOW = new Date("2026-01-02T03:04:05Z");
const ORIGIN = "https://seller.example";
const TERMS: x.PaymentTerms = {
  network: "eip155:84532",
  asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  amountAtomic: "10000",
  payTo: `0x${"Cd".repeat(20)}`,
};
const KEY = new x.SigningKey("test-key-1", generateKeyPairSync("ed25519").privateKey);
const KEYS = x.readJwks(x.jwksDocument(ORIGIN, [KEY]));
const GOOD = '{"results":[{"celsius":20}]}';

const bytesOf = (c: Case): Buffer => (c.body_base64 === undefined ? Buffer.from(c.body ?? "") : Buffer.from(c.body_base64, "base64"));
const answerOf = (c: Case): x.SellerResponse => ({
  status: c.status,
  body: bytesOf(c),
  contentType: c.content_type,
  ...(c.age_seconds === null ? {} : { generatedAt: new Date(NOW.getTime() - c.age_seconds * 1000) }),
});
const policyOf = (c: Case): x.QualityPolicy => ({
  maxAgeSeconds: 60,
  ...(c.result_keys === null ? {} : { resultKeys: c.result_keys }),
  ...(c.schema === null ? {} : { schema: c.schema }),
});
const doorOf = (answer: () => x.SellerResponse, quality: x.QualityPolicy = { maxAgeSeconds: 60 }, more: Partial<x.Door> = {}): x.Door => {
  return { method: "GET", path: "/weather", description: "x", terms: [TERMS], quality, handler: async () => answer(), ...more };
};

function shop(settle: unknown = { state: "settled", paymentRef: `0x${"11".repeat(32)}` }) {
  const calls: string[] = [];
  const backend = {
    verify: async () => (calls.push("verify"), true),
    settle: async () => (calls.push("settle"), settle),
  } as unknown as x.PaymentBackend;
  return { gate: new x.SellerGate({ origin: ORIGIN, key: KEY, backend, now: () => NOW, onError: () => undefined }), calls };
}

function request(path = "/weather", withPayment = true): x.HttpRequest {
  const seconds = Math.floor(NOW.getTime() / 1000);
  const authorization = {
    from: `0x${"ee".repeat(20)}`,
    to: TERMS.payTo,
    value: TERMS.amountAtomic,
    validAfter: "0",
    validBefore: String(seconds + 60),
    nonce: `0x${randomBytes(32).toString("hex")}`,
  };
  const doc = { x402Version: 2, accepted: x.termsJson(TERMS), payload: { signature: "0x00", authorization } };
  const headers: Record<string, string> = withPayment ? { "payment-signature": Buffer.from(JSON.stringify(doc)).toString("base64") } : {};
  return { method: "GET", path, query: "", headers, body: new Uint8Array() };
}
const bodyOf = (answer: x.HttpResponse) => JSON.parse(Buffer.from(answer.body).toString()) as Record<string, unknown>;

test("quality: the same cases as in Python", () => {
  assert.equal(CASES.length, 149);
  for (const c of CASES) {
    const found = x.crawlVerifyHook(answerOf(c), policyOf(c), NOW);
    assert.equal(x.qualityCheck(answerOf(c), policyOf(c), NOW), c.refund_reason, c.name);
    assert.ok(c.reason === null ? found.reason === null : found.reason?.startsWith(c.reason), `${c.name}: ${found.reason}`);
    const verdict = c.refund_reason === null ? "PASS" : "FAIL";
    assert.deepEqual([found.verdict, found.quarantine_eligible], [verdict, c.quarantine_eligible], c.name);
  }
});

test("quality: a refused answer moves no money and says so", async () => {
  for (const c of CASES) {
    const { gate, calls } = shop();
    const got = await gate.handle(doorOf(() => answerOf(c), policyOf(c)), request());
    if (c.refund_reason === null) {
      assert.deepEqual([got.status, Buffer.from(got.body), calls], [200, bytesOf(c), ["verify", "settle"]], c.name);
      continue;
    }
    assert.deepEqual([calls, got.headers["X-Charged-Usd"]], [["verify"], "0.000000"], c.name);
    const notice = bodyOf(got);
    const said = [notice["zero_burn"], notice["charged"], notice["ok"], notice["refund_reason"]];
    assert.deepEqual(said, [true, false, false, c.refund_reason], c.name);
    assert.ok(String(notice["reason"]).startsWith(c.reason ?? "?"), c.name);
    const receipt = x.verifyReceipt(got.headers["X-x402-Proof"] ?? "", KEYS, { body: got.body, now: NOW });
    assert.deepEqual([receipt.amountAtomic, receipt.refundReason], ["0", c.refund_reason], c.name);
  }
});

test("probe: the same verdict as before a payment, and nothing is paid", async () => {
  for (const c of CASES) {
    const { gate, calls } = shop();
    const got = await gate.crawlVerifyHook(doorOf(() => answerOf(c), policyOf(c)), request("/weather", false));
    assert.deepEqual(got, x.crawlVerifyHook(answerOf(c), policyOf(c), NOW), c.name);
    assert.deepEqual([Object.keys(got).sort(), calls], [["quarantine_eligible", "reason", "verdict"], []], c.name);
  }
});

test("probe: a payment beside it is not used", async () => {
  const { gate, calls } = shop();
  const door = doorOf(() => ({ status: 200, body: Buffer.from(GOOD), generatedAt: NOW }));
  const paid = request();
  assert.equal((await gate.crawlVerifyHook(door, paid)).verdict, "PASS");
  assert.deepEqual(calls, []);
  assert.equal((await gate.handle(door, paid)).status, 200);
  assert.deepEqual(calls, ["verify", "settle"]);
});

test("probe: a handler that fails counts against the seller, a request that the door refuses does not", async () => {
  const { gate } = shop();
  const broken = doorOf(() => {
    throw new Error("secret text");
  });
  const got = await gate.crawlVerifyHook(broken, request());
  assert.deepEqual([got.verdict, got.quarantine_eligible, got.reason?.includes("secret")], ["FAIL", true, false]);
  const picky = doorOf(() => ({ status: 200, body: Buffer.from(GOOD) }), undefined, { validate: () => "city is missing" });
  for (const path of ["/weather", "/other"]) {
    const said = await gate.crawlVerifyHook(picky, request(path));
    assert.deepEqual([said.verdict, said.quarantine_eligible], ["UNKNOWN", false]);
  }
  const door = doorOf(() => ({ status: 200, body: Buffer.from(GOOD) }), undefined, { validate: (() => 1) as unknown as () => string });
  assert.deepEqual((await gate.crawlVerifyHook(door, request())).reason?.split(":")[0], "validate_failed");
});

test("zero_burn: every error that charged nothing says so, and an unclear one does not", async () => {
  const good = () => ({ status: 200, body: Buffer.from(GOOD), generatedAt: NOW });
  const refused = await shop().gate.handle(doorOf(good, undefined, { validate: () => "no" }), request());
  assert.deepEqual([refused.status, bodyOf(refused)["charged"], bodyOf(refused)["zero_burn"]], [400, false, true]);
  const unclear = await shop({ state: "unknown" }).gate.handle(doorOf(good), request());
  assert.deepEqual([unclear.status, bodyOf(unclear)["charged"], "zero_burn" in bodyOf(unclear)], [502, null, false]);
});

test("schema: one that would not be checked in full is refused, and a later change has no effect", async () => {
  const loop: Record<string, unknown> = { type: "array" };
  loop["items"] = loop;
  const bad: unknown[] = [{ type: "text" }, { type: [] }, { type: 1 }, { minimum: 1 }, { properties: [] }, { properties: { a: { enum: [1] } } }];
  bad.push({ required: "a" }, { required: [1] }, { items: [{}] }, [], "object", null, { default: () => 1 }, loop);
  const answer: x.SellerResponse = { status: 200, body: Buffer.from(GOOD), generatedAt: NOW };
  for (const schema of bad) {
    const quality = { maxAgeSeconds: 60, schema } as x.QualityPolicy;
    await assert.rejects(shop().gate.handle(doorOf(() => answer, quality), request()), x.X402ProofError);
  }
  const mine = { type: "object", properties: { results: { type: "array" } } };
  const door = doorOf(() => {
    mine.properties.results.type = "string";
    return answer;
  }, { maxAgeSeconds: 60, schema: mine });
  const { gate, calls } = shop();
  await gate.handle(door, request());
  assert.deepEqual(calls, ["verify", "settle"]);
});

test("quality: a page made to be slow is not", () => {
  for (const piece of ["<", "<script", "<script>", "<!--", "<title", "<h1>", "</", "&nbsp;", "the ", "error ", "404 "]) {
    const long = piece.repeat(Math.floor(1_000_000 / piece.length));
    const short = `<html><title>${piece.repeat(Math.floor(190 / piece.length))}</title>x`;
    for (const body of [long, short]) {
      const started = performance.now();
      x.qualityCheck({ status: 200, body: Buffer.from(body), contentType: "text/html", generatedAt: NOW }, { maxAgeSeconds: 60 }, NOW);
      assert.ok(performance.now() - started < 2000, piece);
    }
  }
});
