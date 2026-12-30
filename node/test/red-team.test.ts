/** What the red-team audit of 2026-12-30 found in this package, attacked again. */
import assert from "node:assert/strict";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { test, type TestContext } from "node:test";
import * as x from "../src/index.ts";

const ORIGIN = "https://seller.example";
const KEY = new x.SigningKey("test-key-1", generateKeyPairSync("ed25519").privateKey);
const TERMS: x.PaymentTerms = {
  network: "eip155:84532",
  asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  amountAtomic: "10000",
  payTo: `0x${"Cd".repeat(20)}`,
};
const GOOD = '{"results":[1]}';
const EMPTY = '{"results":[]}';

type Handler = () => Promise<x.SellerResponse>;
const answering = (body: string, status = 200): Handler => async () => ({ status, body: Buffer.from(body), generatedAt: new Date() });
const crash: Handler = async () => {
  throw new Error("no route");
};

function shop(handler: Handler, more: Partial<x.Door> = {}, quiet = true) {
  const seen = { runs: 0, verified: 0, settled: 0, accepts: true, settle: { state: "settled", paymentRef: `0x${"11".repeat(32)}` } as x.SettleResult };
  const backend: x.PaymentBackend = {
    verify: async () => (seen.verified++, seen.accepts),
    settle: async () => (seen.settled++, seen.settle),
  };
  const gate = new x.SellerGate({ origin: ORIGIN, key: KEY, backend, ...(quiet ? { onError: () => undefined } : {}) });
  const counted: Handler = () => (seen.runs++, handler());
  const door: x.Door = { method: "GET", path: "/weather", description: "x", terms: [TERMS], quality: { maxAgeSeconds: 60 }, handler: counted, ...more };
  const send = (header: string) => gate.handle(door, { method: "GET", path: "/weather", query: "", headers: { "payment-signature": header }, body: new Uint8Array() });
  return { seen, gate, door, send };
}

const wallet = (number: number) => `0x${number.toString(16).padStart(40, "0")}`;
function payment(from = wallet(0xee)): string {
  const now = Math.floor(Date.now() / 1000);
  const authorization = { from, to: TERMS.payTo, value: "10000", validAfter: "0", validBefore: String(now + 60), nonce: `0x${randomBytes(32).toString("hex")}` };
  const doc = { x402Version: 2, accepted: x.termsJson(TERMS), payload: { signature: "0x00", authorization } };
  return Buffer.from(JSON.stringify(doc)).toString("base64");
}
const times = <T>(n: number, make: (n: number) => T): T[] => Array.from({ length: n }, (_, i) => make(i));

// --- 6: one signature, many runs ---

test("one signature does not run a handler hundreds of times", async () => {
  for (const handler of [answering(EMPTY), crash, answering("x", 500)]) {
    const { seen, send } = shop(handler);
    const header = payment();
    const answers: x.HttpResponse[] = [];
    for (let n = 0; n < 300; n++) answers.push(await send(header));
    assert.equal(seen.runs, 3);
    assert.deepEqual(answers.slice(0, 3).map((a) => a.status), [200, 200, 200]);
    const last = answers.at(-1);
    assert.deepEqual([last?.status, last?.headers["Retry-After"]], [429, "3600"]);
    assert.deepEqual(JSON.parse(Buffer.from(last?.body ?? []).toString()), {
      ...{ error: "too_many_free_answers", charged: false, zero_burn: true },
      detail: "nothing was charged; this payment or wallet had too many $0 answers",
    });
    assert.equal(seen.verified, 3, "the payment service is not asked again either");
  }
});

test("a settlement that is refused every time counts too", async () => {
  const { seen, send } = shop(answering(GOOD));
  seen.settle = { state: "refused" };
  const header = payment();
  for (let n = 0; n < 50; n++) assert.equal((await send(header)).status, n < 3 ? 402 : 429);
  assert.equal(seen.runs, 3);
});

test("one wallet with many signatures has a limit, and no other wallet feels it", async () => {
  const { seen, send } = shop(answering(EMPTY));
  for (let n = 0; n < 200; n++) await send(payment(wallet(0xab)));
  assert.equal(seen.runs, 50);
  assert.equal((await send(payment(wallet(0xab).replace("ab", "AB")))).status, 429);
  assert.equal((await send(payment(wallet(2)))).status, 200);
});

test("nobody can use up the limit of another wallet", async () => {
  const { seen, send } = shop(answering(EMPTY));
  seen.accepts = false;
  const header = payment(wallet(1));
  for (const each of [...times(9, () => header), ...times(99, () => payment(wallet(1)))]) assert.equal((await send(each)).status, 402);
  seen.accepts = true;
  assert.equal((await send(header)).status, 200);
});

test("answers that are paid have no limit, and a retry can still be paid", async () => {
  const found = [EMPTY, EMPTY, GOOD];
  const { seen, send } = shop(() => answering(found.shift() ?? EMPTY)());
  const header = payment();
  const charged: boolean[] = [];
  for (let n = 0; n < 3; n++) charged.push(!("X-Charged-Usd" in (await send(header)).headers));
  assert.deepEqual([charged, seen.settled, (await send(header)).status], [[false, false, true], 1, 409]);
  const busy = shop(answering(GOOD));
  const all = await Promise.all(times(300, () => busy.send(payment(wallet(1)))));
  assert.ok(all.every((answer) => answer.status === 200));
});

test("calls at the same time do not get around the limit", () => {
  const limit = new x.RetryLimit({ perPayment: 2, perWallet: 5 });
  assert.ok(times(100, (n) => limit.start(`p${n}`, "w")).every((wait) => wait === 0), "a wallet without a free answer may");
  times(100, (n) => limit.finish(`p${n}`, "w", n === 0));
  assert.deepEqual(times(9, (n) => limit.start(`q${n}`, "w") > 0), [false, false, false, false, true, true, true, true, true]);
});

test("the limit ends", () => {
  let clock = 1000;
  const limit = new x.RetryLimit({ perPayment: 2, perWallet: 3, windowSeconds: 60, maxEntries: 10, clock: () => clock });
  for (let n = 0; n < 2; n++) {
    assert.equal(limit.start("p", "w"), 0);
    limit.finish("p", "w", true);
    clock += 10;
  }
  assert.deepEqual([limit.wait("p", "w"), limit.wait("p2", "w"), limit.wait("p", null)], [40, 0, 40]);
  times(500, (n) => limit.finish(`p${n}`, `w${n}`, true));
  assert.equal(limit.wait("p", "w"), 0, "the oldest entry is the one that is forgotten");
  clock += 40;
  assert.equal(limit.wait("p499", "w499"), 0);
  for (const wrong of [{ perPayment: 0 }, { perWallet: 1.5 }, { windowSeconds: Number.NaN }]) assert.throws(() => new x.RetryLimit(wrong), x.X402ProofError);
});

// --- 14: the same verdict as in Python ---

test("a validate that returns no text is a slip and no reason for a quarantine", async () => {
  for (const found of [1, true, false, 0, 404.0, [], {}, Promise.resolve(null), Promise.reject(new Error("x"))]) {
    const { gate, door, send, seen } = shop(answering(GOOD), { validate: () => found as unknown as string });
    const request = { method: "GET", path: door.path, query: "", headers: {}, body: new Uint8Array() };
    const want = { verdict: "FAIL", reason: "validate_failed: the door cannot check a request", quarantine_eligible: false };
    assert.deepEqual(await gate.crawlVerifyHook(door, request), want);
    assert.deepEqual([(await send(payment())).status, seen.settled], [500, 0]);
  }
  const failing = shop(answering(GOOD), { validate: () => assert.fail("no route") });
  const request = { method: "GET", path: "/weather", query: "", headers: {}, body: new Uint8Array() };
  assert.equal((await failing.gate.crawlVerifyHook(failing.door, request)).quarantine_eligible, true);
});

// --- the log ---

/** Made here from parts, so that no file of this package looks as if it held a key. */
const RANDOM = "Zk3v9Qw7".repeat(5);
const SHORT = RANDOM.slice(0, 8);
const MESSAGES = [
  `401 for url: https://rpc.example/v2/${RANDOM}?key=abc123`,
  `postgres://admin:${RANDOM.slice(0, 9)}@db.example/x failed`,
  `Authorization: Bearer ${RANDOM}`,
  `bad header 'authorization': 'Basic ${RANDOM}'`,
  `api_key=${SHORT} was refused`,
  `{"apiKey": "${SHORT}", "client_secret":"${SHORT}"}`,
  `password: ${SHORT}`,
  `Cookie: a=1; sid=${SHORT}`,
  `X-Payment: ${RANDOM}`,
  `key ${"sk"}_${"live"}_${RANDOM} is not valid`,
  `token ${"eyJ"}${RANDOM}.${RANDOM.slice(0, 20)}.${RANDOM.slice(0, 20)}`,
  `signature 0x${"5a".repeat(65)} does not fit`,
  `GET https://files.example/a?X-Amz-Signature=${SHORT}&X-Amz-Credential=${SHORT} 403`,
];

test("no secret of an error reaches the log", async (t: TestContext) => {
  const lines: string[] = [];
  t.mock.method(process.stderr, "write", (line: string) => (lines.push(line), true));
  for (const message of MESSAGES) {
    const failing: Handler = async () => {
      throw new Error(message);
    };
    await shop(failing, {}, false).send(payment());
  }
  t.mock.restoreAll();
  assert.equal(lines.length, MESSAGES.length);
  for (const line of lines) {
    assert.ok(line.includes("Error") && line.includes("[redacted]"), line);
    for (const part of [SHORT, "5a5a5a5a", "abc123"]) assert.ok(!line.includes(part), line);
  }
});

test("the log still says what went wrong", () => {
  for (const plain of ["timed out after 20 s", "no such table: cities", "HTTP 503 from https://api.example/v1/cities", "'city'"]) {
    assert.equal(x.redact(plain), plain);
  }
  x.redact("a".repeat(100_000) + "secret".repeat(50_000)); // ends
});
