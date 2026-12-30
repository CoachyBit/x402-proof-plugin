/** One test or more for each finding of the audit of 2026-12-27. The payment service only pretends. */
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import * as x from "../src/index.ts";
import type { JsonObject } from "../src/strict-json.ts";

const ORIGIN = "https://seller.example";
const TX = `0x${"11".repeat(32)}`;
const PAYER = `0x${"ee".repeat(20)}`;
const WALLET = `0x${"Cd".repeat(20)}`;
const ZERO = `0x${"00".repeat(20)}`;
const BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const BASE_TEST = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const TERMS: x.PaymentTerms = { network: "eip155:84532", asset: BASE_TEST, amountAtomic: "10000", payTo: WALLET };
const KEY = new x.SigningKey("test-key-1", generateKeyPairSync("ed25519").privateKey);
const GOOD = '{"results":[1]}';

const answering = (body: string) => async (): Promise<x.SellerResponse> => ({ status: 200, body: Buffer.from(body), generatedAt: new Date() });

function makeDoor(more: Partial<x.Door> = {}): x.Door {
  const quality = { maxAgeSeconds: 60 };
  return { method: "GET", path: "/weather", description: "x", terms: [TERMS], quality, handler: answering(GOOD), ...more };
}

/** A gate with a pretend payment service that writes down what it was asked, and what was reported. */
function shop(says: { verify?: unknown; settle?: unknown } = {}) {
  const calls: string[] = [];
  const reports: string[] = [];
  const backend = {
    verify: async () => (calls.push("verify"), "verify" in says ? says.verify : true),
    settle: async () => (calls.push("settle"), "settle" in says ? says.settle : { state: "settled", paymentRef: TX }),
  } as unknown as x.PaymentBackend;
  const onError = (_where: string, error: unknown) => reports.push((error as Error).message);
  return { gate: new x.SellerGate({ origin: ORIGIN, key: KEY, backend, onError }), says, calls, reports };
}

function payment(accepted: JsonObject = x.termsJson(TERMS), from: unknown = PAYER): string {
  const authorization = {
    from,
    to: accepted["payTo"],
    value: accepted["amount"],
    validAfter: "0",
    validBefore: String(Math.floor(Date.now() / 1000) + 60),
    nonce: `0x${randomBytes(32).toString("hex")}`,
  };
  const doc = { x402Version: 2, accepted, payload: { signature: "0x00", authorization } };
  return Buffer.from(JSON.stringify(doc)).toString("base64");
}

const paid = (header = payment(), more: Partial<x.HttpRequest> = {}): x.HttpRequest => ({
  method: "GET",
  path: "/weather",
  query: "",
  headers: { "payment-signature": header },
  body: new Uint8Array(),
  ...more,
});
const read = (base64: string | undefined): unknown => JSON.parse(Buffer.from(base64 ?? "", "base64").toString());
const text = (answer: x.HttpResponse): JsonObject => JSON.parse(Buffer.from(answer.body).toString()) as JsonObject;
const refused = (rule: RegExp) => (error: unknown) => error instanceof x.X402ProofError && rule.test(error.message);

test("proof-2: a paid answer carries the standard confirmation, and no other answer does", async () => {
  const answer = await shop().gate.handle(makeDoor(), paid());
  const want = { success: true, transaction: TX, network: TERMS.network, payer: PAYER };
  assert.deepEqual([answer.status, read(answer.headers["PAYMENT-RESPONSE"])], [200, want]);
  assert.ok(answer.headers["X-x402-Proof"]);

  const others = [
    await shop().gate.handle(makeDoor({ handler: answering('{"results":[]}') }), paid()),
    await shop().gate.handle(makeDoor(), paid(undefined, { headers: {} })),
    await shop({ settle: { state: "unknown" } }).gate.handle(makeDoor(), paid()),
    await shop({ settle: { state: "refused" } }).gate.handle(makeDoor(), paid()),
  ];
  assert.deepEqual(others.map((a) => a.status), [200, 402, 502, 402]);
  assert.ok(!others.some((a) => "PAYMENT-RESPONSE" in a.headers));
});

test("proof-2: a payer that is no wallet is left out, a transaction that cannot be named is reported", async () => {
  for (const from of ["\r\nX-Evil: 1", "0x12", 7, null, ZERO]) {
    const answer = await shop().gate.handle(makeDoor(), paid(payment(undefined, from)));
    assert.deepEqual(read(answer.headers["PAYMENT-RESPONSE"]), { success: true, transaction: TX, network: TERMS.network });
  }
  const { gate, reports } = shop({ settle: { state: "settled", paymentRef: "a\nb" } });
  const answer = await gate.handle(makeDoor(), paid());
  assert.deepEqual([answer.status, Buffer.from(answer.body).toString(), "PAYMENT-RESPONSE" in answer.headers], [200, GOOD, false]);
  assert.deepEqual(reports, ["the transaction has to be 1 to 512 printable ASCII characters"]);
});

test("proof-3: what an answer is worth, the same cases as in Python", () => {
  const file = new URL("../../docs/examples/quality-cases.json", import.meta.url);
  const cases = JSON.parse(readFileSync(file, "utf8")) as { body: unknown; result_keys: string[] | null; reason: string | null }[];
  assert.equal(cases.length, 85);
  for (const { body, result_keys, reason } of cases) {
    const policy = { maxAgeSeconds: 60, ...(result_keys === null ? {} : { resultKeys: result_keys }) };
    const answer = { status: 200, body: Buffer.from(JSON.stringify(body)), generatedAt: new Date() };
    assert.equal(x.qualityCheck(answer, policy, new Date()), reason, JSON.stringify([body, result_keys]));
  }
});

test("proof-3: an empty answer moves no money", async () => {
  for (const body of ['{"rows":[]}', '{"forecasts":[]}', '{"result":[]}', '{"weather":null}', '{"error":"x"}']) {
    const { gate, calls } = shop();
    const answer = await gate.handle(makeDoor({ handler: answering(body) }), paid());
    assert.deepEqual([calls, answer.headers["X-Charged-Usd"]], [["verify"], "0.000000"], body);
  }
});

test("proof-3: a seller hears of a name that no field has", async () => {
  const cases: [string, number, boolean][] = [
    ['{"status":"ok","data":{"forecast":[1]}}', 1, false],
    ['{"status":"ok","data":{"forecasts":[]}}', 0, false],
    ['{"status":"ok","data":{"forecasts":[1]}}', 0, true],
    ["{}", 0, false],
    ["", 0, false],
    ["[null]", 0, false],
    ['{"error":"x"}', 0, false],
  ];
  const quality = { maxAgeSeconds: 60, resultKeys: ["forecasts"] };
  for (const [body, count, sold] of cases) {
    const { gate, calls, reports } = shop();
    assert.equal((await gate.handle(makeDoor({ handler: answering(body), quality }), paid())).status, 200);
    assert.deepEqual(calls, sold ? ["verify", "settle"] : ["verify"], body);
    assert.deepEqual(reports, Array(count).fill("the answer has none of the fields in resultKeys, so it counts as empty"), body);
  }
  for (const status of [204, 404]) {
    const { gate, reports } = shop();
    const handler = async () => ({ status, body: Buffer.from('{"message":"no such city"}') });
    assert.equal((await gate.handle(makeDoor({ handler, quality }), paid())).status, 200);
    assert.deepEqual(reports, []);
  }
});

test("proof-4: the name of USDC goes by its network, and any other token needs its name and version", () => {
  const extra = (terms: Partial<x.PaymentTerms>) => x.termsJson({ ...TERMS, ...terms })["extra"];
  for (const asset of [BASE, BASE.toLowerCase()]) {
    assert.deepEqual(extra({ network: "eip155:8453", asset }), { name: "USD Coin", version: "2" });
  }
  assert.deepEqual(extra({}), { name: "USDC", version: "2" });
  assert.deepEqual(extra({ assetName: "Other", assetVersion: "9" }), { name: "Other", version: "9" });
  assert.deepEqual(extra({ assetName: "", assetVersion: "" }), { name: "USDC", version: "2" });
  const app = (terms: x.PaymentTerms) => {
    const service = { name: "x", version: "1", origin: ORIGIN, description: "x" };
    return x.createApp({ service, gate: shop().gate, doors: [makeDoor({ terms: [terms] })] });
  };
  const others = [
    { ...TERMS, asset: BASE },
    { ...TERMS, network: "eip155:8453" },
    { ...TERMS, network: "solana:abc", asset: "Token1" },
  ];
  for (const other of others) {
    for (const more of [{}, { assetName: "Token" }, { assetVersion: "1" }, { assetName: "", assetVersion: "1" }]) {
      assert.throws(() => app({ ...other, ...more }), refused(/assetName and assetVersion are needed/));
    }
    app({ ...other, assetName: "Token", assetVersion: "1" });
  }
});

test("proof-5: a verify that returns something else is reported and free, a real no is still 402", async () => {
  for (const verify of [{ isValid: true }, "true", 1, null, undefined, { isValid: false }]) {
    const made = shop({ verify });
    const header = payment();
    const answer = await made.gate.handle(makeDoor(), paid(header));
    assert.deepEqual([answer.status, text(answer)["charged"], made.calls], [503, false, ["verify"]]);
    assert.deepEqual(made.reports, ["verify has to return true or false"]);
    made.says.verify = true;
    assert.equal((await made.gate.handle(makeDoor(), paid(header))).status, 200); // the payment was not used up
  }
  const no = shop({ verify: false });
  assert.deepEqual([(await no.gate.handle(makeDoor(), paid())).status, no.reports], [402, []]);
});

test("proof-7: a placeholder or the zero address is refused at the start", async () => {
  for (const bad of ["<your wallet>", "", ZERO, "0x12", "ab".repeat(20), `${WALLET}0`, `0x${"zz".repeat(20)}`, `${WALLET}\n`]) {
    for (const field of ["asset", "payTo"]) {
      const terms = [{ ...TERMS, assetName: "USDC", assetVersion: "2", [field]: bad }];
      await assert.rejects(shop().gate.handle(makeDoor({ terms }), paid()), refused(/addresses of a token contract and of your wallet/));
    }
  }
});

test("proof-9: letters stay as in Python, and what cannot be printed goes", async () => {
  const validate = () => "q fehlt für Zürich 東京 😀\r\n\u2028\u00a0\u200b";
  const answer = await shop().gate.handle(makeDoor({ validate }), paid());
  assert.equal(text(answer)["detail"], "q fehlt für Zürich 東京 😀\\u{d}\\u{a}\\u{2028}\\u{a0}\\u{200b}");
  assert.equal(x.sanitizeForLog("😀".repeat(201)), `${"😀".repeat(200)}...`);
  assert.equal(x.sanitizeForLog("ü".repeat(200)), "ü".repeat(200));
  assert.equal(x.sanitizeForLog("a\ud800"), "a\\u{d800}");
});

async function listen(t: TestContext, server: Server): Promise<string> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => (server.closeAllConnections(), server.close()));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

test("proof-8: a buyer who hangs up before the settlement is not charged and can come again", async (t) => {
  const { gate, calls } = shop();
  let begun = () => {};
  let finish = () => {};
  const slow = async () => {
    begun();
    await new Promise<void>((resolve) => (finish = resolve));
    return { status: 200, body: Buffer.from(GOOD), generatedAt: new Date() };
  };
  let handled = Promise.resolve<number>(0);
  const watched = Object.assign(Object.create(gate) as x.SellerGate, {
    handle: (door: x.Door, request: x.HttpRequest) => {
      const answer = gate.handle(door, request);
      handled = answer.then((a) => a.status);
      return answer;
    },
  });
  const service = { name: "x", version: "1", origin: ORIGIN, description: "x" };
  const url = await listen(t, createServer(x.createListener({ service, gate: watched, doors: [makeDoor({ handler: slow })] })));
  const headers = { "PAYMENT-SIGNATURE": payment() };

  const started = new Promise<void>((resolve) => (begun = resolve));
  const call = httpRequest(`${url}/weather`, { headers });
  call.on("error", () => undefined);
  call.end();
  await started;
  call.destroy();
  await new Promise((resolve) => setTimeout(resolve, 100));
  finish();
  assert.deepEqual([await handled, calls], [499, ["verify"]]);

  begun = () => setImmediate(() => finish());
  const again = await fetch(`${url}/weather`, { headers });
  assert.deepEqual([again.status, await again.text(), calls], [200, GOOD, ["verify", "verify", "settle"]]);
});

test("proof-8: without a word about the connection a call goes on as before", async () => {
  const { gate, calls } = shop();
  assert.equal((await gate.handle(makeDoor(), paid(undefined, { connected: () => true }))).status, 200);
  assert.equal((await gate.handle(makeDoor(), paid(undefined, { connected: () => false }))).status, 499);
  assert.deepEqual(calls, ["verify", "settle", "verify"]);
});

const README = readFileSync(new URL("../README.md", import.meta.url), "utf8");
const block = (language: string): string => {
  const found = new RegExp("```" + language + "\\n([^]*?)```").exec(README)?.[1];
  assert.ok(found, language);
  return found;
};

/** The seller of the readme in a process of its own. Only the wallet, the service, the port and the package are changed. */
async function readmeSeller(t: TestContext) {
  const good = { success: true, transaction: TX, network: TERMS.network };
  const says: Record<string, [number, unknown]> = { verify: [200, { isValid: true, payer: PAYER }], settle: [200, good] };
  const asked: { what: string; question: JsonObject; agent: string | undefined }[] = [];
  const service = await listen(
    t,
    createServer(async (message, response) => {
      const chunks: Buffer[] = [];
      for await (const chunk of message as AsyncIterable<Buffer>) chunks.push(chunk);
      const what = message.url?.split("/").at(-1) ?? "";
      const question = JSON.parse(Buffer.concat(chunks).toString()) as JsonObject;
      asked.push({ what, question, agent: message.headers["user-agent"] });
      const [status, answer] = says[what] ?? [404, {}];
      response.writeHead(status).end(typeof answer === "string" ? answer : JSON.stringify(answer));
    }),
  );
  const folder = mkdtempSync(join(tmpdir(), "x402-readme-"));
  t.after(() => rmSync(folder, { recursive: true }));
  const command = /^node -e '([^]*)'\n$/.exec(block("sh"))?.[1];
  assert.ok(command);
  execFileSync(process.execPath, ["-e", command], { cwd: folder });
  assert.equal(statSync(join(folder, "signing.pem")).mode & 0o777, 0o600);
  assert.throws(() => execFileSync(process.execPath, ["-e", command], { cwd: folder, stdio: "ignore" })); // never overwritten

  let code = block("js");
  const changes = {
    "<your wallet>": WALLET,
    "https://x402.org/facilitator": `${service}/facilitator`,
    '"@apix402data/x402-proof-plugin"': JSON.stringify(new URL("../src/index.ts", import.meta.url).href),
    '.listen(8080, "127.0.0.1");': '.listen(0, "127.0.0.1", function () { console.log(this.address().port); });',
  };
  for (const [old, now] of Object.entries(changes)) {
    assert.equal(code.split(old).length, 2, old);
    code = code.replace(old, () => now);
  }
  writeFileSync(join(folder, "seller.mjs"), code);
  const child = spawn(process.execPath, ["seller.mjs"], { cwd: folder, stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => child.kill());
  let reports = "";
  child.stderr.on("data", (chunk: Buffer) => (reports += chunk.toString()));
  const [port] = (await once(child.stdout, "data")) as [Buffer];
  const url = `http://127.0.0.1:${port.toString().trim()}`;
  const buy = async () => {
    const unpaid = await fetch(`${url}/weather`);
    assert.equal(unpaid.status, 402);
    const offer = read(unpaid.headers.get("PAYMENT-REQUIRED") ?? "") as { accepts: JsonObject[] };
    const header = payment(offer.accepts[0]);
    return { header, answer: await send(header) };
  };
  const send = (header: string) => fetch(`${url}/weather`, { headers: { "PAYMENT-SIGNATURE": header } });
  return { url, says, good, asked, buy, send, reports: () => reports };
}

test("proof-1, proof-6: the seller of the readme sells", async (t) => {
  const seller = await readmeSeller(t);
  const { header, answer } = await seller.buy();
  const body = Buffer.from(await answer.arrayBuffer());
  assert.deepEqual([answer.status, body.toString(), seller.reports()], [200, '{"results":[{"celsius":20}]}', ""]);
  assert.equal((read(answer.headers.get("PAYMENT-RESPONSE") ?? "") as JsonObject)["transaction"], TX);
  const keys = x.readJwks(Buffer.from(await (await fetch(`${seller.url}/.well-known/jwks.json`)).arrayBuffer()));
  const receipt = x.verifyReceipt(answer.headers.get("X-x402-Proof") ?? "", keys, { body, now: new Date() });
  assert.equal(receipt.amountAtomic, "10000");
  const sent = read(header) as { accepted: JsonObject };
  assert.deepEqual(sent.accepted["extra"], { name: "USDC", version: "2" });
  assert.deepEqual(seller.asked.map((a) => [a.what, a.agent]), [["verify", "x402-seller"], ["settle", "x402-seller"]]);
  for (const { question } of seller.asked) {
    assert.deepEqual(question, { x402Version: 2, paymentPayload: sent, paymentRequirements: sent.accepted });
  }
});

test("proof-1: what the seller of the readme makes of the answers of a payment service", async (t) => {
  const seller = await readmeSeller(t);
  const failed = { success: false, transaction: "", network: TERMS.network };
  const settlements: [[number, unknown], number, number][] = [
    [[200, { ...failed, errorReason: "insufficient_funds" }], 402, 200],
    [[200, { ...failed, errorReason: "transaction_failed" }], 502, 409],
    [[200, { ...failed, errorReason: "invalid_exact_evm_nonce_already_used" }], 502, 409],
    [[200, { ...failed, errorReason: "insufficient_funds", transaction: TX }], 502, 409],
    [[200, failed], 502, 409],
    [[200, { success: true, transaction: "" }], 502, 409],
    [[200, { success: "true", transaction: TX }], 502, 409],
    [[200, "not json"], 502, 409],
    [[500, { ...failed, errorReason: "insufficient_funds" }], 502, 409],
  ];
  for (const [said, status, again] of settlements) {
    seller.says["settle"] = said;
    const before = seller.reports().length;
    const { header, answer } = await seller.buy();
    assert.deepEqual([answer.status, (await answer.text()).includes("results")], [status, false], JSON.stringify(said));
    if (status === 502) {
      // Whoever may have been paid without delivering is told.
      const reason = said[0] === 200 && typeof said[1] === "object" ? (said[1] as { errorReason?: string }).errorReason : undefined;
      const told = () => seller.reports().slice(before).includes(reason ?? "\n");
      for (let i = 0; i < 200 && !told(); i++) await new Promise((ready) => setTimeout(ready, 5));
      assert.ok(told(), JSON.stringify(said));
    }
    seller.says["settle"] = [200, seller.good];
    assert.equal((await seller.send(header)).status, again, JSON.stringify(said));
  }
  const checks: [[number, unknown], number][] = [[[200, { isValid: false }], 402], [[200, {}], 503], [[401, { error: "key" }], 503]];
  for (const [said, status] of checks) {
    seller.says["verify"] = said;
    assert.equal((await seller.buy()).answer.status, status, JSON.stringify(said));
  }
});

test("proof-1: another form of settle is reported with the right ones", async () => {
  for (const settle of ["settled", ["settled", TX], { success: true, transaction: TX }, { state: "settled", payment_ref: TX }, null]) {
    const { gate, reports } = shop({ settle });
    assert.equal((await gate.handle(makeDoor(), paid())).status, 502);
    assert.match(reports[0] ?? "", /\{ state: "settled", paymentRef: transaction \}/);
  }
});

test("proof-6: the readme names what a seller has to know", () => {
  for (const word of ["resultKeys", "assetName", "assetVersion", '`"10000"` is $0.01', "Ed25519", "seller-guide.md"]) {
    assert.ok(README.includes(word), word);
  }
});
