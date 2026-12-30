> Version 0.1.0. `npm install @apix402data/x402-proof-plugin` (Node 22.18 or newer)

# x402 proof plugin for Node

Seller side of x402 version 2: signed receipts (`X-x402-Proof`), $0 for bad answers, and discovery documents that
agree. It does not hold a wallet and it does not move money: you connect your own payment service.

## A complete seller

1. Install this package: `npm install @apix402data/x402-proof-plugin`
2. Make the signing key. It has to be Ed25519, and the command never overwrites a file:

```sh
node -e 'const pem = crypto.generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
fs.writeFileSync("signing.pem", pem, { mode: 0o600, flag: "wx" });'
```

3. Save this as `seller.mjs` and put in your address and your wallet:

```js
// seller.mjs sells GET /weather for $0.01 in USDC on the Base test network.
import { createPrivateKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createListener, SellerGate, SigningKey, termsJson } from "@apix402data/x402-proof-plugin";

const ORIGIN = "https://seller.example"; // your public address
const WALLET = "<your wallet>"; // where the money goes: 0x and 40 hex characters
const FACILITATOR = "https://x402.org/facilitator"; // test networks only
const FACILITATOR_HEADERS = { "User-Agent": "x402-seller" }; // and the key of your account, if the service wants one

// The payment service says these before it sends anything, so no money has moved.
const REFUSED = [
  "insufficient_funds",
  "invalid_exact_evm_insufficient_balance",
  "invalid_exact_evm_payload_signature",
  "invalid_exact_evm_payload_authorization_valid_before",
];

async function ask(what, payment, terms) {
  const answer = await fetch(`${FACILITATOR}/${what}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...FACILITATOR_HEADERS },
    body: JSON.stringify({
      x402Version: 2,
      paymentPayload: JSON.parse(Buffer.from(payment.raw, "base64").toString()),
      paymentRequirements: termsJson(terms),
    }),
    signal: AbortSignal.timeout(60_000),
  });
  if (!answer.ok) throw new Error(`the payment service answered ${answer.status}`);
  return answer.json();
}

/** Connects the plugin to a payment service that speaks x402 version 2. */
const facilitator = {
  async verify(payment, terms) {
    return (await ask("verify", payment, terms)).isValid;
  },
  async settle(payment, terms) {
    const { success, transaction, errorReason } = await ask("settle", payment, terms);
    if (success === true && transaction) return { state: "settled", paymentRef: transaction };
    if (success === false && !transaction && REFUSED.includes(errorReason)) return { state: "refused" };
    // Every error counts as unknown: the money may have moved. It goes to onError, so that you can look it up.
    throw new Error(`settlement unclear: ${JSON.stringify([success, errorReason, transaction])}`);
  },
};

const door = {
  method: "GET",
  path: "/weather",
  description: "Current temperature of one city.",
  terms: [
    {
      network: "eip155:84532", // Base Sepolia
      asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", // USDC there
      amountAtomic: "10000", // millionths of a dollar: $0.01
      payTo: WALLET,
    },
  ],
  quality: { maxAgeSeconds: 300, resultKeys: ["results"] },
  async handler(request) {
    const measuredAt = new Date(); // when your data was made
    return { status: 200, body: Buffer.from('{"results":[{"celsius":20}]}'), generatedAt: measuredAt };
  },
};
const key = new SigningKey("seller-2026-01", createPrivateKey(readFileSync("signing.pem")));
const gate = new SellerGate({ origin: ORIGIN, key, backend: facilitator });
const service = { name: "Weather", version: "1.0.0", origin: ORIGIN, description: "Sells weather." };
createServer(createListener({ service, gate, doors: [door] })).listen(8080, "127.0.0.1");
```

4. Start it with `node seller.mjs`. A request without a payment, `curl -i http://127.0.0.1:8080/weather`, has to give 402.

The types `Door`, `PaymentBackend`, `PaymentTerms` and `SettleResult` are exported for TypeScript.

## Connect your payment service

The plugin never moves money. Two functions of yours ask a payment service (in x402 a "facilitator") to do it. The example
above works with every service that has `/verify` and `/settle` of x402 version 2.

- **Test first.** `https://x402.org/facilitator` is public and knows only test networks. Test USDC is free at
  `https://faucet.circle.com`.
- **For real money** you need a service that supports your network, mostly with an account. Put its address into
  `FACILITATOR` and its key into `FACILITATOR_HEADERS`, read from the environment and never written into the code. Then
  change `network` and `asset`, and buy from yourself once before you announce the address.

| The payment service answers | Return | The buyer |
|---|---|---|
| `/verify`: `"isValid": true` or `false` | exactly `true` or `false` | goes on, or gets 402 |
| `/verify`: an error, or nothing | raise an error | gets 503, nothing charged |
| `/settle`: `"success": true` and a `transaction` | `{ state: "settled", paymentRef: transaction }` | gets the data and the receipt |
| `/settle`: `"success": false`, no `transaction`, and a reason that surely comes before the payment | `{ state: "refused" }` | gets 402 and can pay again |
| `/settle`: everything else, also an error, a timeout or `"success": false` with a `transaction` | throw an error, which is also reported to you. `{ state: "unknown" }` does the same without a report | gets 502 without the data, and must not pay again |

**Return exactly these forms.** `settle` runs after the data is ready and moves the money. If it then returns something
else, such as the whole answer of the service or only the transaction, the plugin cannot know whether the money moved. The
buyer has paid and gets 502 `settlement_unknown` instead of the data. `onError` gets a report each time, by default one line
on stderr, so watch it during your first test.

## Token and price

`amountAtomic` counts the smallest unit of the token. USDC has six decimals: `"10000"` is $0.01 and `"1000000"` is $1.00.

A buyer signs the name and version of the token. If they are wrong, the payment service refuses every payment. For USDC on
these networks they are filled in:

| Network | `network` | `asset` | `assetName` | `assetVersion` |
|---|---|---|---|---|
| Base | `eip155:8453` | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `USD Coin` | `2` |
| Base Sepolia (test) | `eip155:84532` | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` | `USDC` | `2` |
| Polygon | `eip155:137` | `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` | `USD Coin` | `2` |
| Arbitrum | `eip155:42161` | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` | `USD Coin` | `2` |

Also for USDC on Ethereum, Optimism, Avalanche and World Chain, and on their test networks except Optimism's. Any other
token needs both, exactly as its contract answers to `name()` and `version()`. It also has to support EIP-3009
(`transferWithAuthorization`).

## When an answer is free

An empty, stale, degraded or failed answer costs $0. So that the plugin sees that an answer is empty, name the fields that
hold your results:

| Setting | `{"city":"Berlin","forecasts":[]}` |
|---|---|
| `resultKeys: ["forecasts"]` | $0, `empty_result` |
| nothing set | charged: the plugin cannot know that `forecasts` is what the buyer paid for |

- With `resultKeys`, an answer in which none of these fields holds anything is empty. The names are looked for in the
  outermost object and, if none is there, in the objects inside it, so `{"status":"ok","data":{"forecasts":[...]}}` works too.
  If no field has one of the names, `onError` gets a report: a name may be wrong.
- Without it, `results`, `result`, `items`, `data` and `rows` are looked for. An answer with none of them is only empty when
  all its values are, for example `{"weather":null}`.
- `null`, `""`, `[]` and `{}` are nothing, also inside each other. `0` and `false` are something.
- **Name the fields also when a good answer can look empty or broken.** Without `resultKeys`, all of these cost $0, and the buyer
  does not get the answer: `{"valid":false,"errors":["line 3"]}`, `{"price":5,"error":{"code":0}}` and
  `{"data":{"order_id":7,"items":[]}}`. With `["valid"]`, `["price"]` and `["order_id"]` they are sold.
- An `error` or `errors` with something in it, such as `{"error":"city not found"}`, costs $0 (`upstream_error`), unless a
  result field holds something. So does
  `"ok": false` or `"success": false` in the outermost object, also with results beside it. If that is what you sell, name
  it: `resultKeys: ["ok"]`. For any other way to say that something went wrong, return another status than 2xx, or set
  `refundReason` to `"upstream_error"`.
- **Say with `generatedAt` when the data was made. Without it an answer costs $0** (`stale_data`), because nobody could tell the
  buyer how old it is. For something that is made during the call, that is now.
- **An error page with status 200 costs $0** (`upstream_error`): a page or a short text that says "404 Not Found", "Bad Gateway",
  "Access Denied" and the like, or an object that holds only an error message, such as `{"message":"Not Found"}`. A page without
  any content, for example the empty page of an app that runs in the browser, is empty (`empty_result`). An article about
  such errors is sold.
- **Say what a good answer looks like**, and one with a missing field or a field of another type costs $0 (`schema_mismatch`):

```ts
quality: {
  maxAgeSeconds: 300,
  resultKeys: ["forecasts"],
  schema: {
    type: "object",
    required: ["forecasts"],
    properties: {
      forecasts: { type: "array", items: { required: ["celsius"], properties: { celsius: { type: "number" } } } },
    },
  },
}
```

  The schema is JSON Schema with `type`, `properties`, `required` and `items`. Any other rule, such as `enum`, is refused at
  the start, so that nobody believes that it is checked.

The buyer of a free answer gets `{"ok":false,"charged":false,"zero_burn":true,"refund_reason":"...","reason":"..."}`, signed like
every other answer. `reason` says the same as `refund_reason` in more detail, for example
`wrong_type: forecasts[].celsius is not number`.

## Check your own doors without paying

`await gate.crawlVerifyHook(door, { method: "GET", path: "/weather", query: "", headers: {}, body: new Uint8Array() })` runs the handler and exactly the check
above, and returns `verdict` (`PASS`, `FAIL` or `UNKNOWN`), `reason` and `quarantine_eligible`. It costs $0: no payment is
read, verified or settled, no receipt is signed, and the data is not returned. `quarantine_eligible` is true when the answer is
broken in a way that no buyer can use (`upstream_error`, `schema_mismatch`), and false when nothing was found or the data was too
old. `UNKNOWN` means that the door refused the probe itself. It is a function for your own program and not a public address:
do not put it behind one. A crawler that already has an answer asks `crawlVerifyHook(answer, policy, now)`.

## What else you have to provide

- **A shared nonce store** if more than one process serves a door. The built-in one is for a single process.
- **A limit on free answers** per caller, because a buyer can ask for empty results on purpose.
- **The signing key.** Create it on the server, keep it out of the repository, and give each new key a new `kid`.
- **Patience with lost connections.** If a buyer has hung up before `settle`, nothing is charged and the same payment can be
  sent again. Whoever hangs up during `settle` has paid, gets nothing, and the same payment gives 409.

## Order of a paid call

No payment or one that does not fit: 402. A second copy of a payment: 409. Then `verify`, then `validate` (400, nothing
charged), then the handler and the quality check, and only then `settle`. A paid answer has the receipt in `X-x402-Proof` and
the standard confirmation with the transaction in `PAYMENT-RESPONSE`. An empty, stale, degraded or failed answer costs $0,
and the signed notice says why. If `settle` gives no clear answer, the buyer gets 502
`settlement_unknown`: look the nonce up on the chain before you do anything else.

## Address and paths

`origin` is `https://name` in lower case, without a default port or a dot or slash at the end. A path with a percent sign is
never paid, because the receipt would not fit what the buyer asked for.

Compare the `code` of an error, not its class.

Every detail is in `docs/seller-guide.md` of the repository.

License: MIT, see `LICENSE`.
