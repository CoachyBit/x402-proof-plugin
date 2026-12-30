# Order of a paid call

1. **No payment, or one that does not fit: 402.** The request body is not looked at yet. A buyer who sends a broken
   request without paying learns the price first. Compared are the terms that the buyer names, and in the signed
   authorization the wallet, the amount and the times: a payment may not stay valid for longer than
   `max_timeout_seconds` plus 60 seconds. Only a body that is larger than the server allows, or that has no readable
   length, is refused before that (413, 411 or 400).
2. **The nonce is claimed until the payment has expired.** A second copy gets 409, also when both arrive at once. Its
   body says `"charged": null`, because the first copy may have been charged.
3. **`verify`** asks your payment service. If it cannot be reached: 503, nothing charged.
4. **`validate`** checks the request and returns a text or nothing. It cannot be async. A broken request gets 400, nothing
   charged, and the same payment can be sent again.

   **Your code runs a few times at most without a charge.** A payment that was not charged stays good, so the buyer can send it
   again. After 3 runs of the handler for one signed payment, or 50 for one wallet, that nobody paid for within an hour, the
   answer is 429 `too_many_free_answers` with `Retry-After`, and neither `verify` nor the handler is asked. Paid calls have no
   limit. Change it with `retries=RetryLimit(per_payment=3, per_wallet=50, window_seconds=3600)` (Node:
   `retries: new RetryLimit({ perPayment: 3, perWallet: 50, windowSeconds: 3600 })`). It is kept in memory, so each process
   counts for itself.
5. **The handler runs, then `qualityCheck`.** It stops at the first that is true, so an answer always gets the same
   reason:

   | Order | The handler's answer | Reason |
   |---|---|---|
   | 1 | names a reason itself: `refund_reason` (Node: `refundReason`) | that one |
   | 2 | status 204 or 404 | `empty_result` |
   | 3 | another status than 2xx, a body over the limit, or nothing usable | `upstream_error` |
   | 4 | marked as degraded | `degraded_upstream` |
   | 5 | an empty body | `empty_result` |
   | 6 | broken JSON, or an error page: HTML, a short plain text or a JSON object that holds only an error message | `upstream_error` |
   | 6a | JSON with `"ok": false` or `"success": false` in its outermost object, also with results beside it | `upstream_error` |
   | 7 | JSON with an `error` or `errors` (a text, `true`, or a list or object with something in it) and nothing in its result fields | `upstream_error` |
   | 8 | JSON without results, or an HTML page without any content | `empty_result` |
   | 9 | not what the `schema` of the door says | `schema_mismatch` |
   | 10 | no `generated_at`, one older than `max_age_seconds`, or one more than 60 seconds in the future | `stale_data` |

   An HTML page is an error page when its title or first heading begins as an error message does ("404", "Page not found | Shop",
   "502 Bad Gateway") and it has at most 5,000 letters of text, so that an article about errors is sold. A JSON object is an
   error message when all its fields are those of one (`status`, `code`, `message`, `detail` and the like) and it names a status
   from 400 to 599 or says one of the known sentences. `{"url":"https://a.example","status":404}` is therefore sold. The cases in
   `docs/examples/answer-cases.json` are tested in both languages.

   Error messages are also found one level or more inside: `{"data":{"error":"x"}}`, `{"results":["404 page not found"]}` or
   `["Not Found"]`, when there is nothing else. A row such as `{"url":"https://a.example","error":"timeout"}` in a list is a
   result, and is sold. Pages and texts are read by their byte order mark or the charset of the content type (UTF-8, UTF-16, UTF-32,
   and every charset that writes English letters as ASCII), with HTML entities, full-width letters and unseen letters resolved.
   **If you sell an `ok` that can be false**, for example a check whether a site is up, name it: `result_keys=("ok",)`.

   Rows 7 and 8 look at the fields named in `result_keys` (Node: `resultKeys`). When none of them holds anything, the answer
   has no results. They are looked for in the outermost object and, if none is there, in the objects inside it, level by level.
   If no field has one of the names, `on_error` gets a report. Without this setting `results`, `result`, `items`, `data` and `rows` are looked for, and an answer that has
   none of these is only empty when all its values are. So `{"city":"Berlin","forecasts":[]}` is charged unless you name
   `forecasts`. `null`, `""`, `[]` and `{}` are nothing, also inside each other; `0` and `false` are something. A number in
   `error` is not taken for an error, because it can be a margin of error. Without the setting, a good answer that has `errors`
   as its content, or an empty `items` beside other fields inside `data`, costs $0 as well: name the fields. The cases in `docs/examples/quality-cases.json`
   are tested in both languages.

   `unsafe_quote` (a check told the buyer not to pay) comes only from the handler, because this plugin does not know your
   checks. `schema_mismatch` (a field is missing or has the wrong type) comes from the handler or from the `schema` of the door.
   A reason has to be exactly one of the six texts (`docs/schemas/refund-reason.schema.json`). Any other value, a field
   with another name or type, and an error in the check itself all mean `upstream_error`: reported, and not charged.
   With a reason the buyer gets only a fixed notice with status 200, and the receipt's hash is the hash of that notice.
   The handler's own body, status and content type are thrown away.
6. **`settle`** moves the money, and the answer goes out with a receipt and with `PAYMENT-RESPONSE`: base64 of
   `{"success":true,"transaction":"0x...","network":"eip155:8453","payer":"0x..."}`, as x402 version 2 has it.

A buyer who hangs up can be charged without getting the answer. In Node the listener notices it: if the buyer is gone before
`settle`, nothing is charged and the same payment can be sent again. If you call `SellerGate.handle` yourself, give the
request a function `connected`. WSGI has no way to notice it. Whoever hangs up during `settle`, or at any time under WSGI, has
paid, and the same payment then gets 409.

If `settle` gives no clear answer, the buyer gets 502 `settlement_unknown` without the data, and the payment stays
locked until it has expired. After that nobody can settle it any more. Look the nonce up on the chain before you do anything
else.

A call uses the door as it was at the start. A new price, wallet, age limit or handler counts from the next call on. What the
handler changes while it runs is not settled and not signed: in Node it is ignored, in Python the objects cannot be changed.

In Node your payment service therefore gets a copy of the terms, and not your own object. If you have more than one service,
choose by a field such as `network`. A field that this package does not know is refused at the start (`malformed_input`).

## Address and paths

A buyer compares the address and the path in the receipt with what it asked for, after the money has moved. So both have
one spelling only:

- `origin` is lower case, without a default port (`:443`), a dot or slash at the end, a percent sign or a user name. Anything
  else is refused at the start (`malformed_input`).
- The path of a door has no percent sign, and a request gets 404 before any payment is looked at when its path is not
  exactly the one of the door. So a framework that ignores upper case or a slash at the end, or that cuts off the prefix of a
  mounted application, has to hand over the path as the buyer sent it, and the door has to be made with that path.
- **WSGI hands over the path decoded.** `SellerApp` sees a percent sign only when the server also gives the path as it was
  sent, in `REQUEST_URI` or `RAW_URI`; for example gunicorn and uWSGI do, and `wsgiref` does not. Without it, a buyer who
  asks for `/d%61ta` pays for `/data` and gets a receipt that does not fit. If your server does not give it, refuse a
  percent sign in the path in front of this plugin. The same holds when a framework calls `SellerGate.handle` with a decoded
  path.

The payment is read from `PAYMENT-SIGNATURE`, or from `X-PAYMENT` when the first one is missing or empty. Upper and lower
case make no difference.

## Connect your payment service

A payment service (in x402 a "facilitator") checks and settles payments. The readme of each package has a complete example
for every service with `/verify` and `/settle` of x402 version 2. Both get
`{"x402Version": 2, "paymentPayload": ..., "paymentRequirements": ...}`: the payment as the buyer sent it (`payment.raw`, base64
of JSON), and the terms from `terms.as_json()` (Node: `termsJson(terms)`).

| The service answers | `verify` or `settle` returns, in Python | in Node | The buyer |
|---|---|---|---|
| `/verify`: `"isValid": true` or `false` | `True` or `False` | `true` or `false` | goes on, or gets 402 |
| `/verify`: an error, or nothing | raises an error | throws an error | gets 503, nothing charged |
| `/settle`: `"success": true` and a `transaction` | `SettleResult(Settlement.SETTLED, transaction)` | `{ state: "settled", paymentRef: transaction }` | gets the data |
| `/settle`: `"success": false`, no `transaction`, and a reason that surely comes before the payment, for example `insufficient_funds` | `SettleResult(Settlement.REFUSED)` | `{ state: "refused" }` | gets 402 and can pay again |
| `/settle`: everything else | an error, or `SettleResult(Settlement.UNKNOWN)` without a report | an error, or `{ state: "unknown" }` without a report | gets 502 without the data |

- **Another form counts as unknown.** The money may have moved, and the buyer gets no data. Never return the whole answer of the
  service, or only the transaction.
- **When in doubt, `unknown`.** `transaction_failed`, "nonce already used", a timeout and an error status do not say that no money
  moved. With `refused` the buyer signs a second payment, and may pay twice.
- Test it with `https://x402.org/facilitator`, which knows only test networks. It refuses requests that call themselves
  `Python-urllib`, so name your program in `User-Agent`.

## Token name and version

A buyer signs the name and version of the token contract. `asset_name` and `asset_version` (Node: `assetName`, `assetVersion`)
are filled in for USDC on Ethereum, Optimism, Polygon, World Chain, Base, Arbitrum and Avalanche, and on the test networks
Ethereum Sepolia, Polygon Amoy, World Chain Sepolia, Base Sepolia, Arbitrum Sepolia and Avalanche Fuji. USDC is not called the
same everywhere: `USD Coin` on Base, `USDC` on Base Sepolia. For any other token both are needed, or the seller does not start.

On `eip155` networks `asset` and `pay_to` have to be addresses, and not the zero address. `x402-proof --check` looks at that too.

## What you have to provide

- **A payment service** with `verify` and `settle`. `verify` has to check the signature, the payer's balance and that
  the nonce is unused; this plugin does not check signatures. `settle` must answer `unknown`, never `refused`, when it
  does not know. `refused` frees the payment to be sent again. The reference it returns has to be 1 to 512 printable
  ASCII characters, or the paid answer goes out without a receipt and without `PAYMENT-RESPONSE`. See
  [Connect your payment service](#connect-your-payment-service).
- **A shared nonce store** if more than one process serves a door. The built-in one is for a single process. `claim`
  has to give exactly true or false. Anything else counts as a failed store: 503, and nothing is charged.
- **A limit on requests.** The plugin limits free answers per payment and per wallet, but a buyer can have many wallets. Limit
  requests per caller in front of it.
- **A server that gives the path as it was sent**, if you use WSGI; see [Address and paths](#address-and-paths).
- **The signing key.** Create it on the server, keep it out of the repository, and give each new key a new `kid`.
