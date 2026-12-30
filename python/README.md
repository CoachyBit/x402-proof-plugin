> Version 0.1.0. Not on PyPI. For Python 3.11 or newer, from GitHub:
> `pip install "x402-proof-plugin @ git+https://github.com/CoachyBit/x402-proof-plugin@v0.1.0#subdirectory=python"`

# x402-proof-plugin for Python

Seller side of x402 version 2: signed receipts (`X-x402-Proof`), $0 for bad answers, and discovery documents that
agree. It does not hold a wallet and it does not move money: you connect your own payment service.

## A complete seller

1. Install this package, and a server for it:
   `pip install "x402-proof-plugin @ git+https://github.com/CoachyBit/x402-proof-plugin@v0.1.0#subdirectory=python" gunicorn`
2. Make the signing key. It has to be Ed25519, and the command never overwrites a file:

```sh
python -c 'import os
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
pem = Ed25519PrivateKey.generate().private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
os.write(os.open("signing.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), pem)'
```

3. Save this as `seller.py` and put in your address and your wallet:

```python
"""seller.py sells GET /weather for $0.01 in USDC on the Base test network."""

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from x402_proof_plugin import (
    Door,
    HttpRequest,
    PaymentPayload,
    PaymentTerms,
    QualityPolicy,
    SellerApp,
    SellerGate,
    SellerResponse,
    Service,
    Settlement,
    SettleResult,
    SigningKey,
)

ORIGIN = "https://seller.example"  # your public address
WALLET = "<your wallet>"  # where the money goes: 0x and 40 hex characters
FACILITATOR = "https://x402.org/facilitator"  # test networks only
FACILITATOR_HEADERS = {"User-Agent": "x402-seller"}  # and the key of your account, if the service wants one

# The payment service says these before it sends anything, so no money has moved.
REFUSED = {
    "insufficient_funds",
    "invalid_exact_evm_insufficient_balance",
    "invalid_exact_evm_payload_signature",
    "invalid_exact_evm_payload_authorization_valid_before",
}


class Facilitator:
    """Connects the plugin to a payment service that speaks x402 version 2."""

    def _ask(self, what: str, payment: PaymentPayload, terms: PaymentTerms) -> dict[str, Any]:
        question = {
            "x402Version": 2,
            "paymentPayload": json.loads(base64.b64decode(payment.raw)),
            "paymentRequirements": terms.as_json(),
        }
        headers = {"Content-Type": "application/json", **FACILITATOR_HEADERS}
        request = Request(f"{FACILITATOR}/{what}", json.dumps(question).encode(), headers)
        with urlopen(request, timeout=60) as answer:  # an error status raises
            found: dict[str, Any] = json.loads(answer.read())
            return found

    def verify(self, payment: PaymentPayload, terms: PaymentTerms) -> bool:
        return self._ask("verify", payment, terms)["isValid"] is True

    def settle(self, payment: PaymentPayload, terms: PaymentTerms) -> SettleResult:
        answer = self._ask("settle", payment, terms)
        transaction = answer.get("transaction")
        if answer.get("success") is True and transaction:
            return SettleResult(Settlement.SETTLED, transaction)
        if answer.get("success") is False and not transaction and answer.get("errorReason") in REFUSED:
            return SettleResult(Settlement.REFUSED)
        # Every error counts as UNKNOWN: the money may have moved. It goes to on_error, so that you can look it up.
        raise RuntimeError(
            f"settlement unclear: {answer.get('success')!r}, {answer.get('errorReason')!r}, {transaction!r}"
        )


def weather(request: HttpRequest) -> SellerResponse:
    measured_at = datetime.now(UTC)  # when your data was made
    return SellerResponse(200, b'{"results":[{"celsius":20}]}', generated_at=measured_at)


door = Door(
    "GET",
    "/weather",
    "Current temperature of one city.",
    (
        PaymentTerms(
            network="eip155:84532",  # Base Sepolia
            asset="0x036CbD53842c5426634e7929541eC2318f3dCF7e",  # USDC there
            amount_atomic="10000",  # millionths of a dollar: $0.01
            pay_to=WALLET,
        ),
    ),
    handler=weather,
    quality=QualityPolicy(max_age_seconds=300, result_keys=("results",)),
)
key = SigningKey("seller-2026-01", load_pem_private_key(Path("signing.pem").read_bytes(), None))
gate = SellerGate(ORIGIN, key, backend=Facilitator())
app = SellerApp(Service("Weather", "1.0.0", ORIGIN, "Sells weather."), gate, (door,))
```

4. Start it with `gunicorn --workers 1 --threads 8 seller:app`, and look at it from outside with
   `x402-proof --check http://127.0.0.1:8000 --allow-local`, which never pays.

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
| `/verify`: `"isValid": true` or `false` | exactly `True` or `False` | goes on, or gets 402 |
| `/verify`: an error, or nothing | raise an error | gets 503, nothing charged |
| `/settle`: `"success": true` and a `transaction` | `SettleResult(Settlement.SETTLED, transaction)` | gets the data and the receipt |
| `/settle`: `"success": false`, no `transaction`, and a reason that surely comes before the payment | `SettleResult(Settlement.REFUSED)` | gets 402 and can pay again |
| `/settle`: everything else, also an error, a timeout or `"success": false` with a `transaction` | raise an error, which is also reported to you. `SettleResult(Settlement.UNKNOWN)` does the same without a report | gets 502 without the data, and must not pay again |

**Return exactly these forms.** `settle` runs after the data is ready and moves the money. If it then returns something
else, such as the whole answer of the service or only the transaction, the plugin cannot know whether the money moved. The
buyer has paid and gets 502 `settlement_unknown` instead of the data. `on_error` gets a report each time, by default one line
in the log, so watch it during your first test.

## Token and price

`amount_atomic` counts the smallest unit of the token. USDC has six decimals: `"10000"` is $0.01 and `"1000000"` is $1.00.

A buyer signs the name and version of the token. If they are wrong, the payment service refuses every payment. For USDC on
these networks they are filled in:

| Network | `network` | `asset` | `asset_name` | `asset_version` |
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
| `result_keys=("forecasts",)` | $0, `empty_result` |
| nothing set | charged: the plugin cannot know that `forecasts` is what the buyer paid for |

- With `result_keys`, an answer in which none of these fields holds anything is empty. The names are looked for in the
  outermost object and, if none is there, in the objects inside it, so `{"status":"ok","data":{"forecasts":[...]}}` works too.
  If no field has one of the names, `on_error` gets a report: a name may be wrong.
- Without it, `results`, `result`, `items`, `data` and `rows` are looked for. An answer with none of them is only empty when
  all its values are, for example `{"weather":null}`.
- `null`, `""`, `[]` and `{}` are nothing, also inside each other. `0` and `false` are something.
- **Name the fields also when a good answer can look empty or broken.** Without `result_keys`, all of these cost $0, and the buyer
  does not get the answer: `{"valid":false,"errors":["line 3"]}`, `{"price":5,"error":{"code":0}}` and
  `{"data":{"order_id":7,"items":[]}}`. With `("valid",)`, `("price",)` and `("order_id",)` they are sold.
- An `error` or `errors` with something in it, such as `{"error":"city not found"}`, costs $0 (`upstream_error`), unless a
  result field holds something. So does
  `"ok": false` or `"success": false` in the outermost object, also with results beside it. If that is what you sell, name
  it: `result_keys=("ok",)`. For any other way to say that something went wrong, return another status than 2xx, or set
  `refund_reason` to `RefundReason.UPSTREAM_ERROR`.
- **Say with `generated_at` when the data was made. Without it an answer costs $0** (`stale_data`), because nobody could tell the
  buyer how old it is. For something that is made during the call, that is now.
- **An error page with status 200 costs $0** (`upstream_error`): a page or a short text that says "404 Not Found", "Bad Gateway",
  "Access Denied" and the like, or an object that holds only an error message, such as `{"message":"Not Found"}`. A page without
  any content, for example the empty page of an app that runs in the browser, is empty (`empty_result`). An article about
  such errors is sold.
- **Say what a good answer looks like**, and one with a missing field or a field of another type costs $0 (`schema_mismatch`):

```python
quality = QualityPolicy(
    max_age_seconds=300,
    result_keys=("forecasts",),
    schema={
        "type": "object",
        "required": ["forecasts"],
        "properties": {
            "forecasts": {
                "type": "array",
                "items": {"required": ["celsius"], "properties": {"celsius": {"type": "number"}}},
            }
        },
    },
)
```

  The schema is JSON Schema with `type`, `properties`, `required` and `items`. Any other rule, such as `enum`, is refused at
  the start, so that nobody believes that it is checked.

The buyer of a free answer gets `{"ok":false,"charged":false,"zero_burn":true,"refund_reason":"...","reason":"..."}`, signed like
every other answer. `reason` says the same as `refund_reason` in more detail, for example
`wrong_type: forecasts[].celsius is not number`.

## Check your own doors without paying

`gate.crawl_verify_hook(door, HttpRequest("GET", "/weather", {}))` runs the handler and exactly the check
above, and returns `verdict` (`PASS`, `FAIL` or `UNKNOWN`), `reason` and `quarantine_eligible`. It costs $0: no payment is
read, verified or settled, no receipt is signed, and the data is not returned. `quarantine_eligible` is true when the answer is
broken in a way that no buyer can use (`upstream_error`, `schema_mismatch`), and false when nothing was found or the data was too
old. `UNKNOWN` means that the door refused the probe itself. It is a function for your own program and not a public address:
do not put it behind one. A crawler that already has an answer asks `crawl_verify_hook(answer, policy, now=now)`.

## What else you have to provide

- **A shared nonce store** if more than one process serves a door. The built-in one is for a single process.
- **A limit on free answers** per caller, because a buyer can ask for empty results on purpose.
- **The signing key.** Create it on the server, keep it out of the repository, and give each new key a new `kid`.
- **Patience with lost connections.** WSGI does not say that a buyer has hung up. Whoever hangs up during the call has paid, gets
  nothing, and the same payment gives 409. Keep handlers short.

## Order of a paid call

No payment or one that does not fit: 402. A second copy of a payment: 409. Then `verify`, then `validate` (400, nothing
charged), then the handler and the quality check, and only then `settle`. A paid answer has the receipt in `X-x402-Proof` and
the standard confirmation with the transaction in `PAYMENT-RESPONSE`. An empty, stale, degraded or failed answer costs $0,
and the signed notice says why. If `settle` gives no clear answer, the buyer gets 502
`settlement_unknown`: look the nonce up on the chain before you do anything else.

## Address and paths

`origin` is `https://name` in lower case, without a default port or a dot or slash at the end. A path with a percent sign is
never paid, because the receipt would not fit what the buyer asked for. WSGI hands
over the path decoded, so use a server that also gives it as it was sent (`REQUEST_URI` or `RAW_URI`, for example gunicorn
or uWSGI), or refuse percent signs in front of this package.

Compare the `code` of an error, not its class.

Every detail is in `docs/seller-guide.md` of the repository.

License: MIT, see `LICENSE`.
