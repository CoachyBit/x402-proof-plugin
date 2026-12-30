# x402QA v1 conformance vectors

Made on 2026-12-24, and frozen with version 0.1.0. The Python and the Node package both run every file. `jwks.json` has the public test key; its
private half was thrown away when the set was made. All names, wallets and values are invented.

Each `*.vector.json` has the receipt, the response body, the time to use as "now", and the result a verifier has to
give. For `"expect": "reject"`, `code` names the reason.

| File | Result |
|---|---|
| `valid-paid` | accept, 10000 atomic units charged |
| `valid-paid-gateway-shape` | accept; the names and the rail that `apix402data.com` signs, all values invented |
| `valid-paid-age-unknown` | accept; no `generated_at` and no `max_age_seconds` |
| `valid-paid-number-with-point` | accept; `iat` is written as `1767323045.0` |
| `valid-zero-empty-result`, `-degraded-upstream`, `-stale-data`, `-upstream-error`, `-schema-mismatch`, `-unsafe-quote` | accept, $0, each with its `refund_reason` |
| `expired` | reject, `expired` |
| `tampered-body`, `tampered-payload-sha256` | reject, `payload_mismatch` |
| `tampered-claims` | reject, `bad_signature` |
| `forged-alg-none` | reject, `alg_rejected` |
| `forged-embedded-jwk` | reject, `header_rejected` |
| `forged-unknown-kid` | reject, `unknown_kid` |
| `forged-bad-kid` | reject, `bad_kid` |
| `invalid-paid-without-payment-ref`, `invalid-paid-without-chain`, `invalid-zero-with-payment-ref` | reject, `bad_claim` |
| `invalid-year-0000` | reject, `bad_claim` |
| `invalid-future-by-half-a-second` | reject, `from_the_future` |
| `invalid-two-faults` | reject, `payload_mismatch`, because the hash is checked before the other claims |

A clock difference of 60 seconds is allowed in both directions.

## Second set: `strict/`

Twelve more receipts, with a key of their own. A verifier could leave out one of these rules and still pass the first
set. All of them have to be refused, with the code in the file: an unknown or respelled `refund_reason`, a $0 receipt
without a reason, a paid one with a reason, without a time or without an order, a signature from the future, another
`typ`, a name that is there twice, `NaN`, another spelling of the base64url, and a character that is not ASCII.

A receipt with two faults at once inside its JSON can be refused with the code of either one.

`addresses.json` belongs to this package only: which address a seller may use, and how a number in a signed payment is
written.

`python/scripts/make_vectors.py <empty folder>` makes a new set with a new key,
and `--strict` the second one. It never replaces an existing one.

## `quality-cases.json`

Not receipts, but answers of a seller's handler with status 200, and what the quality check has to say about them: `null` when
they may be charged, or the reason why they cost $0. `result_keys` is the setting of the door, `null` when it has none.
All of them have a `generated_at` of now.

## `answer-cases.json`

The same for whole answers: status, content type, body and age (`null`: the answer does not say it), against a door that stands by
its data for 60 seconds. `reason` is the beginning of the sentence that the buyer reads, and `quarantine_eligible` what a probe says.
