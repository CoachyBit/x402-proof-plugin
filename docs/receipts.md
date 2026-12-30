# Receipts

`X-x402-Proof` holds a compact JWS (RFC 7515), signed with Ed25519.

The header has exactly three names: `alg` (always `EdDSA`), `kid`, and `typ` (always `x402-receipt+jwt`). A token with
any other name in its header is refused, which includes `jwk`, `jku`, `x5u` and `crit`.

## Claims

| Claim | Meaning |
|---|---|
| `iss`, `iat` | address of the seller, time of signing |
| `proof_of_payment.rail` | how it was paid: `x402_exact` here, for example `base_usdc` at the gateway below |
| `proof_of_payment.chain`, `.asset` | network (CAIP-2) and token contract |
| `proof_of_payment.amount_atomic` | amount in the smallest unit of the token, as text; `"0"` when nothing was charged |
| `proof_of_payment.payment_identifier` | the nonce that the payer signed (EIP-3009); may be missing |
| `proof_of_payment.payment_ref` | transaction hash; missing when nothing was charged |
| `proof_of_sale.order_id`, `.resource` | order number and path of the door |
| `proof_of_sale.settled_at` | when the money moved; missing when nothing was charged |
| `proof_of_sale.refund_reason` | why nothing was charged; missing on a paid receipt. The hash is then that of the fixed $0 notice |
| `proof_of_data.payload_sha256` | SHA-256 of the response body, exactly as sent |
| `proof_of_data.generated_at`, `.max_age_seconds` | age of the data, and how long the seller stands by it; both missing when the seller does not know the age |

`refund_reason` is one of `empty_result`, `degraded_upstream`, `stale_data`, `upstream_error`, `schema_mismatch`,
`unsafe_quote`.

The gateway at `apix402data.com` signs the same three sections. As of December 2026 it does not send `generated_at`,
`max_age_seconds` or `payment_identifier`. The verifier here accepts a receipt without them and returns "not known".
Receipts from before 2026-12-25 can also name the buyer's wallet (`proof_of_payment.payer`); newer ones do not. The
transaction in `payment_ref` still leads to that wallet, so treat every receipt as personal data.
It only signs paid answers. A $0 answer has its reason in the header `X-Refund-Reason`; the gateway uses five of the six
reasons, all but `upstream_error`.

A verifier refuses a receipt whose parts contradict each other: a charged one needs an amount, `payment_ref` and
`settled_at`, and a $0 one must have none of them and a `refund_reason` instead.

## Verify one offline

```python
from datetime import UTC, datetime
from x402_proof_plugin import Expected, PublicKeySet, verify_receipt

keys = PublicKeySet.from_json(jwks_bytes)  # saved from /.well-known/jwks.json
receipt = verify_receipt(token, keys, body=body, now=datetime.now(UTC), expected=Expected(issuer=origin))
```

Compare the `code` of an error, not its class: the codes are the same in both languages, but Python has several classes
(`MalformedInputError`, `SignatureRejectedError`, `ReceiptRejectedError`) and Node has only `X402ProofError`. A name in the
options that is not known is an error, because what is misspelled would not be compared.

Hash the body as it came over the wire, after removing any `Content-Encoding`. Do not parse and print it again first.

## What a receipt does not show

It shows that the seller signed these bytes for this payment. It does not show that the data is right, and it does not
replace looking up `payment_ref` on the chain. A $0 receipt is the seller's word: only the chain shows that a signed
authorization was not used.
