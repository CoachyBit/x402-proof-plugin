> Version 0.1.0, the first public one. Until 1.0 the interfaces may still change.
>
> - Node 22.18 or newer: `npm install @apix402data/x402-proof-plugin`
> - Python 3.11 or newer, from GitHub: `pip install "x402-proof-plugin @ git+https://github.com/CoachyBit/x402-proof-plugin@v0.1.0#subdirectory=python"`

# x402 proof plugin (seller side)

Adds four things to a seller that speaks x402 version 2:

- **A signed receipt** (`X-x402-Proof`) on paid answers. It ties the payment, the door and the exact response bytes
  together, and anyone can check it offline with your public key. One exception: if your payment service returns a
  reference that is not 1 to 512 printable ASCII characters, the paid answer goes out without a receipt, and you get an
  error report.
- **The standard confirmation** (`PAYMENT-RESPONSE`) with the transaction, for buyers and for services in between.
- **$0 for bad answers.** `qualityCheck` runs before the money moves. An empty, stale, degraded or failed answer is not
  charged, and neither is an error page with status 200, one that does not fit your schema or one that does not say how
  old it is. The answer says `zero_burn` and the reason, and the signed receipt too. Name the fields that hold your
  results, so that it can see an empty one.
- **A check for your own probe.** `crawlVerifyHook` gives the same verdict without a payment.
- **Discovery documents that agree**, all built from one list of doors.

It does not hold a wallet and it does not move money. You connect your own payment service through two functions,
`verify` and `settle`.

## Start here

A complete seller to copy, how to make the signing key, and how to connect a payment service:

- [Python (3.11+)](python/README.md#a-complete-seller): a WSGI application for any WSGI server
- [Node (22.18+)](node/README.md#a-complete-seller): a listener for `node:http`

Read [Connect your payment service](docs/seller-guide.md#connect-your-payment-service) before you take real money: if
`settle` returns another form than the one described there, the buyer has paid and gets no data.

## Read next

- [Receipt format and how to verify one](docs/receipts.md)
- [Order of a paid call, and what a seller has to provide](docs/seller-guide.md)
- [Conformance vectors](docs/examples/README.md)
- [The checker](cli/README.md)

## Checks

Once: `(cd python && pip install -e ".[dev]")` and `(cd node && npm ci)`. Then:

```sh
(cd python && pytest && mypy --strict src tests scripts && ruff check . && ruff format --check .)
(cd node && npm run typecheck && npm test)
```

License: MIT.
