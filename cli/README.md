# x402-proof

Checks an x402 seller from outside. It never pays.

```sh
cli/x402-proof --check https://seller.example                       # every door of the manifest, up to 25
cli/x402-proof --check https://seller.example --endpoint /weather   # only this one
```

| Check | What it wants |
|---|---|
| `jwks` | `/.well-known/jwks.json` has at least one Ed25519 key and no private key material |
| `discovery parity` | `/.well-known/x402` and `/.well-known/x402.json` have the same bytes; `openapi.json` has exactly the paid doors of the manifest, and the same terms or prices where it names them; `llms.txt` names every door |
| `402 <path>` | an unpaid request gets 402 with complete terms, with real addresses for token and wallet on `eip155` networks, asks for nothing else and no more than the manifest, and may not be cached |
| `402 before 400 <path>` | an unpaid request that is also broken still gets 402 |

Prices in the free text of `llms.txt` are not read. A door whose price depends on the request may ask for less than the
manifest says, never for more.

In `openapi.json` the price of a door is read from its `x-payment-info`: from `accepts`, from `x402.amount_atomic` with
`min_amount_atomic` and `max_amount_atomic`, and from `price.amount` with `min` and `max` in US dollars. All that are there
are compared:

- The highest price has to be the highest one in the manifest, and no network may be cheaper than the lowest price that
  `openapi.json` names. So different prices per network need a `min` and a `max`.
- `x402.asset` says which token is meant, by address or as `USDC`. Without it, the price may be the one of any token of the
  door.
- A price in US dollars is only compared for USDC. The result names the doors for which no price could be compared.

The manifest can also have a list `metered`, for doors whose price depends on the request and that have free calls. An entry
has `resource`, `method`, `min_amount_atomic` and `max_amount_atomic`, and `openapi.json` has to give the same range. An entry
names no token, so a range in US dollars is only compared when `x402.asset` says `USDC`. Such a door is not asked for a 402
unless you name it with `--endpoint`, because an empty request can be free there. A seller that only has such doors passes
without one.

`--json` prints one JSON object. `--allow-local` allows plain http and private addresses, for a seller that runs on
your own machine. Without it only https and public addresses are contacted, and redirects are never followed.

Exit codes: `0` all checks passed, `1` a check failed, `2` wrong arguments or an address that may not be
asked, `3` the seller did not answer.
