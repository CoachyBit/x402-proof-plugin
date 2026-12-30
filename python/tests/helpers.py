"""A seller with pretend money, on a free port of this machine."""

from __future__ import annotations

import base64
import json
import secrets
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from wsgiref.simple_server import WSGIRequestHandler, make_server

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import x402_proof_plugin as x

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
ORIGIN = "https://seller.example"
TERMS = x.PaymentTerms(
    network="eip155:84532",
    asset="0x" + "ab" * 20,
    amount_atomic="10000",
    pay_to="0x" + "cd" * 20,
    asset_name="USD Coin",
    asset_version="2",
)


def new_key(kid: str = "test-key-1") -> x.SigningKey:
    return x.SigningKey(kid, Ed25519PrivateKey.generate())


@dataclass(slots=True)
class PretendMoney:
    """A payment service that only writes down what it was asked."""

    accepts: bool = True
    result: x.SettleResult = field(default_factory=lambda: x.SettleResult(x.Settlement.SETTLED, "0x" + "11" * 32))
    fails: Exception | None = None
    calls: list[str] = field(default_factory=list)

    def verify(self, payment: x.PaymentPayload, terms: x.PaymentTerms) -> bool:
        self.calls.append("verify")
        return self.accepts

    def settle(self, payment: x.PaymentPayload, terms: x.PaymentTerms) -> x.SettleResult:
        self.calls.append("settle")
        if self.fails is not None:
            raise self.fails
        return self.result


def payment_header(
    terms: x.PaymentTerms = TERMS, nonce: str | None = None, signed: dict[str, object] | None = None, **changes: object
) -> str:
    """`changes` go into the accepted terms, `signed` into the authorization."""
    accepted = {**terms.as_json(), **changes}
    now = int(NOW.timestamp())
    authorization: dict[str, object] = {
        "from": "0x" + "ee" * 20,
        "to": terms.pay_to,
        "value": terms.amount_atomic,
        "validAfter": "0",
        "validBefore": str(now + terms.max_timeout_seconds),
        "nonce": nonce or "0x" + secrets.token_hex(32),
        **(signed or {}),
    }
    payload = {"signature": "0x00", "authorization": {k: v for k, v in authorization.items() if v is not None}}
    raw = json.dumps({"x402Version": 2, "accepted": accepted, "payload": payload}).encode()
    return base64.b64encode(raw).decode()


def good_answer(_request: x.HttpRequest) -> x.SellerResponse:
    return x.SellerResponse(200, b'{"results":[{"city":"Example","celsius":20}]}', generated_at=NOW)


def json_problem(request: x.HttpRequest) -> str | None:
    try:
        json.loads(request.body)
    except ValueError:
        return "body is not JSON\r\nX-Evil: 1"
    return None


def make_door(
    handler: Callable[[x.HttpRequest], x.SellerResponse] = good_answer, method: str = "GET", path: str = "/weather"
) -> x.Door:
    return x.Door(
        method,
        path,
        "Current temperature of one city.",
        (TERMS,),
        handler,
        x.QualityPolicy(max_age_seconds=3600),
        json_problem if method == "POST" else lambda _r: None,
    )


@dataclass(frozen=True, slots=True)
class Shop:
    app: x.SellerApp
    gate: x.SellerGate
    money: PretendMoney
    keys: x.PublicKeySet


def make_shop(*doors: x.Door, money: PretendMoney | None = None, **more: Any) -> Shop:
    money = money or PretendMoney()
    key = new_key()
    gate = x.SellerGate(ORIGIN, key, money, **{"now": lambda: NOW, **more})
    service = x.Service("Example seller", "1.0.0", ORIGIN, "Sells examples.")
    keys = x.PublicKeySet.from_json(x.jwks_document(ORIGIN, (key,)))
    return Shop(x.SellerApp(service, gate, doors or (make_door(),)), gate, money, keys)


class _Quiet(WSGIRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return None


@contextmanager
def serve(app: Callable[..., object]) -> Iterator[str]:
    """Run an app on 127.0.0.1 and a free port."""
    with make_server("127.0.0.1", 0, app, handler_class=_Quiet) as server:  # type: ignore[arg-type]
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join(5)
