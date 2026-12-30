from __future__ import annotations

import base64
import dataclasses
import io
import json
import secrets
import threading
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from helpers import NOW, ORIGIN, TERMS, PretendMoney, good_answer, make_door, make_shop, payment_header

import x402_proof_plugin as x
from x402_proof_plugin.seller import MemoryNonceStore


def call(shop: x.SellerApp, header: str | None = None, method: str = "GET", body: bytes = b"") -> x.HttpResponse:
    headers = {} if header is None else {"payment-signature": header}
    return shop.handle(x.HttpRequest(method, "/weather", headers, body))


def test_a_paid_call_has_a_receipt_that_fits() -> None:
    shop = make_shop()
    nonce = "0x" + secrets.token_hex(32)
    r = call(shop.app, payment_header(nonce=nonce))
    assert (r.status, shop.money.calls) == (200, ["verify", "settle"])
    expected = x.Expected(ORIGIN, "/weather", TERMS.network, TERMS.asset, TERMS.amount_atomic, nonce)
    got = x.verify_receipt(r.headers["X-x402-Proof"], shop.keys, body=r.body, now=NOW, expected=expected)
    assert got.refund_reason is None and got.generated_at == NOW
    assert {"X-Handler-Latency-Ms", "X-Precheck-Latency-Ms", "X-Settlement-Latency-Ms"} <= set(r.headers)
    assert r.headers["Cache-Control"] == "no-store"


def test_unpaid_is_402_before_400() -> None:
    shop = make_shop(make_door(method="POST"))
    r = call(shop.app, None, "POST", b'{"broken":')
    assert r.status == 402 and shop.money.calls == []
    doc = json.loads(base64.b64decode(r.headers["PAYMENT-REQUIRED"]))
    assert doc["accepts"] == [TERMS.as_json()] and doc["resource"]["url"] == ORIGIN + "/weather"
    assert json.loads(r.body) == doc


def test_paid_but_broken_request_is_400_and_free() -> None:
    shop = make_shop(make_door(method="POST"))
    header = payment_header()
    r = call(shop.app, header, "POST", b'{"broken":')
    assert (r.status, shop.money.calls) == (400, ["verify"])
    assert json.loads(r.body)["charged"] is False and b"\r\n" not in r.body
    assert call(shop.app, header, "POST", b"{}").status == 200, "the same payment works for the corrected request"


def raises(_r: x.HttpRequest) -> x.SellerResponse:
    raise RuntimeError("upstream is down")


@pytest.mark.parametrize(
    ("handler", "reason"),
    [
        (lambda _r: x.SellerResponse(200, b"[]"), "empty_result"),
        (lambda _r: x.SellerResponse(200, b"[1]", degraded=True), "degraded_upstream"),
        (lambda _r: x.SellerResponse(200, b"[1]", generated_at=NOW - timedelta(days=2)), "stale_data"),
        (lambda _r: x.SellerResponse(503, b""), "upstream_error"),
        (lambda _r: x.SellerResponse(200, b"[1]", content_type="a\r\nX-Evil: 1"), "upstream_error"),
        (raises, "upstream_error"),
        (lambda _r: x.SellerResponse(200, b"[1]", refund_reason=x.RefundReason.SCHEMA_MISMATCH), "schema_mismatch"),
        (lambda _r: x.SellerResponse(200, b"[1]", refund_reason=x.RefundReason.UNSAFE_QUOTE), "unsafe_quote"),
    ],
)
def test_a_bad_answer_costs_nothing_and_says_why(
    handler: Callable[[x.HttpRequest], x.SellerResponse], reason: str
) -> None:
    shop = make_shop(make_door(handler))
    r = call(shop.app, payment_header())
    assert (r.status, shop.money.calls) == (200, ["verify"])
    assert (r.headers["X-Refund-Reason"], r.headers["X-Charged-Usd"]) == (reason, "0.000000")
    got = x.verify_receipt(r.headers["X-x402-Proof"], shop.keys, body=r.body, now=NOW)
    assert (got.amount_atomic, got.refund_reason) == ("0", x.RefundReason(reason))


@pytest.mark.parametrize(
    "header",
    [
        "%%%",
        "",
        base64.b64encode(b"[]").decode(),
        base64.b64encode(b'{"x402Version":2,"accepted":{},"payload":{}}').decode(),
        payment_header(amount="9999"),
        payment_header(amount=10000),
        payment_header(asset="0x" + "99" * 20),
        payment_header(network="eip155:1"),
        payment_header(payTo="0x" + "99" * 20),
        payment_header(scheme="upto"),
        payment_header(nonce="0x12"),
        payment_header()[:-3] + "B==",
        "A" * 20_000,
        payment_header(signed={"to": "0x" + "99" * 20}),
        payment_header(signed={"to": None}),
        payment_header(signed={"value": "1"}),
        payment_header(signed={"value": None}),
        payment_header(signed={"validBefore": None}),
        payment_header(signed={"validBefore": str(int(NOW.timestamp()))}),
        payment_header(signed={"validBefore": str(int(NOW.timestamp()) + 10**6)}),
        payment_header(signed={"validAfter": str(int(NOW.timestamp()) + 61)}),
        payment_header(signed={"validAfter": "soon"}),
    ],
)
def test_payments_that_do_not_fit_get_402_and_reach_no_one(header: str) -> None:
    shop = make_shop()
    r = call(shop.app, header)
    assert (r.status, shop.money.calls) == (402, [])


def test_the_same_payment_is_served_once() -> None:
    shop = make_shop()
    header = payment_header()
    answers = [call(shop.app, header) for _ in range(3)]
    assert [r.status for r in answers] == [200, 409, 409]
    assert json.loads(answers[1].body)["charged"] is None, "the first copy may have been charged"
    assert shop.money.calls == ["verify", "settle"]


def test_parallel_copies_of_one_payment_settle_once() -> None:
    gate = threading.Barrier(8)
    shop = make_shop()
    header, seen = payment_header(), []

    def one() -> None:
        gate.wait()
        seen.append(call(shop.app, header).status)

    threads = [threading.Thread(target=one) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(seen) == [200] + [409] * 7 and shop.money.calls.count("settle") == 1


def test_an_unclear_settlement_stays_locked() -> None:
    for money in (PretendMoney(result=x.SettleResult(x.Settlement.UNKNOWN)), PretendMoney(fails=TimeoutError())):
        shop = make_shop(money=money)
        header = payment_header()
        r = call(shop.app, header)
        assert r.status == 502 and json.loads(r.body)["charged"] is None and b"results" not in r.body
        assert call(shop.app, header).status == 409


def test_a_refused_payment_can_be_sent_again() -> None:
    money = PretendMoney(result=x.SettleResult(x.Settlement.REFUSED))
    shop = make_shop(money=money)
    header = payment_header()
    r = call(shop.app, header)
    assert r.status == 402 and b"celsius" not in r.body
    money.result = x.SettleResult(x.Settlement.SETTLED, "0x01")
    assert call(shop.app, header).status == 200
    money.accepts = False
    assert call(shop.app, payment_header()).status == 402


def test_a_payment_service_that_is_down_is_503(monkeypatch: pytest.MonkeyPatch) -> None:
    def down(*_a: object) -> bool:
        raise ConnectionError

    monkeypatch.setattr(PretendMoney, "verify", down)
    shop = make_shop()
    r = call(shop.app, payment_header())
    assert r.status == 503 and json.loads(r.body)["charged"] is False


def test_a_paid_answer_is_delivered_even_without_a_receipt() -> None:
    shop = make_shop(money=PretendMoney(result=x.SettleResult(x.Settlement.SETTLED, "bad\nref")))
    r = call(shop.app, payment_header())
    assert r.status == 200 and b"celsius" in r.body and "X-x402-Proof" not in r.headers


@pytest.mark.parametrize("state", ["refused", "unknown", "settled"])
def test_a_plain_text_is_not_taken_for_settled(state: str) -> None:
    result = x.SettleResult(state, "0x01")  # type: ignore[arg-type]
    r = call(make_shop(money=PretendMoney(result=result)).app, payment_header())
    assert r.status == {"refused": 402, "unknown": 502, "settled": 200}[state]
    with pytest.raises(ValueError, match="pending"):
        x.SettleResult("pending", "0x01")  # type: ignore[arg-type]


@pytest.mark.parametrize("result", [None, True, "0x01", x.SettleResult(x.Settlement.SETTLED)])
def test_an_unusable_settlement_answer_counts_as_unknown(result: object) -> None:
    r = call(make_shop(money=PretendMoney(result=result)).app, payment_header())  # type: ignore[arg-type]
    assert r.status == 502 and b"celsius" not in r.body


@pytest.mark.parametrize("bad", ["because", "SCHEMA_MISMATCH", "unsafe_quote ", "", 0, True, ["schema_mismatch"]])
def test_a_bad_answer_with_an_unknown_reason_is_not_charged_either(bad: object) -> None:
    shop = make_shop(make_door(lambda _r: x.SellerResponse(200, b"[1]", refund_reason=bad)))  # type: ignore[arg-type]
    r = call(shop.app, payment_header())
    assert (r.headers["X-Refund-Reason"], shop.money.calls) == ("upstream_error", ["verify"])


@pytest.mark.parametrize(
    "answer",
    [None, "text", {"status": 200}, lambda: x.SellerResponse("200", b"[1]"), lambda: x.SellerResponse(200, "[1]")],  # type: ignore[arg-type]
)
def test_an_unusable_handler_answer_is_found_before_any_money_moves(answer: object) -> None:
    shop = make_shop(make_door(lambda _r: answer() if callable(answer) else answer))  # type: ignore[arg-type,return-value]
    r = call(shop.app, payment_header())
    assert r.headers["X-Refund-Reason"] == "upstream_error" and shop.money.calls == ["verify"]


def test_a_payment_that_was_sent_late_is_refused_after_the_claim_ended() -> None:
    clock, seconds = [NOW], [0.0]
    shop = make_shop(nonces=MemoryNonceStore(clock=lambda: seconds[0]), now=lambda: clock[0])
    header = payment_header()
    assert call(shop.app, header).status == 200
    for later in (299, 419, 421, 10**6):
        clock[0], seconds[0] = NOW + timedelta(seconds=later), float(later)
        assert call(shop.app, header).status in (402, 409)
    assert shop.money.calls == ["verify", "settle"]


def test_problems_are_logged_in_one_clean_line(caplog: pytest.LogCaptureFixture) -> None:
    def fail(_r: x.HttpRequest) -> x.SellerResponse:
        raise RuntimeError("bad\nERROR forged line \x1b[2J")

    call(make_shop(make_door(fail)).app, payment_header())
    (record,) = caplog.records
    assert "RuntimeError" in record.getMessage() and record.exc_info is None
    assert record.getMessage().isprintable()


def test_a_broken_error_function_does_not_cost_the_answer() -> None:
    def broken(_where: str, _error: Exception) -> None:
        raise OSError("disk full")

    money = PretendMoney(result=x.SettleResult(x.Settlement.SETTLED, "bad\nref"))
    r = call(make_shop(money=money, on_error=broken).app, payment_header())
    assert r.status == 200 and b"celsius" in r.body


@pytest.mark.parametrize(
    "changes",
    [
        {"network": "base"},
        {"asset": "a\nb"},
        {"pay_to": ""},
        {"amount_atomic": "0"},
        {"amount_atomic": "1.5"},
        {"max_timeout_seconds": 0},
        {"max_timeout_seconds": 60.5},
        {"max_timeout_seconds": True},
    ],
)
def test_unusable_terms_are_refused_at_the_start(changes: dict[str, object]) -> None:
    with pytest.raises(x.MalformedInputError):
        dataclasses.replace(TERMS, **changes)  # type: ignore[arg-type]


def test_unusable_shops_are_refused_at_the_start() -> None:
    with pytest.raises(x.MalformedInputError):
        make_shop(make_door(), make_door())
    for path in ("weather", "/a b", "/a%20b", "/a?b=1", "/a#b", "/\r\nX: 1"):
        with pytest.raises(x.MalformedInputError):
            make_door(path=path)
    with pytest.raises(x.MalformedInputError):
        x.QualityPolicy(max_age_seconds=1.5)  # type: ignore[arg-type]


def test_nonce_store_forgets_only_what_is_over() -> None:
    clock = [0.0]
    store = MemoryNonceStore(max_entries=2, clock=lambda: clock[0])
    assert store.claim("a", 10) and store.claim("b", 20) and not store.claim("a", 10)
    with pytest.raises(x.X402ProofError) as caught:
        store.claim("c", 10)
    assert caught.value.code == "nonce_store_full"
    clock[0] = 11
    assert store.claim("c", 10) and not store.claim("b", 1)


def test_other_paths_and_methods() -> None:
    shop = make_shop(make_door(good_answer))
    assert shop.app.handle(x.HttpRequest("GET", "/nothing")).status == 404
    assert shop.app.handle(x.HttpRequest("POST", "/weather")).status == 405
    assert shop.app.handle(x.HttpRequest("DELETE", "/openapi.json")).status == 405


SHARED = json.loads((Path(__file__).resolve().parents[2] / "docs/examples/addresses.json").read_text())


@pytest.mark.parametrize(("origin", "fits"), SHARED["origins"])
def test_an_origin_has_the_one_spelling_that_a_buyer_compares(origin: str, fits: bool) -> None:
    key = make_shop().gate.key
    if fits:
        assert x.SellerGate(origin, key, PretendMoney()).origin == origin
    else:
        with pytest.raises(x.MalformedInputError):
            x.SellerGate(origin, key, PretendMoney())


@pytest.mark.parametrize(("name", "written", "fits"), SHARED["numbers"])
def test_a_signed_number_is_whole_or_a_text(name: str, written: str, fits: bool) -> None:
    raw = base64.b64decode(payment_header(signed={name: "HERE"})).replace(b'"HERE"', written.encode())
    shop = make_shop()
    r = call(shop.app, base64.b64encode(raw).decode())
    assert (r.status, shop.money.calls) == ((200, ["verify", "settle"]) if fits else (402, []))
    assert fits or json.loads(r.body)["error"] == "invalid payment: bad_authorization"


@pytest.mark.parametrize(
    ("names", "status"),
    [
        (("payment-signature",), 200),
        (("PAYMENT-SIGNATURE",), 200),
        (("Payment-Signature",), 200),
        (("X-PAYMENT",), 200),
        (("", "x-payment"), 200),
        (("x-payment2",), 402),
    ],
)
def test_the_payment_is_found_under_both_names_in_any_case(names: tuple[str, ...], status: int) -> None:
    headers = {n or "PAYMENT-SIGNATURE": payment_header() if n else "" for n in names}
    assert make_shop().app.handle(x.HttpRequest("GET", "/weather", headers)).status == status


@pytest.mark.parametrize("path", ["/Weather", "/weather/", "/shop/weather", "/weather?a=b", "weather", ""])
def test_a_path_that_is_not_the_one_of_the_door_is_never_paid(path: str) -> None:
    shop = make_shop()
    paid = x.HttpRequest("GET", path, {"payment-signature": payment_header()})
    assert shop.gate.handle(make_door(), paid).status == 404 and shop.money.calls == []


def test_a_path_with_a_percent_sign_is_never_paid() -> None:
    shop = make_shop()
    paid = x.HttpRequest("GET", "/we%61ther", {"payment-signature": payment_header()})
    assert shop.gate.handle(make_door(), paid).status == 404 and shop.app.handle(paid).status == 404

    def ask(**environ: object) -> str:
        seen: list[str] = []
        base = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/weather",  # WSGI hands it over decoded
            "HTTP_PAYMENT_SIGNATURE": payment_header(),
            "wsgi.input": io.BytesIO(),
        }
        b"".join(shop.app({**base, **environ}, lambda status, _headers: seen.append(status[:3])))
        return seen[0]

    for name in ("REQUEST_URI", "RAW_URI"):
        assert ask(**{name: "/we%61ther?a=b"}) == "404"
    assert shop.money.calls == []
    assert ask(REQUEST_URI="/weather?q=20%25", RAW_URI="/weather?q=20%25") == "200" and ask() == "200"


def test_a_nonce_store_that_cannot_release_costs_nothing_and_keeps_the_answer() -> None:
    class NoRelease(MemoryNonceStore):
        def release(self, identifier: str) -> None:
            raise ConnectionError("store is down")

    seen: list[str] = []
    more: dict[str, Any] = {"nonces": NoRelease(), "on_error": lambda where, _exc: seen.append(where)}
    shop = make_shop(make_door(raises), **more)
    header = payment_header()
    r = call(shop.app, header)
    assert (r.status, r.headers["X-Refund-Reason"], shop.money.calls) == (200, "upstream_error", ["verify"])
    assert len(seen) == 2 and "stays locked" in seen[1]
    assert call(shop.app, header).status == 409
