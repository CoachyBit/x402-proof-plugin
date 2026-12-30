"""What the red-team audit of 2026-12-30 found in this package, attacked again."""

from __future__ import annotations

import json
import logging
import threading
from dataclasses import replace
from typing import Any

import pytest
from helpers import NOW, PretendMoney, Shop, good_answer, make_door, make_shop, payment_header

import x402_proof_plugin as x


def empty(_request: x.HttpRequest) -> x.SellerResponse:
    return x.SellerResponse(200, b'{"results":[]}', generated_at=NOW)


class Counted:
    """A handler that counts its runs."""

    def __init__(self, handler: Any = empty) -> None:
        self.runs, self.handler = 0, handler

    def __call__(self, request: x.HttpRequest) -> x.SellerResponse:
        self.runs += 1
        answer: x.SellerResponse = self.handler(request)
        return answer


def send(shop: Shop, header: str) -> x.HttpResponse:
    return shop.app.handle(x.HttpRequest("GET", "/weather", {"PAYMENT-SIGNATURE": header}))


def wallet(number: int) -> dict[str, object]:
    return {"from": f"0x{number:040x}"}


# --- 6: one signature, many runs ---


def crash(_request: x.HttpRequest) -> x.SellerResponse:
    raise ValueError("no route")


@pytest.mark.parametrize("handler", [empty, crash, lambda _r: x.SellerResponse(500, b"x")])
def test_one_signature_does_not_run_a_handler_hundreds_of_times(handler: Any) -> None:
    counted = Counted(handler)
    shop = make_shop(make_door(counted), on_error=lambda *_a: None)
    header = payment_header()
    answers = [send(shop, header) for _ in range(300)]
    assert counted.runs == 3 and [a.status for a in answers[:3]] == [200] * 3
    last = answers[-1]
    assert (last.status, last.headers["Retry-After"]) == (429, "3600")
    assert json.loads(last.body) == {
        **{"error": "too_many_free_answers", "charged": False, "zero_burn": True},
        "detail": "nothing was charged; this payment or wallet had too many $0 answers",
    }
    assert shop.money.calls == ["verify"] * 3, "the payment service is not asked again either"


def test_a_settlement_that_is_refused_every_time_counts_too() -> None:
    counted = Counted(good_answer)
    shop = make_shop(make_door(counted), money=PretendMoney(result=x.SettleResult(x.Settlement.REFUSED)))
    header = payment_header()
    assert {send(shop, header).status for _ in range(50)} == {402, 429} and counted.runs == 3


def test_one_wallet_with_many_signatures_has_a_limit_and_no_other_wallet_feels_it() -> None:
    counted = Counted()
    shop = make_shop(make_door(counted))
    for _ in range(200):
        send(shop, payment_header(signed=wallet(1)))
    assert counted.runs == 50
    assert send(shop, payment_header(signed={"from": f"0x{1:040X}"})).status == 429
    assert send(shop, payment_header(signed=wallet(2))).status == 200 and counted.runs == 51


def test_nobody_can_use_up_the_limit_of_another_wallet() -> None:
    money = PretendMoney(accepts=False)
    shop = make_shop(make_door(Counted()), money=money)
    header = payment_header(signed=wallet(1))
    assert {send(shop, h).status for h in [header] * 9 + [payment_header(signed=wallet(1)) for _ in range(99)]} == {402}
    money.accepts = True
    assert send(shop, header).status == 200


def test_answers_that_are_paid_have_no_limit_and_a_retry_can_still_be_paid() -> None:
    found = [b'{"results":[]}', b'{"results":[]}', b'{"results":[1]}']
    door = make_door(lambda _r: x.SellerResponse(200, found.pop(0), generated_at=NOW))
    header = payment_header()
    shop = make_shop(door)
    assert ["X-Charged-Usd" in send(shop, header).headers for _ in range(3)] == [True, True, False]
    assert shop.money.calls.count("settle") == 1 and send(shop, header).status == 409
    shop = make_shop(make_door())
    assert {send(shop, payment_header(signed=wallet(1))).status for _ in range(300)} == {200}


def test_calls_at_the_same_time_do_not_get_around_the_limit() -> None:
    limit = x.RetryLimit(per_payment=2, per_wallet=5)
    assert [limit.start(f"p{n}", "w") for n in range(100)] == [0.0] * 100, "a wallet without a free answer may"
    for n in range(100):
        limit.finish(f"p{n}", "w", free=n == 0)
    assert [limit.start(f"q{n}", "w") > 0 for n in range(9)] == [False] * 4 + [True] * 5
    counted, gate_open = Counted(), threading.Event()
    shop = make_shop(make_door(lambda r: counted(r) if gate_open.wait(5) else empty(r)))
    header = payment_header()
    threads = [threading.Thread(target=send, args=(shop, header)) for _ in range(20)]
    for thread in threads:
        thread.start()
    gate_open.set()
    for thread in threads:
        thread.join()
    assert counted.runs <= 3


def test_the_limit_ends_and_stays_small() -> None:
    clock = [1000.0]
    limit = x.RetryLimit(per_payment=2, per_wallet=3, window_seconds=60, max_entries=10, clock=lambda: clock[0])
    for _ in range(2):
        assert limit.start("p", "w") == 0
        limit.finish("p", "w", free=True)
        clock[0] += 10
    assert (limit.wait("p", "w"), limit.wait("p2", "w"), limit.wait("p", None)) == (40, 0, 40)
    clock[0] += 40
    assert limit.wait("p", "w") == 0
    for n in range(500):
        limit.finish(f"p{n}", f"w{n}", free=True)
    assert len(limit._free) == 10 and not limit._running
    wrongs: tuple[dict[str, Any], ...] = (
        {"per_payment": 0},
        {"per_wallet": True},
        {"window_seconds": float("nan")},
        {"max_entries": 1.5},
    )
    for wrong in wrongs:
        with pytest.raises(x.MalformedInputError):
            x.RetryLimit(**wrong)


# --- 14: the same verdict as in Node ---


async def later(_request: x.HttpRequest) -> None:
    return None


@pytest.mark.filterwarnings("ignore:coroutine")
@pytest.mark.parametrize("found", [1, True, False, 0, 404.0, [], {}, b"no", later])
def test_a_validate_that_returns_no_text_is_a_slip_and_no_reason_for_a_quarantine(found: Any) -> None:
    door = replace(make_door(), validate=found if callable(found) else lambda _r: found)
    shop = make_shop(door, on_error=lambda *_a: None)
    assert shop.gate.crawlVerifyHook(door, x.HttpRequest("GET", door.path, {})) == {
        **{"verdict": "FAIL", "reason": "validate_failed: the door cannot check a request"},
        "quarantine_eligible": False,
    }
    assert send(shop, payment_header()).status == 500 and shop.money.calls == ["verify"]


def test_a_validate_that_fails_still_counts() -> None:
    def broken(_request: x.HttpRequest) -> None:
        raise ValueError("no route")

    door = replace(make_door(), validate=broken)
    shop = make_shop(door, on_error=lambda *_a: None)
    assert shop.gate.crawlVerifyHook(door, x.HttpRequest("GET", door.path, {}))["quarantine_eligible"] is True


# --- the log ---

# Made here from parts, so that no file of this package looks as if it held a key.
RANDOM = "Zk3v9Qw7" * 5
SECRETS = [
    f"401 for url: https://rpc.example/v2/{RANDOM}?key=abc123",
    f"postgres://admin:{RANDOM[:9]}@db.example/x failed",
    f"Authorization: Bearer {RANDOM}",
    f"bad header 'authorization': 'Basic {RANDOM}'",
    f"api_key={RANDOM[:8]} was refused",
    f'{{"apiKey": "{RANDOM[:8]}", "client_secret":"{RANDOM[:8]}"}}',
    f"password: {RANDOM[:8]}",
    f"Cookie: a=1; sid={RANDOM[:8]}",
    f"X-Payment: {RANDOM}",
    f"key {'sk'}_{'live'}_{RANDOM} is not valid",
    f"token {'eyJ'}{RANDOM}.{RANDOM[:20]}.{RANDOM[:20]}",
    f"signature 0x{'5a' * 65} does not fit",
    f"GET https://files.example/a?X-Amz-Signature={RANDOM[:8]}&X-Amz-Credential={RANDOM[:8]} 403",
]


@pytest.mark.parametrize("message", SECRETS)
def test_no_secret_of_an_error_reaches_the_log(message: str, caplog: pytest.LogCaptureFixture) -> None:
    def failing(_request: x.HttpRequest) -> x.SellerResponse:
        raise ConnectionError(message)

    with caplog.at_level(logging.DEBUG):
        send(make_shop(make_door(failing)), payment_header())
    assert "ConnectionError" in caplog.text and "[redacted]" in caplog.text
    for part in (RANDOM[:8], "5a5a5a5a", "abc123"):
        assert part not in caplog.text


def test_the_log_still_says_what_went_wrong() -> None:
    for plain in (
        "timed out after 20 s",
        "no such table: cities",
        "HTTP 503 from https://api.example/v1/cities",
        "'city'",
    ):
        assert x.redact(plain) == plain
    x.redact("a" * 100_000 + "secret" * 50_000)  # ends
