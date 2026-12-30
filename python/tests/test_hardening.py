"""What a seller's own code can get wrong must never charge a buyer for a bad answer."""

from __future__ import annotations

import dataclasses
import io
from datetime import UTC, datetime, tzinfo
from typing import Any

import pytest
from helpers import NOW, PretendMoney, make_door, make_shop, payment_header

import x402_proof_plugin as x
from x402_proof_plugin.headers import describe_error
from x402_proof_plugin.seller import MemoryNonceStore


def pay(shop: Any, header: str | None = None) -> x.HttpResponse:
    request = x.HttpRequest("GET", "/weather", {"PAYMENT-SIGNATURE": header or payment_header()})
    answer: x.HttpResponse = shop.app.handle(request)
    return answer


@pytest.mark.parametrize("degraded", [1, 0, "true", "false", "", None, []])
def test_degraded_is_true_or_false(degraded: Any) -> None:
    shop = make_shop(make_door(lambda _r: x.SellerResponse(200, b"[1]", degraded=degraded)))
    assert pay(shop).headers["X-Refund-Reason"] == "upstream_error" and shop.money.calls == ["verify"]


@pytest.mark.parametrize("keys", ["results", {"results": 1}, ["results"], ("results", ""), (1,)])
def test_result_keys_is_a_tuple_of_names(keys: Any) -> None:
    with pytest.raises(x.MalformedInputError):
        x.QualityPolicy(60, result_keys=keys)


def test_an_age_that_cannot_be_calculated_with_is_refused_at_the_start() -> None:
    assert x.QualityPolicy(3_153_600_000)
    for age in (3_153_600_001, 10**14):
        with pytest.raises(x.MalformedInputError):
            x.QualityPolicy(age)


class NoOffset(tzinfo):
    def utcoffset(self, _when: datetime | None) -> None:
        return None

    def dst(self, _when: datetime | None) -> None:
        return None

    def tzname(self, _when: datetime | None) -> None:
        return None


def test_a_time_zone_without_an_offset_is_no_time_zone() -> None:
    with pytest.raises(x.MalformedInputError):
        x.SellerResponse(200, b"[1]", generated_at=NOW.replace(tzinfo=NoOffset()))


@dataclasses.dataclass(frozen=True, slots=True)
class Unchecked(x.SellerResponse):
    def __post_init__(self) -> None:
        return None


@pytest.mark.parametrize(
    "fields",
    [{"refund_reason": "because"}, {"body": "text", "content_type": "text/plain"}, {"status": 99}, {"degraded": 1}],
)
def test_a_subclass_cannot_leave_out_the_checks(fields: dict[str, Any]) -> None:
    shop = make_shop(make_door(lambda _r: Unchecked(**{"status": 200, "body": b"[1]", **fields})))
    assert pay(shop).headers["X-Refund-Reason"] == "upstream_error" and shop.money.calls == ["verify"]


def test_an_error_in_the_quality_check_is_not_charged() -> None:
    times = iter([NOW, NOW, datetime(2026, 1, 2), NOW])  # the third has no time zone
    errors: list[str] = []
    shop = make_shop(now=lambda: next(times), on_error=lambda where, _e: errors.append(where))
    assert pay(shop).headers["X-Refund-Reason"] == "upstream_error"
    assert shop.money.calls == ["verify"] and len(errors) == 1


@pytest.mark.parametrize("answer", [1, "yes", None, object()])
def test_only_true_and_false_are_answers_of_a_nonce_store(answer: Any) -> None:
    class Store:
        def claim(self, _identifier: str, _ttl: float) -> bool:
            result: bool = answer
            return result

        def release(self, _identifier: str) -> None:
            pytest.fail("nothing was claimed")

    shop, header = make_shop(nonces=Store()), payment_header()
    assert [pay(shop, header).status for _ in range(3)] == [503] * 3 and shop.money.calls == []


@pytest.mark.parametrize("ttl", [float("nan"), float("inf"), 0.0, -1.0])
def test_a_claim_needs_a_real_time(ttl: float) -> None:
    with pytest.raises(x.MalformedInputError):
        MemoryNonceStore().claim("a", ttl)
    with pytest.raises(x.MalformedInputError):
        MemoryNonceStore(clock=lambda: float("nan")).claim("a", 5)


@pytest.mark.parametrize("found", [True, False, 0, b"bad"])
def test_validate_that_returns_something_else_is_reported_and_free(found: Any) -> None:
    errors: list[str] = []
    door = dataclasses.replace(make_door(), validate=lambda _r: found)
    shop, header = make_shop(door, on_error=lambda where, _e: errors.append(where)), payment_header()
    assert [pay(shop, header).status for _ in range(2)] == [500, 500], "the payment is free again"
    assert "settle" not in shop.money.calls and len(errors) == 2


class SilentError(Exception):
    def __str__(self) -> str:
        raise RuntimeError("no text")


def test_an_error_without_a_text_does_not_lose_the_answer() -> None:
    assert describe_error(SilentError()) == "SilentError"
    r = pay(make_shop(money=PretendMoney(fails=SilentError())))
    assert r.status == 502 and b"settlement_unknown" in r.body


class Broken(io.BytesIO):
    """A connection that gives a few bytes at a time."""

    def read(self, size: int | None = -1) -> bytes:
        return super().read(min(size or 0, 3))


@pytest.mark.parametrize(("sent", "status"), [(b'{"a": 1}', "200"), (b'{"a": 1', "400"), (b"", "400")])
def test_a_body_that_was_cut_off_is_not_processed(sent: bytes, status: str) -> None:
    shop, seen = make_shop(make_door(method="POST")), []
    environ = {
        "REQUEST_METHOD": "POST",
        "PATH_INFO": "/weather",
        "CONTENT_LENGTH": "8",
        "HTTP_PAYMENT_SIGNATURE": payment_header(),
        "wsgi.input": Broken(sent),
    }
    b"".join(shop.app(environ, lambda line, _headers: seen.append(line)))
    assert seen[0].startswith(status) and shop.money.calls == (["verify", "settle"] if status == "200" else [])


def test_a_clean_answer_is_still_charged() -> None:
    answer = x.SellerResponse(200, b'{"results":[1]}', generated_at=datetime(2026, 1, 2, 3, 4, tzinfo=UTC))
    shop = make_shop(make_door(lambda _r: answer))
    r = pay(shop)
    assert r.body == answer.body and "X-Refund-Reason" not in r.headers and shop.money.calls == ["verify", "settle"]
