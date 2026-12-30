from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from helpers import NOW

from x402_proof_plugin import MalformedInputError, QualityPolicy, RefundReason, SellerResponse, quality_check
from x402_proof_plugin.headers import safe_header, sanitize_for_log, timing_headers

POLICY = QualityPolicy(max_age_seconds=60)
R = RefundReason


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (SellerResponse(200, b'{"results":[1]}', generated_at=NOW), None),
        (SellerResponse(200, b'{"results":[],"items":[2]}', generated_at=NOW), None),
        (SellerResponse(200, b'{"results":0}', generated_at=NOW), None),
        (SellerResponse(200, b'{"ok":true}', generated_at=NOW), None),
        (SellerResponse(200, b"plain", "text/plain", generated_at=NOW), None),
        (SellerResponse(204, b""), R.EMPTY_RESULT),
        (SellerResponse(404, b"{}"), R.EMPTY_RESULT),
        (SellerResponse(200, b"  \n"), R.EMPTY_RESULT),
        (SellerResponse(200, b"[]"), R.EMPTY_RESULT),
        (SellerResponse(200, b"null"), R.EMPTY_RESULT),
        (SellerResponse(200, b'{"results":[],"data":{}}'), R.EMPTY_RESULT),
        (SellerResponse(500, b'{"results":[1]}'), R.UPSTREAM_ERROR),
        (SellerResponse(302, b""), R.UPSTREAM_ERROR),
        (SellerResponse(200, b'{"results":'), R.UPSTREAM_ERROR),
        (SellerResponse(200, b"[" * 100_000), R.UPSTREAM_ERROR),
        (SellerResponse(200, b'{"results":' + b"[" * 200 + b"1" + b"]" * 200 + b"}"), R.UPSTREAM_ERROR),
        (SellerResponse(200, b'{"results":' + b"[" * 198 + b"1" + b"]" * 198 + b"}", generated_at=NOW), None),
        (SellerResponse(200, b'{"results":[' + b"9" * 4_400 + b"]}"), R.UPSTREAM_ERROR),
        (SellerResponse(200, b"[1e999]"), R.UPSTREAM_ERROR),
        (SellerResponse(200, b"\xa0", "text/plain", generated_at=NOW), None),
        (SellerResponse(200, b'{"results":[1]}', degraded=True), R.DEGRADED_UPSTREAM),
        (SellerResponse(200, b"[]", degraded=True), R.DEGRADED_UPSTREAM),
        (SellerResponse(200, b"[1]", generated_at=NOW - timedelta(seconds=60)), None),
        (SellerResponse(200, b"[1]", generated_at=NOW - timedelta(seconds=61)), R.STALE_DATA),
        (SellerResponse(200, b"[1]", generated_at=NOW + timedelta(seconds=61)), R.STALE_DATA),
        (SellerResponse(200, b"[]", generated_at=NOW - timedelta(days=1)), R.EMPTY_RESULT),
    ],
)
def test_reason_is_always_the_same(answer: SellerResponse, reason: RefundReason | None) -> None:
    got = quality_check(answer, POLICY, now=NOW)
    assert got.refund_reason is reason
    assert got.billable is (reason is None)


def test_too_large_is_not_charged() -> None:
    policy = QualityPolicy(max_age_seconds=60, max_body_bytes=3)
    assert quality_check(SellerResponse(200, b"[12]"), policy, now=NOW).refund_reason is R.UPSTREAM_ERROR


def test_the_enum_has_exactly_the_six_values() -> None:
    assert [r.value for r in RefundReason] == [
        "empty_result",
        "degraded_upstream",
        "stale_data",
        "upstream_error",
        "schema_mismatch",
        "unsafe_quote",
    ]


@pytest.mark.parametrize("reason", list(RefundReason))
def test_the_handler_can_name_the_reason_itself(reason: RefundReason) -> None:
    for given in (SellerResponse(200, b"[1]", refund_reason=reason), SellerResponse(500, b"", refund_reason=reason)):
        assert quality_check(given, POLICY, now=NOW).refund_reason is reason


def test_the_text_of_a_reason_works_like_the_reason() -> None:
    for reason in RefundReason:
        given = SellerResponse(200, b"[1]", refund_reason=reason.value)  # type: ignore[arg-type]
        assert given.refund_reason is reason


def test_a_time_without_zone_is_refused() -> None:
    with pytest.raises(MalformedInputError):
        SellerResponse(200, b"[1]", generated_at=datetime(2026, 1, 1))


@pytest.mark.parametrize("value", ["a\r\nSet-Cookie: x=1", "a\nb", "a\rb", "a\x00b", "a\x7fb", "caf\u00e9", "a\u2028b"])
def test_header_values_cannot_start_a_new_line(value: str) -> None:
    with pytest.raises(MalformedInputError):
        safe_header("X-Test", value)
    with pytest.raises(MalformedInputError):
        safe_header(value, "x")


def test_log_text_stays_on_one_line() -> None:
    out = sanitize_for_log("ok\r\n\x1b[31mERROR forged" + "x" * 500)
    assert "\n" not in out and "\r" not in out and "\x1b" not in out and len(out) < 230


def test_timing_headers() -> None:
    assert timing_headers(handler_ms=1.6, precheck_ms=0, settlement_ms=20) == {
        "X-Handler-Latency-Ms": "2",
        "X-Precheck-Latency-Ms": "0",
        "X-Settlement-Latency-Ms": "20",
    }
    for bad in (-1.0, float("nan"), float("inf")):
        with pytest.raises(MalformedInputError):
            timing_headers(handler_ms=bad, precheck_ms=0, settlement_ms=0)
