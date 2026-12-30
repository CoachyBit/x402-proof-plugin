"""Error pages with status 200, wrong field types, a missing age, zero_burn, and the check for a probe."""

from __future__ import annotations

import base64
import json
import time
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from helpers import NOW, PretendMoney, Shop, make_door, make_shop, payment_header

import x402_proof_plugin as x

CASES = json.loads((Path(__file__).parents[2] / "docs" / "examples" / "answer-cases.json").read_bytes())
SCHEMA = {
    "type": "object",
    "required": ["results"],
    "properties": {"results": {"type": "array", "items": {"properties": {"celsius": {"type": "number"}}}}},
}
GOOD = b'{"results":[{"celsius":20}]}'


def paid(shop: Shop) -> x.HttpResponse:
    return shop.app.handle(x.HttpRequest("GET", "/weather", {"PAYMENT-SIGNATURE": payment_header()}))


def body_of(case: dict[str, Any]) -> bytes:
    return base64.b64decode(case["body_base64"]) if "body_base64" in case else case["body"].encode()


def answer_of(case: dict[str, Any]) -> x.SellerResponse:
    age = case["age_seconds"]
    made = None if age is None else NOW - timedelta(seconds=age)
    return x.SellerResponse(case["status"], body_of(case), case["content_type"], generated_at=made)


def policy_of(case: dict[str, Any]) -> x.QualityPolicy:
    keys = case["result_keys"]
    return x.QualityPolicy(60, None if keys is None else tuple(keys), schema=case["schema"])


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_the_same_cases_as_in_node(case: dict[str, Any]) -> None:
    found = x.quality_check(answer_of(case), policy_of(case), now=NOW)
    assert found.refund_reason == case["refund_reason"]
    assert (found.reason or "").startswith(case["reason"] or "") and (found.reason is None) == (case["reason"] is None)
    verdict = {
        "verdict": "FAIL" if case["refund_reason"] else "PASS",
        "reason": found.reason,
        "quarantine_eligible": case["quarantine_eligible"],
    }
    assert x.crawlVerifyHook(answer_of(case), policy_of(case), now=NOW) == verdict


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_a_refused_answer_moves_no_money_and_says_so(case: dict[str, Any]) -> None:
    shop = make_shop(replace(make_door(lambda _r: answer_of(case)), quality=policy_of(case)))
    got = paid(shop)
    if case["refund_reason"] is None:
        assert (got.status, got.body, shop.money.calls) == (200, body_of(case), ["verify", "settle"])
        return
    assert shop.money.calls == ["verify"] and got.headers["X-Charged-Usd"] == "0.000000"
    notice = json.loads(got.body)
    assert (notice["zero_burn"], notice["charged"], notice["ok"]) == (True, False, False)
    assert notice["refund_reason"] == case["refund_reason"] and notice["reason"].startswith(case["reason"])
    receipt = x.verify_receipt(got.headers["X-x402-Proof"], shop.keys, body=got.body, now=NOW)
    assert (receipt.amount_atomic, receipt.refund_reason) == ("0", case["refund_reason"])


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_a_probe_reads_the_same_verdict_and_nothing_is_paid(case: dict[str, Any]) -> None:
    door = replace(make_door(lambda _r: answer_of(case)), quality=policy_of(case))
    shop = make_shop(door)
    got = shop.gate.crawlVerifyHook(door, x.HttpRequest("GET", door.path, {}))
    assert got == x.crawl_verify_hook(answer_of(case), policy_of(case), now=NOW)
    assert set(got) == {"verdict", "reason", "quarantine_eligible"} and shop.money.calls == []


def test_a_probe_with_a_payment_does_not_use_it() -> None:
    door = make_door(lambda _r: x.SellerResponse(200, GOOD, generated_at=NOW))
    shop = make_shop(door)
    probe = x.HttpRequest("GET", door.path, {"PAYMENT-SIGNATURE": payment_header()})
    assert shop.gate.crawl_verify_hook(door, probe)["verdict"] == "PASS" and shop.money.calls == []
    assert shop.gate.handle(door, probe).status == 200 and shop.money.calls == ["verify", "settle"]


def test_a_probe_of_a_handler_that_fails() -> None:
    def broken(_request: x.HttpRequest) -> x.SellerResponse:
        raise RuntimeError("secret text")

    door = make_door(broken)
    got = make_shop(door, on_error=lambda _w, _e: None).gate.crawl_verify_hook(
        door, x.HttpRequest("GET", door.path, {})
    )
    assert (got["verdict"], got["quarantine_eligible"]) == ("FAIL", True) and "secret" not in str(got["reason"])


def test_a_probe_that_the_door_refuses_says_nothing_about_the_seller() -> None:
    door = replace(make_door(), validate=lambda _r: "city is missing")
    gate = make_shop(door).gate
    for request in (x.HttpRequest("GET", door.path, {}), x.HttpRequest("GET", "/other", {})):
        got = gate.crawl_verify_hook(door, request)
        assert (got["verdict"], got["quarantine_eligible"]) == ("UNKNOWN", False)


def test_every_error_that_charged_nothing_says_zero_burn() -> None:
    for money, status in ((PretendMoney(fails=RuntimeError("x")), 502), (PretendMoney(), 400)):
        door = replace(make_door(), validate=lambda _r: "no") if status == 400 else make_door()
        got = paid(make_shop(door, money=money, on_error=lambda _w, _e: None))
        body = json.loads(got.body)
        assert got.status == status
        assert (body["charged"], body.get("zero_burn")) == ((None, None) if status == 502 else (False, True))


@pytest.mark.parametrize(
    "schema",
    [
        {"type": "text"},
        {"type": []},
        {"type": 1},
        {"minimum": 1},
        {"properties": []},
        {"properties": {"a": {"enum": [1]}}},
        {"required": "a"},
        {"required": [1]},
        {"items": [{}]},
        [],
        "object",
    ],
)
def test_a_schema_that_would_not_be_checked_in_full_is_refused(schema: Any) -> None:
    with pytest.raises(x.MalformedInputError):
        x.QualityPolicy(60, schema=schema)


def test_a_schema_that_holds_itself_is_refused_and_a_later_change_has_no_effect() -> None:
    loop: dict[str, object] = {"type": "array"}
    loop["items"] = loop
    with pytest.raises(x.MalformedInputError):
        x.QualityPolicy(60, schema=loop)
    mine = json.loads(json.dumps(SCHEMA))
    policy = x.QualityPolicy(60, schema=mine)
    mine["properties"]["results"]["type"] = "string"
    assert x.quality_check(x.SellerResponse(200, GOOD, generated_at=NOW), policy, now=NOW).billable


@pytest.mark.parametrize(
    "piece", ["<", "<script", "<script>", "<!--", "<title", "<h1>", "</", "&nbsp;", "the ", "error ", "404 "]
)
def test_a_page_made_to_be_slow_is_not(piece: str) -> None:
    for body in (piece * (1_000_000 // len(piece)), "<html><title>" + piece * (190 // len(piece)) + "</title>x"):
        started = time.perf_counter()
        x.quality_check(x.SellerResponse(200, body.encode(), "text/html", NOW), x.QualityPolicy(60), now=NOW)
        assert time.perf_counter() - started < 2
