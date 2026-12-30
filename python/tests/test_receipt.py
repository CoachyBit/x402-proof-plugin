from __future__ import annotations

import dataclasses
from datetime import timedelta
from typing import Any

import pytest
from helpers import NOW, new_key

from x402_proof_plugin import (
    Expected,
    MalformedInputError,
    PublicKeySet,
    ReceiptInput,
    ReceiptRejectedError,
    RefundReason,
    issue_receipt,
    jwks_document,
    jws,
    verify_receipt,
)

KEY = new_key()
KEYS = PublicKeySet.from_json(jwks_document("https://seller.example", (KEY,)))
BODY = b'{"results":[1]}'
PAID = ReceiptInput(
    issuer="https://seller.example",
    resource="/weather",
    order_id="ord_1",
    rail="x402_exact",
    chain="eip155:84532",
    asset="0x" + "ab" * 20,
    amount_atomic="10000",
    payment_identifier="0x" + "22" * 32,
    payment_ref="0x" + "11" * 32,
    generated_at=NOW,
    max_age_seconds=300,
)
FREE = dataclasses.replace(PAID, amount_atomic="0", payment_ref=None, refund_reason=RefundReason.STALE_DATA)


def code_of(token: str, **kw: object) -> str:
    options = {"body": BODY, "now": NOW, **kw}
    with pytest.raises((ReceiptRejectedError, MalformedInputError)) as caught:
        verify_receipt(token, KEYS, **options)  # type: ignore[arg-type]
    return caught.value.code


def resign(**changes: object) -> str:
    """A receipt with changed claims and a correct signature. `proof_of_data__x=1` changes one inner claim."""
    _, claims = jws.verify(issue_receipt(PAID, BODY, KEY, now=NOW), KEYS)
    for name, value in changes.items():
        section, _, inner = name.partition("__")
        if inner:
            part = claims[section]
            assert isinstance(part, dict)
            part[inner] = value
        else:
            claims[section] = value
    return jws.sign(claims, KEY)


def test_paid_receipt_round_trip() -> None:
    got = verify_receipt(issue_receipt(PAID, BODY, KEY, now=NOW), KEYS, body=BODY, now=NOW)
    assert (got.amount_atomic, got.chain, got.asset) == (PAID.amount_atomic, PAID.chain, PAID.asset)
    assert (got.payment_identifier, got.payment_ref) == (PAID.payment_identifier, PAID.payment_ref)
    assert (got.generated_at, got.max_age_seconds, got.refund_reason) == (NOW, 300, None)


@pytest.mark.parametrize("reason", list(RefundReason))
def test_zero_dollar_receipt_names_its_reason(reason: RefundReason) -> None:
    token = issue_receipt(dataclasses.replace(FREE, refund_reason=reason), BODY, KEY, now=NOW)
    got = verify_receipt(token, KEYS, body=BODY, now=NOW)
    assert (got.amount_atomic, got.refund_reason, got.payment_ref) == ("0", reason, None)


@pytest.mark.parametrize("body", [b"", BODY + b" ", BODY[:-1], b'{"results": [1]}'])
def test_a_changed_body_is_refused(body: bytes) -> None:
    assert code_of(issue_receipt(PAID, BODY, KEY, now=NOW), body=body) == "payload_mismatch"


def test_a_changed_hash_is_refused() -> None:
    assert code_of(resign(proof_of_data__payload_sha256="0" * 64)) == "payload_mismatch"
    assert code_of(resign(proof_of_data__payload_sha256="A" * 64)) == "bad_claim"
    assert code_of(resign(proof_of_data__payload_sha256=None)) == "bad_claim"


def test_age_and_future() -> None:
    token = issue_receipt(PAID, BODY, KEY, now=NOW)
    verify_receipt(token, KEYS, body=BODY, now=NOW + timedelta(seconds=360))
    assert code_of(token, now=NOW + timedelta(seconds=361)) == "expired"
    assert code_of(token, now=NOW - timedelta(seconds=61)) == "from_the_future"
    assert code_of(resign(iat=2**52)) in {"from_the_future", "bad_claim"}
    later = NOW + timedelta(seconds=60)
    assert code_of(resign(proof_of_data__generated_at=later.isoformat().replace("+", ".5+"))) == "from_the_future"


def test_a_receipt_without_a_known_age_says_nothing_about_it() -> None:
    token = issue_receipt(dataclasses.replace(PAID, generated_at=None), BODY, KEY, now=NOW)
    assert not {"generated_at", "max_age_seconds"} & set(jws.verify(token, KEYS)[1]["proof_of_data"])  # type: ignore[call-overload]
    verify_receipt(token, KEYS, body=BODY, now=NOW + timedelta(days=400))


@pytest.mark.parametrize("value", [300.0, 3e2])
def test_whole_numbers_may_be_written_with_a_point(value: float) -> None:
    token = resign(proof_of_data__max_age_seconds=value, iat=float(NOW.timestamp()))
    assert verify_receipt(token, KEYS, body=BODY, now=NOW).max_age_seconds == 300


def test_the_first_problem_in_the_fixed_order_is_named() -> None:
    assert code_of(resign(proof_of_data__payload_sha256="0" * 64, proof_of_sale=None)) == "payload_mismatch"
    assert code_of(resign(proof_of_sale__order_id=None), now=NOW + timedelta(days=9)) == "bad_claim"


def test_a_free_receipt_has_no_settlement() -> None:
    free = {"proof_of_payment__amount_atomic": "0", "proof_of_sale__refund_reason": "empty_result"}
    nothing = {"proof_of_payment__payment_ref": None, "proof_of_sale__settled_at": None}
    verify_receipt(resign(**free, **nothing), KEYS, body=BODY, now=NOW)
    for left_in in nothing:
        kept = {k: v for k, v in nothing.items() if k != left_in}
        assert code_of(resign(**free, **kept)) == "bad_claim"


@pytest.mark.parametrize("name", [f.name for f in dataclasses.fields(Expected)])
def test_every_expectation_counts(name: str) -> None:
    token = issue_receipt(PAID, BODY, KEY, now=NOW)
    right = Expected(**{name: getattr(PAID, name)})
    verify_receipt(token, KEYS, body=BODY, now=NOW, expected=right)
    assert code_of(token, expected=Expected(**{name: "other"})) == f"{name}_mismatch"


@pytest.mark.parametrize(
    "changes",
    [
        {"proof_of_payment": None},
        {"proof_of_data": []},
        {"iat": True},
        {"iat": -1},
        {"iat": "1"},
        {"iss": ""},
        {"iss": "https://a\r\nX: y"},
        {"proof_of_payment__amount_atomic": 10000},
        {"proof_of_payment__amount_atomic": "-1"},
        {"proof_of_payment__amount_atomic": "010"},
        {"proof_of_payment__amount_atomic": "0"},
        {"proof_of_sale__refund_reason": "because"},
        {"proof_of_sale__refund_reason": ["empty_result"]},
        {"proof_of_sale__refund_reason": "empty_result"},
        {"proof_of_data__generated_at": "yesterday"},
        {"proof_of_data__generated_at": "2026-13-01T00:00:00Z"},
        {"proof_of_data__generated_at": "2026-01-02T03:04:05+02:00"},
        {"proof_of_data__generated_at": "0000-01-01T00:00:00Z"},
        {"proof_of_data__max_age_seconds": "300"},
        {"proof_of_data__max_age_seconds": 0.5},
        {"proof_of_payment__rail": None},
        {"proof_of_payment__chain": None},
        {"proof_of_payment__asset": None},
        {"proof_of_payment__payment_ref": None},
        {"proof_of_sale__settled_at": None},
    ],
)
def test_well_signed_nonsense_is_refused(changes: dict[str, object]) -> None:
    assert code_of(resign(**changes)) in {"bad_claim", "missing_claim"}


def test_a_receipt_of_the_live_gateway_shape_is_read() -> None:
    """The live gateway signs no generated_at, no max_age_seconds and no payment_identifier today."""
    token = resign(proof_of_data__generated_at=None, proof_of_data__max_age_seconds=None)
    got = verify_receipt(token, KEYS, body=BODY, now=NOW + timedelta(days=400))
    assert got.generated_at is None and got.max_age_seconds is None


@pytest.mark.parametrize(
    "changes",
    [
        {"amount_atomic": "0"},
        {"payment_ref": None},
        {"refund_reason": RefundReason.EMPTY_RESULT},
        {"amount_atomic": "1.5"},
        {"chain": "base"},
        {"order_id": "a\nb"},
        {"max_age_seconds": -1},
        {"max_age_seconds": 1.5},
        {"max_age_seconds": True},
    ],
)
def test_contradicting_input_is_not_signed(changes: dict[str, object]) -> None:
    with pytest.raises(MalformedInputError):
        dataclasses.replace(PAID, **changes)  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["issuer", "resource", "order_id", "rail", "chain", "asset", "amount_atomic"])
@pytest.mark.parametrize("value", [None, 5, True, b"x", ["x"], ""])
def test_a_receipt_is_only_made_of_texts(name: str, value: Any) -> None:
    with pytest.raises(MalformedInputError):
        dataclasses.replace(PAID, **{name: value})


@pytest.mark.parametrize("value", [7, True, b"x", ""])
def test_a_payment_reference_is_a_text(value: Any) -> None:
    with pytest.raises(MalformedInputError):
        dataclasses.replace(PAID, payment_ref=value)
