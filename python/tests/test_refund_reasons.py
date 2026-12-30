"""The six refund reasons. The Node package runs the same files in docs/schemas."""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from helpers import new_key

from x402_proof_plugin import (
    MalformedInputError,
    PublicKeySet,
    ReceiptInput,
    ReceiptRejectedError,
    RefundReason,
    SellerResponse,
    issue_receipt,
    jwks_document,
    jws,
    read_refund_reason,
    verify_receipt,
)

FOLDER = Path(__file__).resolve().parents[2] / "docs" / "schemas"
VALUES = json.loads((FOLDER / "refund-reason.schema.json").read_bytes())["enum"]
REFUSED = json.loads((FOLDER / "refund-reason.refused.json").read_bytes())["refused"]
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
KEY = new_key()
KEYS = PublicKeySet.from_json(jwks_document("https://seller.example", (KEY,)))
FREE = ReceiptInput(
    issuer="https://seller.example",
    resource="/weather",
    order_id="ord_1",
    rail="x402_exact",
    chain="eip155:84532",
    asset="0x" + "ab" * 20,
    amount_atomic="0",
    payment_identifier="0x" + "22" * 32,
    payment_ref=None,
    generated_at=NOW,
    max_age_seconds=300,
    refund_reason=RefundReason.EMPTY_RESULT,
)


def signed_with(value: object) -> str:
    """A receipt with any refund_reason and a correct signature, as only a broken or hostile seller makes one."""
    claims = jws.verify(issue_receipt(FREE, b"{}", KEY, now=NOW), KEYS)[1]
    sale = claims["proof_of_sale"]
    assert isinstance(sale, dict)
    sale["refund_reason"] = value
    return jws.sign(claims, KEY)


def test_the_schema_and_the_code_have_the_same_six() -> None:
    assert [r.value for r in RefundReason] == VALUES and len(VALUES) == 6 and len(REFUSED) >= 20


@pytest.mark.parametrize("value", VALUES)
def test_every_value_goes_through_signing_and_checking(value: str) -> None:
    assert read_refund_reason(value).value == value
    token = issue_receipt(dataclasses.replace(FREE, refund_reason=read_refund_reason(value)), b"{}", KEY, now=NOW)
    assert verify_receipt(token, KEYS, body=b"{}", now=NOW).refund_reason == value
    assert verify_receipt(signed_with(value), KEYS, body=b"{}", now=NOW).refund_reason == value


@pytest.mark.parametrize("value", REFUSED, ids=repr)
def test_nothing_else_is_read_answered_signed_or_accepted(value: object) -> None:
    with pytest.raises(MalformedInputError) as caught:
        read_refund_reason(value)
    assert caught.value.code == "bad_refund_reason"
    with pytest.raises(MalformedInputError):
        SellerResponse(200, b"[1]", refund_reason=value)  # type: ignore[arg-type]
    with pytest.raises(MalformedInputError):
        dataclasses.replace(FREE, refund_reason=value)  # type: ignore[arg-type]
    with pytest.raises(ReceiptRejectedError) as refused:
        verify_receipt(signed_with(value), KEYS, body=b"{}", now=NOW)
    assert refused.value.code == "bad_claim"
