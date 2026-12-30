"""Make a new set of conformance vectors in an empty folder. The signing key is thrown away when the script ends."""

from __future__ import annotations

import argparse
import dataclasses
import json
import string
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from x402_proof_plugin import (
    ReceiptInput,
    RefundReason,
    SigningKey,
    issue_receipt,
    jwks_document,
    jws,
    payload_sha256,
    strict_json,
)

ISSUER = "https://seller.example"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
BODY = b'{"results":[{"city":"Example","celsius":20}]}'
PAID = ReceiptInput(
    issuer=ISSUER,
    resource="/weather",
    order_id="ord_example_0001",
    rail="x402_exact",
    chain="eip155:84532",
    asset="0x" + "ab" * 20,
    amount_atomic="10000",
    payment_identifier="0x" + "22" * 32,
    payment_ref="0x" + "11" * 32,
    generated_at=NOW,
    max_age_seconds=300,
)


def _raw(header: dict[str, object], claims: dict[str, object], key: SigningKey | None) -> str:
    start = ".".join(jws.b64u_encode(strict_json.dumps(part)) for part in (header, claims))
    return start + "." + (jws.b64u_encode(key.private_key.sign(start.encode())) if key else "")


def _vector(token: str, body: bytes, note: str, *, code: str | None = None, late: int = 0) -> dict[str, object]:
    claims: dict[str, object] = json.loads(jws.b64u_decode(token.split(".")[1]))
    payment, sale = claims["proof_of_payment"], claims.get("proof_of_sale", {})
    if not isinstance(payment, dict) or not isinstance(sale, dict):
        raise TypeError("claims have another shape")
    return {
        "status": "Test data for the conformance tests",
        "note": note,
        "expect": "reject" if code else "accept",
        "code": code,
        "now": (NOW + timedelta(seconds=late)).isoformat(),
        "body": body.decode(),
        "receipt": token,
        "decoded_claims": claims,
        "amount_atomic": payment["amount_atomic"],
        "refund_reason": sale.get("refund_reason"),
    }


def build() -> dict[str, dict[str, object]]:
    """All files of the set, by name."""
    key = SigningKey("x402qa-v1-test-key", Ed25519PrivateKey.generate())
    stranger = SigningKey("x402qa-v1-unknown-key", Ed25519PrivateKey.generate())
    paid = issue_receipt(PAID, BODY, key, now=NOW)
    head, _, signature = paid.split(".")
    claims = strict_json.loads_object(jws.b64u_decode(paid.split(".")[1]))
    header: dict[str, object] = {"alg": "EdDSA", "kid": key.kid, "typ": jws.RECEIPT_TYP}
    cheaper = json.loads(strict_json.dumps(claims))
    cheaper["proof_of_payment"]["amount_atomic"] = "1"
    other_hash = json.loads(strict_json.dumps(claims))
    other_hash["proof_of_data"]["payload_sha256"] = payload_sha256(b"another body")
    gateway: dict[str, object] = {
        "iss": ISSUER,
        "iat": int(NOW.timestamp()),
        "proof_of_payment": {
            "rail": "base_usdc",
            "payment_ref": "0x" + "11" * 32,
            "amount_atomic": "10000",
            "payer": "0x" + "ee" * 20,
            "chain": "eip155:8453",
            "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        },
        "proof_of_sale": {
            "order_id": "ord_example_0002",
            "resource": "/weather",
            "price_usd": 0.01,
            "settled_at": NOW.replace(microsecond=123456).isoformat(),
        },
        "proof_of_data": {
            "payload_sha256": payload_sha256(BODY),
            "source_scraped_at": NOW.isoformat(),
            "source_age_seconds": 0,
        },
    }

    def signed(note: str, code: str | None, change: Callable[[dict[str, Any]], object]) -> dict[str, object]:
        """The good claims with one change, and a good signature."""
        changed: dict[str, Any] = json.loads(strict_json.dumps(claims))
        change(changed)
        return _vector(_raw(header, changed, key), BODY, note, code=code)

    def free(c: dict[str, Any], **sale: object) -> None:
        c["proof_of_payment"]["amount_atomic"] = "0"
        c["proof_of_sale"] = {"order_id": "ord_1", "resource": "/weather", "refund_reason": "empty_result", **sale}

    def two_faults(c: dict[str, Any]) -> None:
        del c["proof_of_sale"]
        c["proof_of_data"]["payload_sha256"] = payload_sha256(b"another body")

    out: dict[str, dict[str, object]] = {
        "jwks.json": {"status": "Test data for the conformance tests", **json.loads(jwks_document(ISSUER, (key,)))},
        "valid-paid.vector.json": _vector(paid, BODY, "A settled call."),
        "valid-paid-gateway-shape.vector.json": _vector(
            _raw(header, gateway, key), BODY, "The names and the rail that the live gateway signs, all values invented."
        ),
        "expired.vector.json": _vector(paid, BODY, "Read after max_age_seconds.", code="expired", late=361),
        "tampered-body.vector.json": _vector(
            paid, BODY.replace(b"20", b"21"), "The body was changed on the way.", code="payload_mismatch"
        ),
        "tampered-payload-sha256.vector.json": _vector(
            _raw(header, other_hash, key), BODY, "Signed for another body.", code="payload_mismatch"
        ),
        "tampered-claims.vector.json": _vector(
            f"{head}.{jws.b64u_encode(strict_json.dumps(cheaper))}.{signature}",
            BODY,
            "The amount was changed after signing.",
            code="bad_signature",
        ),
        "forged-alg-none.vector.json": _vector(
            _raw({**header, "alg": "none"}, claims, None) + "AA", BODY, "No signature at all.", code="alg_rejected"
        ),
        "forged-embedded-jwk.vector.json": _vector(
            _raw({**header, "jwk": stranger.public_jwk()}, claims, stranger),
            BODY,
            "The token brings its own key.",
            code="header_rejected",
        ),
        "forged-unknown-kid.vector.json": _vector(
            issue_receipt(PAID, BODY, stranger, now=NOW),
            BODY,
            "Signed by a key that is not published.",
            code="unknown_kid",
        ),
    }
    out |= {
        "valid-paid-age-unknown.vector.json": _vector(
            issue_receipt(dataclasses.replace(PAID, generated_at=None), BODY, key, now=NOW),
            BODY,
            "The seller does not know how old the data is, so the receipt does not say it.",
        ),
        "valid-paid-number-with-point.vector.json": signed(
            "iat is written as 1767323045.0, which is the same JSON number.",
            None,
            lambda c: c.update(iat=float(c["iat"])),
        ),
        "invalid-paid-without-payment-ref.vector.json": signed(
            "Charged, but no settlement is named.", "bad_claim", lambda c: c["proof_of_payment"].pop("payment_ref")
        ),
        "invalid-paid-without-chain.vector.json": signed(
            "Charged, but on no named network.", "bad_claim", lambda c: c["proof_of_payment"].pop("chain")
        ),
        "invalid-zero-with-payment-ref.vector.json": signed(
            "Not charged, but a settlement is named.", "bad_claim", lambda c: free(c)
        ),
        "invalid-year-0000.vector.json": signed(
            "A time that does not exist.",
            "bad_claim",
            lambda c: c["proof_of_data"].update(generated_at="0000-01-01T00:00:00Z"),
        ),
        "invalid-future-by-half-a-second.vector.json": signed(
            "60.5 seconds in the future: 60 are tolerated, and fractions count.",
            "from_the_future",
            lambda c: c["proof_of_data"].update(generated_at="2026-01-02T03:05:05.5Z"),
        ),
        "invalid-two-faults.vector.json": signed(
            "Wrong hash and no proof_of_sale: the first check in the order gives the code.",
            "payload_mismatch",
            two_faults,
        ),
        "forged-bad-kid.vector.json": _vector(
            _raw({**header, "kid": "../key"}, claims, key),
            BODY,
            "A key id with characters it may not have.",
            code="bad_kid",
        ),
    }
    for reason in RefundReason:
        body = strict_json.dumps({"ok": False, "charged": False, "refund_reason": reason.value})
        data = dataclasses.replace(PAID, amount_atomic="0", payment_ref=None, refund_reason=reason)
        out[f"valid-zero-{reason.value.replace('_', '-')}.vector.json"] = _vector(
            issue_receipt(data, body, key, now=NOW), body, "Nothing was charged."
        )
    return out


def build_strict() -> dict[str, dict[str, object]]:
    """A second set, for rules that the first one does not notice when a verifier leaves them out."""
    key = SigningKey("x402qa-v1-strict-test-key", Ed25519PrivateKey.generate())
    paid = issue_receipt(PAID, BODY, key, now=NOW)
    head, middle, signature = paid.split(".")
    claims = strict_json.loads_object(jws.b64u_decode(middle))
    header: dict[str, object] = {"alg": "EdDSA", "kid": key.kid, "typ": jws.RECEIPT_TYP}

    def reject(token: str, note: str, code: str) -> dict[str, object]:
        return {**_vector(paid, BODY, note, code=code), "receipt": token, "decoded_claims": None}

    def signed(note: str, code: str, change: Callable[[dict[str, Any]], object]) -> dict[str, object]:
        changed: dict[str, Any] = json.loads(strict_json.dumps(claims))
        change(changed)
        return reject(_raw(header, changed, key), note, code)

    def as_text(note: str, code: str, old: str, new: str) -> dict[str, object]:
        """Claims that no careful JSON writer makes, with a good signature."""
        text = strict_json.dumps(claims).decode()
        if old not in text:
            raise ValueError("nothing to replace")
        start = f"{head}.{jws.b64u_encode(text.replace(old, new, 1).encode())}"
        return reject(f"{start}.{jws.b64u_encode(key.private_key.sign(start.encode()))}", note, code)

    def free(c: dict[str, Any], **sale: object) -> None:
        c["proof_of_payment"] = {**c["proof_of_payment"], "amount_atomic": "0"}
        del c["proof_of_payment"]["payment_ref"]
        c["proof_of_sale"] = {"order_id": "ord_1", "resource": "/weather", **sale}

    last = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-_"
    respelled = f"{head}.{middle}.{signature[:-1]}{last[last.index(signature[-1]) + 1]}"
    return {
        "jwks.json": {"status": "Test data for the conformance tests", **json.loads(jwks_document(ISSUER, (key,)))},
        "invalid-zero-unknown-refund-reason.vector.json": signed(
            "Correct in every other way, but the reason is none of the six.",
            "bad_claim",
            lambda c: free(c, refund_reason="because"),
        ),
        "invalid-zero-refund-reason-in-capitals.vector.json": signed(
            "Correct in every other way, but the reason is spelled in another way.",
            "bad_claim",
            lambda c: free(c, refund_reason="EMPTY_RESULT"),
        ),
        "invalid-zero-without-refund-reason.vector.json": signed("Not charged, and no reason.", "bad_claim", free),
        "invalid-paid-with-refund-reason.vector.json": signed(
            "Charged, and with a reason why not.",
            "bad_claim",
            lambda c: c["proof_of_sale"].update(refund_reason="empty_result"),
        ),
        "invalid-paid-without-settled-at.vector.json": signed(
            "Charged, but at no named time.", "bad_claim", lambda c: c["proof_of_sale"].pop("settled_at")
        ),
        "invalid-paid-without-order-id.vector.json": signed(
            "Charged, but for no named order.", "bad_claim", lambda c: c["proof_of_sale"].pop("order_id")
        ),
        "invalid-iat-in-the-future.vector.json": signed(
            "Signed 61 seconds in the future.", "from_the_future", lambda c: c.update(iat=c["iat"] + 61)
        ),
        "forged-wrong-typ.vector.json": reject(
            _raw({**header, "typ": "JWT"}, claims, key), "A token of another type.", "typ_rejected"
        ),
        "invalid-duplicate-json-name.vector.json": as_text(
            "The issuer is there twice.", "duplicate_json_name", '"iss":', '"iss":"https://other.example","iss":'
        ),
        "invalid-nan.vector.json": as_text("NaN is not JSON.", "malformed_input", '"max_age_seconds":300', '"x":NaN'),
        "invalid-base64url-spelling.vector.json": reject(
            respelled, "The same signature bytes, but not in the one canonical spelling.", "malformed_input"
        ),
        "invalid-not-ascii.vector.json": reject(
            f"{head}.{middle}\u00e9.{signature}", "One character that a header cannot have.", "malformed_token"
        ),
    }


def main() -> int:
    """Write the set. Existing files are never replaced, because published vectors are frozen."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--strict", action="store_true", help="make the second set")
    args = parser.parse_args()
    folder: Path = args.folder
    if folder.exists() and any(folder.glob("*.json")):
        sys.stderr.write("the folder already has a set; vectors are frozen\n")
        return 1
    folder.mkdir(parents=True, exist_ok=True)
    for name, doc in (build_strict() if args.strict else build()).items():
        (folder / name).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
