"""The frozen x402QA v1 vectors in docs/examples. The Node package runs the same files."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

from x402_proof_plugin import PublicKeySet, X402ProofError, verify_receipt

FOLDER = Path(__file__).resolve().parents[2] / "docs" / "examples"
KEYS = PublicKeySet.from_json((FOLDER / "jwks.json").read_bytes())
VECTORS = sorted(p.name for p in FOLDER.glob("*.vector.json"))


@pytest.mark.parametrize("name", VECTORS)
def test_vector(name: str) -> None:
    v = json.loads((FOLDER / name).read_bytes())
    now = datetime.fromisoformat(v["now"])
    if v["expect"] == "accept":
        got = verify_receipt(v["receipt"], KEYS, body=v["body"].encode(), now=now)
        assert got.amount_atomic == v["amount_atomic"] and got.refund_reason == v["refund_reason"]
    else:
        with pytest.raises(X402ProofError) as caught:
            verify_receipt(v["receipt"], KEYS, body=v["body"].encode(), now=now)
        assert caught.value.code == v["code"]


STRICT = FOLDER / "strict"
STRICT_KEYS = PublicKeySet.from_json((STRICT / "jwks.json").read_bytes())
STRICT_VECTORS = sorted(p.name for p in STRICT.glob("*.vector.json"))


@pytest.mark.parametrize("name", STRICT_VECTORS)
def test_strict_vector(name: str) -> None:
    v = json.loads((STRICT / name).read_bytes())
    with pytest.raises(X402ProofError) as caught:
        verify_receipt(v["receipt"], STRICT_KEYS, body=v["body"].encode(), now=datetime.fromisoformat(v["now"]))
    assert (v["expect"], caught.value.code) == ("reject", v["code"])


def test_the_set_is_complete_and_has_no_private_key() -> None:
    assert (len(VECTORS), len(STRICT_VECTORS)) == (24, 12)
    assert '"d"' not in "".join(p.read_text() for p in FOLDER.rglob("*.json"))
