from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from helpers import new_key

from x402_proof_plugin import MalformedInputError, PublicKeySet, SignatureRejectedError, SigningKey, jwks_document, jws

KEY = new_key()
KEYS = PublicKeySet.from_json(jwks_document("https://seller.example", (KEY,)))
CLAIMS = {"iss": "https://seller.example", "n": 1}


def forge(header: dict[str, object], *, claims: dict[str, object] | None = None, sign: bool = True) -> str:
    """A token with any header, correctly signed with the real key unless told otherwise."""
    start = ".".join(jws.b64u_encode(json.dumps(part).encode()) for part in (header, claims or CLAIMS))
    return f"{start}.{jws.b64u_encode(KEY.private_key.sign(start.encode()) if sign else b'x' * 64)}"


def good_header(**changes: object) -> dict[str, object]:
    return {"alg": "EdDSA", "kid": KEY.kid, "typ": jws.RECEIPT_TYP, **changes}


def test_a_token_that_is_too_long_for_a_header_is_not_signed() -> None:
    assert len(jws.sign({"n": "x" * 5_000}, KEY)) < jws.MAX_TOKEN_CHARS
    with pytest.raises(MalformedInputError) as caught:
        jws.sign({"n": "x" * jws.MAX_TOKEN_CHARS}, KEY)
    assert caught.value.code == "too_large"


def test_round_trip() -> None:
    assert jws.verify(jws.sign(CLAIMS, KEY), KEYS) == (KEY.kid, CLAIMS)


@pytest.mark.parametrize("alg", ["none", "None", "NONE", "nOnE", "eddsa", "EDDSA", "HS256", "ES256", "", None, 1])
def test_every_other_alg_is_refused_even_with_a_good_signature(alg: object) -> None:
    with pytest.raises(SignatureRejectedError) as caught:
        jws.verify(forge(good_header(alg=alg)), KEYS)
    assert caught.value.code == "alg_rejected"


def test_alg_none_without_a_signature_is_refused() -> None:
    start = forge(good_header(alg="none")).rsplit(".", 1)[0]
    for token in (start + ".", start + ".AA", start):
        with pytest.raises((SignatureRejectedError, MalformedInputError)):
            jws.verify(token, KEYS)


@pytest.mark.parametrize("name", ["jwk", "jku", "x5u", "x5c", "x5t", "crit", "b64", "zip", "cty", "extra"])
def test_header_names_outside_the_list_are_refused(name: str) -> None:
    values: dict[str, object] = {"jwk": KEY.public_jwk(), "jku": "https://evil.example/jwks.json", "crit": ["b64"]}
    with pytest.raises(SignatureRejectedError) as caught:
        jws.verify(forge(good_header(**{name: values.get(name, "x")})), KEYS)
    assert caught.value.code == "header_rejected"


def test_key_is_chosen_by_kid_only() -> None:
    other = SigningKey("other", Ed25519PrivateKey.generate())
    with pytest.raises(SignatureRejectedError) as caught:
        jws.verify(jws.sign(CLAIMS, other), KEYS)
    assert caught.value.code == "unknown_kid"
    same_name = SigningKey(KEY.kid, Ed25519PrivateKey.generate())
    with pytest.raises(SignatureRejectedError) as caught:
        jws.verify(jws.sign(CLAIMS, same_name), KEYS)
    assert caught.value.code == "bad_signature"


def test_another_token_type_is_refused() -> None:
    with pytest.raises(SignatureRejectedError) as caught:
        jws.verify(jws.sign(CLAIMS, KEY, typ="JWT"), KEYS)
    assert caught.value.code == "typ_rejected"


@pytest.mark.parametrize("part", [0, 1, 2])
def test_one_changed_character_is_refused(part: int) -> None:
    parts = jws.sign(CLAIMS, KEY).split(".")
    parts[part] = ("A" if parts[part][5] != "A" else "B").join((parts[part][:5], parts[part][6:]))
    with pytest.raises((SignatureRejectedError, MalformedInputError)):
        jws.verify(".".join(parts), KEYS)


@pytest.mark.parametrize("token", ["", "a.b", "a.b.c.d", "..", "é.é.é", "a b.c.d", "x" * 9000])
def test_malformed_tokens_are_refused(token: str) -> None:
    with pytest.raises(MalformedInputError):
        jws.verify(token, KEYS)


def test_base64url_has_one_spelling_only() -> None:
    assert jws.b64u_decode("QQ") == b"A"
    for other in ("QR", "QQ==", "Q", "Q+", "QQ\n"):
        with pytest.raises(MalformedInputError):
            jws.b64u_decode(other)


def test_the_same_name_twice_is_refused() -> None:
    start = ".".join((jws.b64u_encode(json.dumps(good_header()).encode()), jws.b64u_encode(b'{"a":1,"a":2}')))
    token = f"{start}.{jws.b64u_encode(KEY.private_key.sign(start.encode()))}"
    with pytest.raises(MalformedInputError) as caught:
        jws.verify(token, KEYS)
    assert caught.value.code == "duplicate_json_name"


def jwks(*keys: dict[str, object]) -> bytes:
    return json.dumps({"keys": keys}).encode()


def test_jwks_refuses_private_keys_doubles_and_size() -> None:
    pub: dict[str, object] = dict(KEY.public_jwk())
    cases = {
        "private_key_in_jwks": jwks({**pub, "d": "AA"}),
        "bad_jwks": jwks(pub, pub),
        "too_large": jwks({**pub, "note": "x" * 70_000}),
    }
    for code, raw in cases.items():
        with pytest.raises(MalformedInputError) as caught:
            PublicKeySet.from_json(raw)
        assert caught.value.code == code
    for raw in (
        b"{}",
        b"[]",
        b"\xff",
        jwks(),
        jwks(*[{**pub, "kid": str(i)} for i in range(17)]),
        jwks({**pub, "x": "AA"}),
    ):
        with pytest.raises(MalformedInputError):
            PublicKeySet.from_json(raw)


def test_jwks_skips_other_key_types() -> None:
    rsa: dict[str, object] = {"kty": "RSA", "kid": "r", "n": "AQ", "e": "AQAB"}
    assert set(PublicKeySet.from_json(jwks(rsa, dict(KEY.public_jwk()))).keys) == {KEY.kid}
    with pytest.raises(MalformedInputError):
        PublicKeySet.from_json(jwks(rsa))


def test_signing_key_needs_ed25519_and_hides_itself() -> None:
    with pytest.raises(SignatureRejectedError):
        SigningKey("k", generate_private_key(65537, 2048))  # type: ignore[arg-type]
    assert repr(KEY) == f"SigningKey(kid='{KEY.kid}')"
    assert b'"d"' not in jwks_document("https://seller.example", (KEY,))
