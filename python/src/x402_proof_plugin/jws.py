"""Compact JWS (RFC 7515) with Ed25519 only, and the public JWKS document that goes with it.

The header is an exact allowlist: `alg`, `kid` and `typ`, nothing else. So `alg: none`, an embedded `jwk`, a remote
`jku` or `x5u`, and `crit` extensions are all refused by the same rule, before any key is looked up.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import strict_json
from .errors import MalformedInputError, SignatureRejectedError
from .patterns import matches

RECEIPT_TYP = "x402-receipt+jwt"
MAX_TOKEN_CHARS = 8_192
MAX_JWKS_BYTES = 65_536
MAX_JWKS_KEYS = 16

_ALG = "EdDSA"
_HEADER_NAMES = frozenset({"alg", "kid", "typ"})
_B64U = re.compile(r"[A-Za-z0-9_-]+")
_KID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def b64u_encode(data: bytes) -> str:
    """Base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(segment: str) -> bytes:
    """Strict base64url: no padding, no other characters, and only the one canonical spelling."""
    if not _B64U.fullmatch(segment):
        raise MalformedInputError("not base64url")
    try:
        data = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError) as exc:
        raise MalformedInputError("not base64url") from exc
    if b64u_encode(data) != segment:
        raise MalformedInputError("base64url is not in its canonical form")
    return data


def check_kid(kid: object) -> str:
    """Return a usable key id, or raise."""
    if not matches(kid, _KID):
        raise SignatureRejectedError("key id is missing or not usable", code="bad_kid")
    return kid


@dataclass(frozen=True, slots=True)
class SigningKey:
    """A private Ed25519 key with its public name. The key never appears in a repr."""

    kid: str
    private_key: Ed25519PrivateKey

    def __post_init__(self) -> None:
        check_kid(self.kid)
        if not isinstance(self.private_key, Ed25519PrivateKey):
            raise SignatureRejectedError("an Ed25519 private key is needed", code="wrong_key_type")

    def __repr__(self) -> str:
        return f"SigningKey(kid={self.kid!r})"

    def public_jwk(self) -> dict[str, str]:
        """The public half as a JWK."""
        raw = self.private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": _ALG,
            "kid": self.kid,
            "x": b64u_encode(raw),
        }


@dataclass(frozen=True, slots=True)
class PublicKeySet:
    """The Ed25519 public keys of one issuer, by key id."""

    keys: Mapping[str, Ed25519PublicKey]

    @classmethod
    def from_json(cls, raw: bytes) -> PublicKeySet:
        """Read a JWKS document. Other key types are skipped; a private key in it is an error."""
        doc = strict_json.loads_object(raw, max_bytes=MAX_JWKS_BYTES)
        entries = doc.get("keys")
        if not isinstance(entries, list) or not 0 < len(entries) <= MAX_JWKS_KEYS:
            raise MalformedInputError("JWKS needs 1 to 16 keys", code="bad_jwks")
        keys: dict[str, Ed25519PublicKey] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                raise MalformedInputError("JWKS entry is not an object", code="bad_jwks")
            if "d" in entry or "k" in entry:
                raise MalformedInputError("JWKS has private key material", code="private_key_in_jwks")
            if entry.get("kty") != "OKP" or entry.get("crv") != "Ed25519":
                continue
            if entry.get("alg", _ALG) != _ALG or entry.get("use", "sig") != "sig":
                continue
            kid = check_kid(entry.get("kid"))
            if kid in keys:
                raise MalformedInputError("JWKS has the same key id twice", code="bad_jwks")
            x = entry.get("x")
            raw_key = b64u_decode(x) if isinstance(x, str) else b""
            if len(raw_key) != 32:
                raise MalformedInputError("Ed25519 key has the wrong length", code="bad_jwks")
            keys[kid] = Ed25519PublicKey.from_public_bytes(raw_key)
        if not keys:
            raise MalformedInputError("JWKS has no Ed25519 key", code="bad_jwks")
        return cls(keys)


def jwks_document(issuer: str, keys: tuple[SigningKey, ...]) -> bytes:
    """The body of `GET /.well-known/jwks.json`: public halves only."""
    if not 0 < len(keys) <= MAX_JWKS_KEYS or len({k.kid for k in keys}) != len(keys):
        raise MalformedInputError("1 to 16 keys with different key ids are needed", code="bad_jwks")
    return strict_json.dumps({"issuer": issuer, "keys": [k.public_jwk() for k in keys]})


def sign(claims: Mapping[str, object], key: SigningKey, *, typ: str = RECEIPT_TYP) -> str:
    """Sign claims and return the compact token."""
    header = b64u_encode(strict_json.dumps({"alg": _ALG, "kid": key.kid, "typ": typ}))
    signing_input = f"{header}.{b64u_encode(strict_json.dumps(dict(claims)))}"
    token = f"{signing_input}.{b64u_encode(key.private_key.sign(signing_input.encode('ascii')))}"
    if len(token) > MAX_TOKEN_CHARS:
        raise MalformedInputError("receipt is larger than a header may be", code="too_large")
    return token


def verify(token: str, keys: PublicKeySet, *, typ: str = RECEIPT_TYP) -> tuple[str, dict[str, object]]:
    """Check the signature and return (kid, claims). Raises on anything that is not exactly right."""
    if not isinstance(token, str) or not token.isascii() or len(token) > MAX_TOKEN_CHARS or token.count(".") != 2:
        raise MalformedInputError("not a compact JWS", code="malformed_token")
    header_part, claims_part, signature_part = token.split(".")
    header = strict_json.loads_object(b64u_decode(header_part))
    if header.get("alg") != _ALG:
        raise SignatureRejectedError("only alg EdDSA is accepted", code="alg_rejected")
    if set(header) != _HEADER_NAMES:
        raise SignatureRejectedError("header may only have alg, kid and typ", code="header_rejected")
    if header["typ"] != typ:
        raise SignatureRejectedError("token is of another type", code="typ_rejected")
    kid = check_kid(header["kid"])
    public_key = keys.keys.get(kid)
    if public_key is None:
        raise SignatureRejectedError("key id is not in the JWKS", code="unknown_kid")
    try:
        public_key.verify(b64u_decode(signature_part), f"{header_part}.{claims_part}".encode("ascii"))
    except InvalidSignature as exc:
        raise SignatureRejectedError("signature does not match", code="bad_signature") from exc
    return kid, strict_json.loads_object(b64u_decode(claims_part))
