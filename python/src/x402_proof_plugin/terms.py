"""Payment terms of one door and the payment a buyer sends for it (x402 version 2, scheme `exact`)."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from datetime import datetime

from . import strict_json
from .errors import MalformedInputError
from .patterns import ATOMIC, CAIP2, TEXT, can_be_paid, is_whole, matches

MAX_PAYMENT_CHARS = 16_384
MAX_CLOCK_SKEW_SECONDS = 60
_NONCE = re.compile(r"0x[0-9a-fA-F]{64}")
_WHOLE_TEXT = re.compile(r"[0-9]{1,78}")

KNOWN_TOKENS = {
    ("eip155:1", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"): ("USD Coin", "2"),  # Ethereum
    ("eip155:10", "0x0b2c639c533813f4aa9d7837caf62653d097ff85"): ("USD Coin", "2"),  # Optimism
    ("eip155:137", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"): ("USD Coin", "2"),  # Polygon
    ("eip155:480", "0x79a02482a880bce3f13e09da970dc34db4cd24d1"): ("USDC", "2"),  # World Chain
    ("eip155:4801", "0x66145f38cbac35ca6f1dfb4914df98f1614aea88"): ("USDC", "2"),  # World Chain Sepolia
    ("eip155:8453", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): ("USD Coin", "2"),  # Base
    ("eip155:42161", "0xaf88d065e77c8cc2239327c5edb3a432268e5831"): ("USD Coin", "2"),  # Arbitrum
    ("eip155:43113", "0x5425890298aed601595a70ab815c96711a31bc65"): ("USD Coin", "2"),  # Avalanche Fuji
    ("eip155:43114", "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e"): ("USD Coin", "2"),  # Avalanche
    ("eip155:80002", "0x41e94eb019c0762f9bfcf9fb1e58725bfb0e7582"): ("USDC", "2"),  # Polygon Amoy
    ("eip155:84532", "0x036cbd53842c5426634e7929541ec2318f3dcf7e"): ("USDC", "2"),  # Base Sepolia
    ("eip155:421614", "0x75faf114eafb1bdbe2f0316df893fd58ce46aa4d"): ("USD Coin", "2"),  # Arbitrum Sepolia
    ("eip155:11155111", "0x1c7d4b196cb0c7b01d743fbc6116a902379c7238"): ("USDC", "2"),  # Ethereum Sepolia
}
"""`name()` and `version()` of USDC, as its contracts give them. A buyer signs them: a wrong one is a bad signature."""


@dataclass(frozen=True, slots=True)
class PaymentTerms:
    """One way to pay: network (CAIP-2), token contract, amount in its smallest unit and the receiving wallet.

    `asset_name` and `asset_version` are what the token contract answers to `name()` and `version()`. For USDC on the
    networks in `KNOWN_TOKENS` they can be left out. For any other token they are needed.
    """

    network: str
    asset: str
    amount_atomic: str
    pay_to: str
    max_timeout_seconds: int = 300
    asset_name: str = ""
    asset_version: str = ""

    def __post_init__(self) -> None:
        if not matches(self.amount_atomic, ATOMIC) or self.amount_atomic == "0":
            raise MalformedInputError("amount_atomic must be a whole number above 0")
        if not matches(self.network, CAIP2):
            raise MalformedInputError("network must be a CAIP-2 id, for example eip155:8453")
        if not can_be_paid(self.network, self.asset, self.pay_to):
            raise MalformedInputError(
                "asset and pay_to must be the addresses of a token contract and of your wallet: "
                "on an eip155 network 0x and 40 hex characters, and not the zero address"
            )
        if not all(matches(text, TEXT) for text in self._token_domain()):
            raise MalformedInputError(
                "asset_name and asset_version are needed for a token that is not in the list, in printable ASCII: "
                "what its contract answers to name() and version()"
            )
        if not is_whole(self.max_timeout_seconds, low=1) or self.max_timeout_seconds > 3_600:
            raise MalformedInputError("max_timeout_seconds must be 1 to 3600")

    def _token_domain(self) -> tuple[str, str]:
        """Looked up each time and not kept: `dataclasses.replace` would take the name along to another network."""
        name, version = KNOWN_TOKENS.get((self.network, self.asset.lower()), ("", ""))
        return self.asset_name or name, self.asset_version or version

    def as_json(self) -> dict[str, object]:
        """The entry in `accepts`."""
        name, version = self._token_domain()
        return {
            "scheme": "exact",
            "network": self.network,
            "asset": self.asset,
            "amount": self.amount_atomic,
            "payTo": self.pay_to,
            "maxTimeoutSeconds": self.max_timeout_seconds,
            "extra": {"name": name, "version": version},
        }


@dataclass(frozen=True, slots=True)
class PaymentPayload:
    """A decoded payment. `identifier` is the nonce the payer signed, so it can only be used once.

    `to`, `value`, `valid_after` and `valid_before` come from the signed authorization. The signature itself has not
    been checked: that is the work of the payment service.
    """

    accepted: dict[str, object]
    payload: dict[str, object]
    identifier: str
    to: str
    value: int
    valid_after: int
    valid_before: int
    raw: str


def payment_required(resource: str, description: str, terms: tuple[PaymentTerms, ...], error: str) -> bytes:
    """The body of a 402. The same bytes go base64 encoded into the PAYMENT-REQUIRED header."""
    return strict_json.dumps(
        {
            "x402Version": 2,
            "error": error,
            "resource": {"url": resource, "description": description, "mimeType": "application/json"},
            "accepts": [t.as_json() for t in terms],
        }
    )


def _number(authorization: dict[str, object], name: str) -> int:
    value = authorization.get(name)
    if isinstance(value, str) and _WHOLE_TEXT.fullmatch(value):
        return int(value)
    if isinstance(value, int) and is_whole(value):
        return value
    raise MalformedInputError("the authorization is not complete", code="bad_authorization")


def decode_payment(header: str) -> PaymentPayload:
    """Read a PAYMENT-SIGNATURE header, or raise MalformedInputError."""
    if len(header) > MAX_PAYMENT_CHARS:
        raise MalformedInputError("payment header is too large", code="too_large")
    try:
        raw = base64.b64decode(header, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise MalformedInputError("payment header is not base64") from exc
    if base64.b64encode(raw).decode("ascii") != header:
        raise MalformedInputError("payment header is not in its canonical form")
    doc = strict_json.loads_object(raw)
    accepted, payload = doc.get("accepted"), doc.get("payload")
    if doc.get("x402Version") != 2 or not isinstance(accepted, dict) or not isinstance(payload, dict):
        raise MalformedInputError("payment is not an x402 version 2 payload")
    authorization = payload.get("authorization")
    nonce = authorization.get("nonce") if isinstance(authorization, dict) else None
    if not isinstance(authorization, dict) or not matches(nonce, _NONCE):
        raise MalformedInputError("payment has no EIP-3009 nonce", code="missing_nonce")
    to = authorization.get("to")
    if not isinstance(to, str):
        raise MalformedInputError("the authorization is not complete", code="bad_authorization")
    return PaymentPayload(
        accepted=accepted,
        payload=payload,
        identifier=nonce.lower(),
        to=to,
        value=_number(authorization, "value"),
        valid_after=_number(authorization, "validAfter"),
        valid_before=_number(authorization, "validBefore"),
        raw=header,
    )


def match_terms(payment: PaymentPayload, terms: tuple[PaymentTerms, ...]) -> PaymentTerms | None:
    """The offer that this payment names exactly, with the same wallet and amount in the authorization, or None."""
    a = payment.accepted
    for t in terms:
        same_wallet = isinstance(a.get("payTo"), str) and str(a["payTo"]).lower() == t.pay_to.lower()
        same_asset = isinstance(a.get("asset"), str) and str(a["asset"]).lower() == t.asset.lower()
        if (
            a.get("scheme") == "exact"
            and a.get("network") == t.network
            and a.get("amount") == t.amount_atomic
            and same_wallet
            and same_asset
            and payment.to.lower() == t.pay_to.lower()
            and payment.value == int(t.amount_atomic)
        ):
            return t
    return None


def time_problem(payment: PaymentPayload, terms: PaymentTerms, now: datetime) -> str | None:
    """Why the signed times do not fit, or None. A payment that is valid for too long could be replayed for too long."""
    seconds = now.timestamp()
    if payment.valid_before <= seconds:
        return "the payment has expired"
    if payment.valid_before > seconds + terms.max_timeout_seconds + MAX_CLOCK_SKEW_SECONDS:
        return "the payment is valid for longer than maxTimeoutSeconds"
    if payment.valid_after > seconds + MAX_CLOCK_SKEW_SECONDS:
        return "the payment is not valid yet"
    return None
