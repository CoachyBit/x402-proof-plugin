"""Discovery documents built from one list of doors, so they cannot disagree, and a check for documents that do."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal

from . import strict_json
from .errors import MalformedInputError
from .patterns import ATOMIC, is_whole, matches
from .seller import Door

JWKS_PATH = "/.well-known/jwks.json"
MANIFEST_PATHS = ("/.well-known/x402", "/.well-known/x402.json")
OPENAPI_PATH = "/openapi.json"
LLMS_PATH = "/llms.txt"


@dataclass(frozen=True, slots=True)
class Service:
    """Name, version and public address of the seller."""

    name: str
    version: str
    origin: str
    description: str


def manifest(service: Service, doors: tuple[Door, ...]) -> bytes:
    """The body of `/.well-known/x402` and, byte for byte the same, `/.well-known/x402.json`."""
    return strict_json.dumps(
        {
            "x402Version": 2,
            "name": service.name,
            "description": service.description,
            "version": service.version,
            "url": service.origin,
            "resources": [
                {
                    "resource": service.origin + d.path,
                    "method": d.method,
                    "type": "http",
                    "description": d.description,
                    "accepts": [t.as_json() for t in d.terms],
                }
                for d in doors
            ],
            "discovery": {
                "openapi": service.origin + OPENAPI_PATH,
                "llms": service.origin + LLMS_PATH,
                "jwks": service.origin + JWKS_PATH,
            },
        }
    )


def openapi(service: Service, doors: tuple[Door, ...]) -> bytes:
    """A small OpenAPI 3.1 document with the 402 answer of each paid door."""
    paths: dict[str, dict[str, object]] = {}
    for d in doors:
        paths.setdefault(d.path, {})[d.method.lower()] = {
            "summary": d.description,
            "x-payment-info": {
                "protocol": "x402",
                "accepts": [t.as_json() for t in d.terms],
            },
            "responses": {
                "200": {"description": "The answer, with a signed receipt in X-x402-Proof"},
                "402": {"description": "Payment required"},
            },
        }
    return strict_json.dumps(
        {
            "openapi": "3.1.0",
            "info": {"title": service.name, "version": service.version, "description": service.description},
            "servers": [{"url": service.origin}],
            "paths": paths,
        }
    )


def llms_txt(service: Service, doors: tuple[Door, ...]) -> bytes:
    """A plain text overview for language models."""
    lines = [
        f"# {service.name}",
        f"> {service.description}",
        "",
        "## Paid endpoints (HTTP 402, x402 version 2)",
    ]
    for d in doors:
        prices = ", ".join(f"{t.amount_atomic} of {t.asset} on {t.network}" for t in d.terms)
        lines.append(f"- {d.method} {service.origin}{d.path}: {d.description} Price in atomic units: {prices}")
    lines += ["", f"Receipts: X-x402-Proof header, public keys at {service.origin}{JWKS_PATH}", ""]
    return "\n".join(lines).encode("utf-8")


Option = tuple[str, str, str, str]
"""Network, token, amount and wallet of one way to pay."""
DoorKey = tuple[str, str]
"""Method and path."""
Range = tuple[int, int]
"""Lowest and highest price, in the smallest unit of the token."""
USDC = frozenset(
    {
        ("eip155:8453", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"),
        ("eip155:137", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"),
        ("eip155:42161", "0xaf88d065e77c8cc2239327c5edb3a432268e5831"),
        ("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"),
    }
)
"""Tokens of which a millionth is the smallest unit and one is worth one US dollar."""


def read_options(value: object) -> frozenset[Option]:
    """The ways to pay in an `accepts` list, or raise."""
    if not isinstance(value, list) or not value:
        raise MalformedInputError("an entry has no payment terms", code="bad_manifest")
    out = set()
    for entry in value:
        fields = [entry.get(n) for n in ("network", "asset", "amount", "payTo")] if isinstance(entry, dict) else []
        if len(fields) != 4 or not all(isinstance(f, str) and f for f in fields):
            raise MalformedInputError("a payment option is not complete", code="bad_manifest")
        network, asset, amount, wallet = (f.lower() if str(f).startswith("0x") else str(f) for f in fields if f)
        if not matches(amount, ATOMIC):
            raise MalformedInputError("an amount is not a whole number", code="bad_manifest")
        out.add((network, asset, amount, wallet))
    return frozenset(out)


@dataclass(frozen=True, slots=True)
class Listed:
    """The paid doors of a manifest.

    `doors` have their ways to pay in `accepts`. `metered` ones only have a range: what a call costs depends on the
    request, and some calls are free, so an empty request need not get a 402.
    """

    doors: Mapping[DoorKey, frozenset[Option]]
    metered: Mapping[DoorKey, Range]

    @property
    def all(self) -> tuple[DoorKey, ...]:
        """Method and path of every paid door."""
        return (*self.doors, *self.metered)


def _door_key(entry: object) -> tuple[DoorKey, dict[str, object]]:
    address = entry.get("resource") if isinstance(entry, dict) else None
    if not isinstance(entry, dict) or not isinstance(address, str) or not address.startswith(("http://", "https://")):
        raise MalformedInputError("manifest entry has no address", code="bad_manifest")
    method = entry.get("method", "GET")
    path = "/" + address.split("://", 1)[1].partition("/")[2].partition("?")[0]
    if not re.fullmatch(r"[\x21-\x7e]{1,512}", path):
        raise MalformedInputError("a path has characters that are not allowed", code="bad_manifest")
    if not isinstance(method, str) or not re.fullmatch(r"[A-Za-z]{1,16}", method):
        raise MalformedInputError("a door is listed twice or has no method", code="bad_manifest")
    return (method.upper(), path), entry


def _read_range(entry: Mapping[str, object]) -> Range:
    low, high = entry.get("min_amount_atomic"), entry.get("max_amount_atomic")
    if not matches(low, ATOMIC) or not matches(high, ATOMIC) or not int(low) <= int(high) or high == "0":
        raise MalformedInputError("a metered door has no lowest and highest price", code="bad_manifest")
    return int(low), int(high)


def read_manifest(raw: bytes) -> Listed:
    """Every paid door of a manifest, or raise. The list `metered` may be missing."""
    doc = strict_json.loads_object(raw, max_bytes=1_000_000)
    resources, metered = doc.get("resources"), doc.get("metered", [])
    if doc.get("x402Version") != 2 or not isinstance(resources, list) or not isinstance(metered, list):
        raise MalformedInputError("not an x402 version 2 manifest", code="bad_manifest")
    listed = [_door_key(r) for r in resources]
    ranges = [_door_key(r) for r in metered]
    if len({key for key, _entry in (*listed, *ranges)}) != len(listed) + len(ranges):
        raise MalformedInputError("a door is listed twice or has no method", code="bad_manifest")
    return Listed(
        {key: read_options(entry.get("accepts")) for key, entry in listed},
        {key: _read_range(entry) for key, entry in ranges},
    )


def higher_than_listed(asked: frozenset[Option], listed: frozenset[Option]) -> bool:
    """True when a 402 wants another network, token or wallet than the manifest, or more money.

    A door whose price depends on the request lists its highest price, so asking for less is fine.
    """
    highest: dict[tuple[str, str, str], int] = {}
    for network, asset, amount, wallet in listed:
        key = (network, asset, wallet)
        highest[key] = max(highest.get(key, 0), int(amount))
    return any(int(amount) > highest.get((network, asset, wallet), -1) for network, asset, amount, wallet in asked)


def _micro(value: object) -> int:
    """Millionths of a US dollar in a text such as "0.10" or "$0.10", or in a number."""
    if isinstance(value, bool) or not isinstance(value, str | int | float):
        raise MalformedInputError("a price is not an amount", code="bad_price")
    try:
        micro = Decimal(str(value).removeprefix("$")).scaleb(6)
    except ArithmeticError as exc:  # not a number, or one that is too large even for Decimal
        raise MalformedInputError("a price is not an amount", code="bad_price") from exc
    if not micro.is_finite() or not 0 <= micro < 10**15 or micro != micro.to_integral_value():
        raise MalformedInputError("a price is not an amount", code="bad_price")
    return int(micro)


def _atomic(value: object) -> int:
    if matches(value, ATOMIC) or (isinstance(value, int) and is_whole(value)):
        return int(value)
    raise MalformedInputError("a price is not a whole number", code="bad_price")


@dataclass(frozen=True, slots=True)
class _Price:
    """One price in `x-payment-info`: in US dollars, or else in the smallest unit of `asset`."""

    low: int | None
    """None: only a highest price is named."""
    high: int
    dollars: bool
    asset: str | None

    @property
    def is_usdc(self) -> bool:
        return self.asset == "USDC" or any(self.asset == asset for _network, asset in USDC)


def _openapi_prices(info: Mapping[str, object]) -> list[_Price]:
    """Every price that `x-payment-info` names: `x402` with `amount_atomic`, and `price` in US dollars with `amount`.

    Both can also have the lowest and the highest price, for a door whose price depends on the request.
    """
    x402, price = info.get("x402"), info.get("price")
    asset = x402.get("asset") if isinstance(x402, dict) else None
    asset = (asset.lower() if asset.startswith("0x") else asset) if isinstance(asset, str) else None
    out = []
    if isinstance(x402, dict):
        found = [x402.get(n) for n in ("amount_atomic", "min_amount_atomic", "max_amount_atomic")]
        out.append(_price([None if v is None else _atomic(v) for v in found], dollars=False, asset=asset))
    if isinstance(price, dict) and price.get("currency", "USD") == "USD":
        found = [price.get(n) for n in ("amount", "min", "max")]
        out.append(_price([None if v is None else _micro(v) for v in found], dollars=True, asset=asset))
    return [one for one in out if one is not None]


def _price(numbers: list[int | None], *, dollars: bool, asset: str | None) -> _Price | None:
    usual, low, high = numbers
    high = usual if high is None else high
    if high is None:
        return None
    low = usual if low is None else low
    if not (0 if low is None else low) <= (high if usual is None else usual) <= high:
        raise MalformedInputError("the lowest and the highest price do not fit", code="bad_price")
    return _Price(low, high, dollars, asset)


def _fits(price: _Price, options: frozenset[Option]) -> bool | None:
    """Whether this is the highest price of the door, and no network is cheaper than its lowest. None: not known.

    USDC is one token on all networks. Without the name of a token, a price may be the one of any token of the door.
    """
    amounts: dict[str, list[int]] = {}
    for network, asset, amount, _wallet in options:
        amounts.setdefault("USDC" if (network, asset) in USDC else asset, []).append(int(amount))
    usdc = [amounts["USDC"]] if "USDC" in amounts else []
    if price.dollars:
        found = usdc  # nobody here knows what another token is worth
    else:
        named = [int(amount) for _network, asset, amount, _wallet in options if asset == price.asset]
        found = ([named] if named else []) + (usdc if price.is_usdc else [])
        found = found or list(amounts.values())
    if not found:
        return None
    return any(max(one) == price.high and (price.low is None or price.low <= min(one)) for one in found)


def _price_problem(info: object, options: frozenset[Option] | None, metered: Range | None) -> tuple[bool, str | None]:
    """Whether openapi.json names a price that could be compared for this door, and what is wrong with it.

    Every price that it names is compared, so that none of them can say something else than the others.
    """
    if not isinstance(info, dict):
        return False, None
    same_terms = info.get("accepts") is not None and options is not None
    if same_terms and read_options(info["accepts"]) != options:
        return True, "openapi.json has other payment terms for"
    try:
        prices = _openapi_prices(info)
    except MalformedInputError:
        return True, "openapi.json has a price that cannot be read for"
    results: list[bool | None] = [True] if same_terms else []
    for price in prices:
        if metered is None:
            # The manifest lists the highest price of a door whose price depends on the request.
            results.append(_fits(price, options or frozenset()))
        elif price.dollars and not price.is_usdc:
            results.append(None)  # a metered entry does not name its token
        else:
            results.append((price.low, price.high) == metered)
    if False in results:
        return True, f"openapi.json has another price{'' if metered is None else ' range'} for"
    return True in results, None


def _published(raw: bytes) -> dict[DoorKey, dict[str, object]]:
    paths = strict_json.loads_object(raw, max_bytes=5_000_000).get("paths")
    published: dict[DoorKey, dict[str, object]] = {}
    for path, item in paths.items() if isinstance(paths, dict) else ():
        for method, operation in item.items() if isinstance(item, dict) else ():
            if isinstance(operation, dict):
                published[(method.upper(), path)] = operation
    return published


def _openapi_problems(raw: bytes, listed: Listed) -> tuple[list[str], list[str]]:
    """What contradicts the manifest, and the doors for which no price could be compared."""
    problems, unpriced, published, known = [], [], _published(raw), set(listed.all)
    for key in listed.all:
        name = " ".join(key)
        if key not in published:
            problems.append(f"openapi.json has no {name}")
            continue
        info = published[key].get("x-payment-info")
        compared, problem = _price_problem(info, listed.doors.get(key), listed.metered.get(key))
        if problem is not None:
            problems.append(f"{problem} {name}")
        elif not compared:
            unpriced.append(name)
    for key, operation in published.items():
        responses = operation.get("responses")
        paid = "x-payment-info" in operation or (isinstance(responses, dict) and "402" in responses)
        if paid and key not in known:
            problems.append(f"openapi.json has a paid door that the manifest does not have: {' '.join(key)}")
    return problems, unpriced


@dataclass(frozen=True, slots=True)
class Parity:
    """What contradicts, and for which doors openapi.json names no price that could be compared."""

    problems: tuple[str, ...]
    unpriced: tuple[str, ...]


def compare_documents(*, manifests: Mapping[str, bytes], openapi_raw: bytes | None, llms_raw: bytes | None) -> Parity:
    """Compare the published documents.

    Compared are the bytes of the manifests, the paid doors of openapi.json in both directions, its payment terms or
    prices where it names them, and that llms.txt names each door. Prices in the free text of llms.txt are not read.
    """
    first_path, first = next(iter(manifests.items()))
    problems = [f"{path} is not the same as {first_path}" for path, raw in manifests.items() if raw != first]
    listed = read_manifest(first)
    unpriced: list[str] = []
    if not listed.all:
        problems.append("the manifest lists no paid door")
    if openapi_raw is not None:
        more, unpriced = _openapi_problems(openapi_raw, listed)
        problems += more
    if llms_raw is not None:
        words = set(
            re.split(
                r"[^\x21-\x27\x2a\x2b\x2d-\x3b\x3d-\x5a\x5c\x5e\x5f\x61-\x7e]+", llms_raw.decode("utf-8", "replace")
            )
        )
        named = {"/" + w.rstrip(".:;").split("://", 1)[-1].partition("/")[2] for w in words if "/" in w}
        problems += [f"llms.txt does not name {path}" for _method, path in listed.all if path not in named]
    return Parity(tuple(problems), tuple(unpriced))
