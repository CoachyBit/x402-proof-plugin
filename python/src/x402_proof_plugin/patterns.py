"""What a usable value looks like. The same rules hold when settings are made and when receipts are read."""

from __future__ import annotations

import ipaddress
import re
from typing import TypeGuard

TEXT = re.compile(r"[\x20-\x7e]{1,512}")
HEX64 = re.compile(r"[0-9a-f]{64}")
ATOMIC = re.compile(r"0|[1-9][0-9]{0,38}")
CAIP2 = re.compile(r"[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}")
PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@/-]{0,511}")
"""No percent-encoding, so that the path in a receipt has one spelling only."""
_EVM_ADDRESS = re.compile(r"0x(?!0{40})[0-9a-fA-F]{40}")
_ORIGIN = re.compile(r"(https?)://([a-z0-9._-]+|\[[0-9a-f:]+\])(?::([1-9][0-9]{0,4}))?")
_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")
MAX_WHOLE = 2**53
MAX_AGE_SECONDS = 3_153_600_000
"""A hundred years. A larger limit cannot be calculated with."""


def is_whole(value: object, *, low: int = 0) -> bool:
    """True for a whole number that every JSON reader sees the same way."""
    return isinstance(value, int) and not isinstance(value, bool) and low <= value < MAX_WHOLE


def matches(value: object, pattern: re.Pattern[str]) -> TypeGuard[str]:
    """True for a text that fits as a whole. Another type is a "no" and not a TypeError."""
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def can_be_paid(network: str, asset: object, wallet: object) -> bool:
    """False when nobody can pay this wallet in this token, for example a placeholder or the zero address."""
    kind = _EVM_ADDRESS if network.startswith("eip155:") else TEXT
    return matches(asset, kind) and matches(wallet, kind)


def is_origin(value: object) -> TypeGuard[str]:
    """True for `https://name` or `https://name:port` in the one spelling that a buyer compares a receipt with.

    So no upper case, no default port, no dot at the end, no percent sign, and no number that is not a plain address.
    """
    found = _ORIGIN.fullmatch(value) if isinstance(value, str) and len(value) <= 300 else None
    if found is None:
        return False
    scheme, host, port = found.groups()
    if port is not None and (int(port) > 65_535 or port == {"http": "80", "https": "443"}[scheme]):
        return False
    try:
        if host.startswith("["):
            address = ipaddress.IPv6Address(host[1:-1])
            return address.ipv4_mapped is None and host == f"[{address.compressed}]"
        labels = host.split(".")
        return "" not in labels and (not _NUMBER.fullmatch(labels[-1]) or str(ipaddress.IPv4Address(host)) == host)
    except ValueError:
        return False
