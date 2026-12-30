"""Outbound requests to addresses that came from outside: public targets only, no redirects, small answers, short waits.

The name is resolved once, every address it gives is checked, and the connection goes to that checked address. So a
name that answers differently the second time cannot lead to a private address.
"""

from __future__ import annotations

import ipaddress
import math
import socket
import ssl
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

import httpcore

from .errors import FetchFailedError, MalformedInputError, UnsafeTargetError
from .patterns import is_whole

Resolver = Callable[[str, int], list[str]]
MAX_SECONDS = 3_600
MAX_HEADER_BYTES = 65_536
_PUBLIC_V6 = ipaddress.ip_network("2000::/3")
_BLOCKED = tuple(
    ipaddress.ip_network(net)
    for net in (
        *("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12"),
        *("192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24"),
        *("203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"),
        *("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"),
    )
)
"""Special ranges, written out so that every Python version and the Node package decide the same."""
_PRINTABLE = "".join(chr(c) for c in range(0x21, 0x7F))


@dataclass(frozen=True, slots=True)
class FetchLimits:
    """`allow_local` is for tests and for a seller who checks their own machine.

    `total_seconds` covers everything after the name lookup: connecting, headers and body.
    """

    connect_seconds: float = 3.0
    read_seconds: float = 8.0
    total_seconds: float = 20.0
    max_bytes: int = 1_000_000
    allow_local: bool = False

    def __post_init__(self) -> None:
        for seconds in (self.connect_seconds, self.read_seconds, self.total_seconds):
            number = isinstance(seconds, int | float) and not isinstance(seconds, bool) and math.isfinite(seconds)
            if not number or not 0 < seconds <= MAX_SECONDS:
                raise MalformedInputError("a time limit is above 0 and at most 3600 seconds")
        if not is_whole(self.max_bytes, low=1) or not isinstance(self.allow_local, bool):
            raise MalformedInputError("max_bytes is a whole number above 0, and allow_local is True or False")


@dataclass(frozen=True, slots=True)
class Fetched:
    """An answer. Header names are in lower case."""

    status: int
    headers: Mapping[str, str]
    body: bytes


class _Deadline:
    """Shortens every single wait to the time that is left, so that many short waits cannot add up."""

    def __init__(self, seconds: float) -> None:
        self._end = time.monotonic() + seconds

    def cut(self, timeout: float | None) -> float:
        left = self._end - time.monotonic()
        if left <= 0:
            raise httpcore.ReadTimeout("the whole request took too long")
        return left if timeout is None else min(timeout, left)


class _TimedStream(httpcore.NetworkStream):
    def __init__(self, inner: httpcore.NetworkStream, deadline: _Deadline) -> None:
        self._inner = inner
        self._deadline = deadline

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, self._deadline.cut(timeout))

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._inner.write(buffer, self._deadline.cut(timeout))

    def close(self) -> None:
        self._inner.close()

    def start_tls(
        self, ssl_context: ssl.SSLContext, server_hostname: str | None = None, timeout: float | None = None
    ) -> httpcore.NetworkStream:
        inner = self._inner.start_tls(ssl_context, server_hostname, self._deadline.cut(timeout))
        return _TimedStream(inner, self._deadline)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _TimedBackend(httpcore.NetworkBackend):
    def __init__(self, deadline: _Deadline) -> None:
        self._inner = httpcore.SyncBackend()
        self._deadline = deadline

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        inner = self._inner.connect_tcp(host, port, self._deadline.cut(timeout), local_address, socket_options)
        return _TimedStream(inner, self._deadline)


def _resolve(host: str, port: int) -> list[str]:
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise FetchFailedError("the host name does not resolve", code="dns_failed") from exc
    return list(dict.fromkeys(str(entry[4][0]) for entry in found))


def is_public_address(text: str) -> bool:
    """False for loopback, private, link-local, reserved, tunnelled, wrapped and multicast addresses."""
    try:
        address = ipaddress.ip_address(text.partition("%")[0])
    except ValueError:
        return False
    if any(address in net for net in _BLOCKED) or (address.version == 6 and address not in _PUBLIC_V6):
        return False
    return address.is_global and not address.is_multicast


def check_target(url: str, limits: FetchLimits, resolve: Resolver = _resolve) -> tuple[str, str, int, str]:
    """Return (scheme, host, port, address to connect to), or raise UnsafeTargetError."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise UnsafeTargetError("the address cannot be read") from exc
    host = parts.hostname
    if any(c <= " " or c == "\\" or c == "\x7f" for c in url) or not host or not host.isascii():
        raise UnsafeTargetError("the address cannot be read")
    if parts.username is not None or parts.password is not None:
        raise UnsafeTargetError("the address has a user name in it")
    if parts.scheme != "https" and not (limits.allow_local and parts.scheme == "http"):
        raise UnsafeTargetError("only https is allowed")
    port = port or (443 if parts.scheme == "https" else 80)
    addresses = resolve(host, port)
    if not addresses:
        raise FetchFailedError("the host name does not resolve", code="dns_failed")
    if not limits.allow_local and not all(is_public_address(a) for a in addresses):
        raise UnsafeTargetError("the host is not on the public internet")
    return parts.scheme, host, port, addresses[0]


def _read(response: httpcore.Response, limits: FetchLimits) -> Fetched:
    headers: dict[str, str] = {}
    for raw_name, raw_value in response.headers:
        name, value = raw_name.decode("latin-1").lower(), raw_value.decode("latin-1")
        headers[name] = f"{headers[name]}, {value}" if name in headers else value
    if headers.get("content-encoding", "identity").strip().lower() not in ("", "identity"):
        # Unpacking could turn a few bytes into gigabytes. None was asked for.
        raise FetchFailedError("the answer is compressed", code="compressed")
    if sum(len(name) + len(value) + 4 for name, value in response.headers) > MAX_HEADER_BYTES:
        raise FetchFailedError("the answer has more headers than allowed", code="too_large")
    received = bytearray()
    for chunk in response.iter_stream():
        received += chunk
        if len(received) > limits.max_bytes:
            raise FetchFailedError("the answer is larger than allowed", code="too_large")
    return Fetched(response.status, headers, bytes(received))


def fetch(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    limits: FetchLimits | None = None,
    resolve: Resolver = _resolve,
) -> Fetched:
    """Send one request. A redirect is an answer like any other: it is returned, never followed."""
    limits = limits or FetchLimits()
    scheme, host, port, address = check_target(url, limits, resolve)
    named = f"[{host}]" if ":" in host else host
    parts = urlsplit(url)
    path = quote(parts.path or "/", safe=_PRINTABLE) + (
        f"?{quote(parts.query, safe=_PRINTABLE)}" if parts.query else ""
    )
    given = {k: v for k, v in (headers or {}).items() if k.lower() not in ("host", "accept-encoding", "connection")}
    named_by_caller = {name.lower() for name in given}
    defaults = {"User-Agent": "x402-client", "Accept": "*/*"}
    sent = {
        "Host": named if port == (443 if scheme == "https" else 80) else f"{named}:{port}",
        **{name: value for name, value in defaults.items() if name.lower() not in named_by_caller},
        **given,
        "Accept-Encoding": "identity",
        "Connection": "close",
    }
    if body is not None:
        sent["Content-Length"] = str(len(body))
    try:
        raw_headers = [(name.encode("ascii"), value.encode("latin-1")) for name, value in sent.items()]
        with (
            httpcore.ConnectionPool(network_backend=_TimedBackend(_Deadline(limits.total_seconds))) as pool,
            pool.stream(
                method,
                httpcore.URL(scheme=scheme, host=address, port=port, target=path),
                headers=raw_headers,
                content=body,
                extensions={
                    "sni_hostname": host,
                    "timeout": {
                        "connect": limits.connect_seconds,
                        "read": limits.read_seconds,
                        "write": limits.read_seconds,
                        "pool": limits.connect_seconds,
                    },
                },
            ) as response,
        ):
            return _read(response, limits)
    except httpcore.TimeoutException as exc:
        raise FetchFailedError("the answer took too long", code="timeout") from exc
    except (httpcore.NetworkError, httpcore.ProtocolError, OSError, UnicodeError) as exc:
        raise FetchFailedError(f"no usable answer: {type(exc).__name__}") from exc
