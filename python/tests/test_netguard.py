from __future__ import annotations

import contextlib
import gzip
import socket
import threading
import time
from collections.abc import Callable, Iterable

import pytest
from helpers import serve

from x402_proof_plugin import FetchFailedError, UnsafeTargetError
from x402_proof_plugin.netguard import FetchLimits, check_target, fetch, is_public_address

LOCAL = FetchLimits(allow_local=True, read_seconds=0.5)

PRIVATE = [
    "127.0.0.1",
    "127.8.9.1",
    "0.0.0.0",  # noqa: S104
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.0.1",
    "169.254.169.254",
    "100.64.0.1",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "fe80::1",
    "fe80::1%en0",
    "fc00::1",
    "fd12::1",
    "ff02::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "64:ff9b::7f00:1",
    "64:ff9b::a00:1",
    "2002:7f00:1::",
    "2002:a00:1::",
    "2002:808:808::",
    "::ffff:8.8.8.8",
    "64:ff9b::808:808",
    "192.0.0.9",
    "192.88.99.1",
    "2001:1::1",
    "2001:20::1",
    "3fff::1",
    "2001:0:4136:e378:8000:63bf:3fff:fdd2",
    "::127.0.0.1",
    "::a00:1",
    "::ffff:0:7f00:1",
    "fec0::1",
    "4000::1",
    "not-an-address",
]


@pytest.mark.parametrize("address", PRIVATE)
def test_addresses_that_are_not_public(address: str) -> None:
    assert not is_public_address(address)
    with pytest.raises(UnsafeTargetError):
        check_target("https://seller.example/", FetchLimits(), lambda _h, _p: [address])


@pytest.mark.parametrize("address", ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])
def test_public_addresses(address: str) -> None:
    assert is_public_address(address)


@pytest.mark.parametrize(
    "url",
    [
        "http://seller.example/",
        "file:///etc/passwd",
        "ftp://seller.example/",
        "https://user:pw@seller.example/",
        "https://user@seller.example/",
        "https:///path",
        "https://seller.example:99999/",
        "https://seller.example\\@127.0.0.1/",
        "https://seller.example/a b",
        "https://seller.example/\r\nX: 1",
        "//seller.example",
        "",
    ],
)
def test_addresses_that_are_refused_before_any_lookup(url: str) -> None:
    def never(_host: str, _port: int) -> list[str]:
        raise AssertionError("a lookup was made")

    with pytest.raises(UnsafeTargetError):
        check_target(url, FetchLimits(), never)


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "[::1]", "2130706433", "0x7f.1", "127.1"])
def test_every_spelling_of_this_machine_is_refused(host: str) -> None:
    with pytest.raises((UnsafeTargetError, FetchFailedError)):
        check_target(f"https://{host}/", FetchLimits())


def test_octal_spelling_never_reaches_this_machine() -> None:
    """Some systems read 0177.0.0.1 as 127.0.0.1 and some as 177.0.0.1. The address that is used is always checked."""
    try:
        address = check_target("https://0177.0.0.1/", FetchLimits())[3]
    except (UnsafeTargetError, FetchFailedError):
        return
    assert is_public_address(address)


def test_one_private_address_among_public_ones_is_enough_to_refuse() -> None:
    with pytest.raises(UnsafeTargetError):
        check_target("https://seller.example/", FetchLimits(), lambda _h, _p: ["1.1.1.1", "10.0.0.1"])


def test_the_connection_goes_to_the_checked_address() -> None:
    """A second lookup never happens, so a name that changes its answer gains nothing."""
    lookups: list[str] = []

    def resolve(host: str, _port: int) -> list[str]:
        lookups.append(host)
        return ["127.0.0.1"]

    def app(environ: dict[str, str], start: Callable[..., object]) -> Iterable[bytes]:
        start("200 OK", [("X-Host", environ["HTTP_HOST"])])
        return [b"hi"]

    with serve(app) as base:
        port = base.rsplit(":", 1)[1]
        got = fetch(f"http://name.example:{port}/x?y=1", limits=LOCAL, resolve=resolve)
    assert (got.status, got.body, got.headers["x-host"]) == (200, b"hi", f"name.example:{port}")
    assert lookups == ["name.example"]


def test_a_redirect_is_returned_and_not_followed() -> None:
    asked: list[str] = []

    def app(environ: dict[str, str], start: Callable[..., object]) -> Iterable[bytes]:
        asked.append(environ["PATH_INFO"])
        start("302 Found", [("Location", "/internal")])
        return [b""]

    with serve(app) as base:
        assert fetch(base + "/start", limits=LOCAL).status == 302
    assert asked == ["/start"]


def test_large_and_slow_answers_are_cut_off() -> None:
    def large(_e: dict[str, str], start: Callable[..., object]) -> Iterable[bytes]:
        start("200 OK", [])
        return (b"x" * 10_000 for _ in range(1000))

    with serve(large) as base, pytest.raises(FetchFailedError) as caught:
        fetch(base, limits=FetchLimits(allow_local=True, max_bytes=20_000))
    assert caught.value.code == "too_large"
    with serve(large) as base, pytest.raises(FetchFailedError) as caught:
        fetch(base, limits=FetchLimits(allow_local=True, total_seconds=1e-9, max_bytes=10**9))
    assert caught.value.code == "timeout"


def _raw(answer: Callable[[socket.socket], None]) -> str:
    """A server that ignores every rule of HTTP it likes. It answers once."""
    listener = socket.create_server(("127.0.0.1", 0))

    def run() -> None:
        connection, _ = listener.accept()
        with listener, connection, contextlib.suppress(OSError):
            connection.recv(65_536)
            answer(connection)

    threading.Thread(target=run, daemon=True).start()
    return f"http://127.0.0.1:{listener.getsockname()[1]}/"


def _drip(piece: bytes, first: bytes = b"") -> Callable[[socket.socket], None]:
    def answer(connection: socket.socket) -> None:
        connection.sendall(first)
        while True:
            connection.sendall(piece)
            time.sleep(0.05)

    return answer


@pytest.mark.parametrize(
    "answer",
    [
        _drip(b"X-A: 1\r\n", b"HTTP/1.1 200 OK\r\n"),
        _drip(b"HTTP/1.1 102 Processing\r\n\r\n"),
        _drip(b"x", b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"),
    ],
    ids=["headers", "interim answers", "body"],
)
def test_many_short_waits_do_not_add_up(answer: Callable[[socket.socket], None]) -> None:
    started = time.monotonic()
    with pytest.raises(FetchFailedError) as caught:
        fetch(_raw(answer), limits=FetchLimits(allow_local=True, total_seconds=0.4))
    assert caught.value.code == "timeout" and time.monotonic() - started < 2


def test_a_compressed_answer_is_never_unpacked() -> None:
    bomb = gzip.compress(b"\0" * 5_000_000)
    head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(bomb)
    with pytest.raises(FetchFailedError) as caught:
        fetch(_raw(lambda c: c.sendall(head + bomb)), limits=LOCAL)
    assert caught.value.code == "compressed"


def test_nobody_there() -> None:
    with pytest.raises(FetchFailedError):
        fetch("http://127.0.0.1:1/", limits=LOCAL)
    with pytest.raises(FetchFailedError):
        fetch("https://does-not-exist.invalid/")
