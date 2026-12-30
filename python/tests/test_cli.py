from __future__ import annotations

import base64
import io
import json
from collections.abc import Callable, Iterable

import pytest
from helpers import TERMS, make_door, make_shop, serve

import x402_proof_plugin as x
from x402_proof_plugin import cli, discovery
from x402_proof_plugin.cli import main

GET, POST = make_door(), make_door(method="POST", path="/ask")


def run(base: str, *more: str) -> int:
    return main(["--check", base, "--allow-local", *more])


def test_a_good_seller_passes(capsys: pytest.CaptureFixture[str]) -> None:
    with serve(make_shop(GET, POST).app) as base:
        assert run(base, "--endpoint", "/weather", "--endpoint", "/ask", "--json") == 0
    out = json.loads(capsys.readouterr().out)
    assert out["passed"] is True and [c["name"] for c in out["checks"]] == [
        "jwks",
        "discovery parity",
        "402 /weather",
        "402 before 400 /weather",
        "402 /ask",
        "402 before 400 /ask",
    ]


def changed(app: x.SellerApp, change: Callable[[x.HttpRequest, x.HttpResponse], x.HttpResponse]) -> x.SellerApp:
    original = app.handle

    def handle(request: x.HttpRequest) -> x.HttpResponse:
        return change(request, original(request))

    app.handle = handle  # type: ignore[method-assign]
    return app


def with_terms(r: x.HttpResponse, **changes: object) -> x.HttpResponse:
    doc = json.loads(base64.b64decode(r.headers["PAYMENT-REQUIRED"]))
    doc["accepts"][0].update(changes)
    header = base64.b64encode(json.dumps(doc).encode()).decode()
    return x.HttpResponse(402, {**r.headers, "PAYMENT-REQUIRED": header}, r.body)


BAD: dict[str, Callable[[x.HttpRequest, x.HttpResponse], x.HttpResponse]] = {
    "manifests differ in a space": lambda q, r: (
        x.HttpResponse(200, {}, r.body + b" ") if q.path.endswith("x402.json") else r
    ),
    "openapi has a hidden paid door": lambda q, r: (
        x.HttpResponse(200, {}, r.body.replace(b'"/weather"', b'"/hidden":{"get":{"responses":{"402":{}}}},"/weather"'))
        if q.path == discovery.OPENAPI_PATH
        else r
    ),
    "openapi has another price": lambda q, r: (
        x.HttpResponse(200, {}, r.body.replace(b'"10000"', b'"99990000"')) if q.path == discovery.OPENAPI_PATH else r
    ),
    "the 402 wants more": lambda _q, r: with_terms(r, amount="10001") if r.status == 402 else r,
    "the 402 has another wallet": lambda _q, r: with_terms(r, payTo="0x" + "99" * 20) if r.status == 402 else r,
    "the 402 has no deadline": lambda _q, r: with_terms(r, maxTimeoutSeconds=None) if r.status == 402 else r,
    "the 402 is not base64": lambda _q, r: (
        x.HttpResponse(402, {**r.headers, "PAYMENT-REQUIRED": "%%"}, b"") if r.status == 402 else r
    ),
    "the manifest is empty": lambda q, r: (
        x.HttpResponse(200, {}, b'{"x402Version":2,"resources":[]}') if q.path in discovery.MANIFEST_PATHS else r
    ),
    "400 before 402": lambda q, r: x.HttpResponse(400, {}, b"") if q.body == b'{"broken":' else r,
    "no 402 header": lambda q, r: x.HttpResponse(402, {"Cache-Control": "no-store"}, b"") if r.status == 402 else r,
    "402 may be cached": lambda q, r: (
        x.HttpResponse(402, {k: v for k, v in r.headers.items() if k != "Cache-Control"}, r.body)
        if r.status == 402
        else r
    ),
    "free by accident": lambda q, r: x.HttpResponse(200, {}, b"{}") if r.status == 402 else r,
    "no keys": lambda q, r: x.HttpResponse(404, {}, b"") if q.path == discovery.JWKS_PATH else r,
    "manifests differ": lambda q, r: (
        x.HttpResponse(200, {}, r.body.replace(b'"10000"', b'"10001"')) if q.path.endswith("x402.json") else r
    ),
    "openapi forgets a door": lambda q, r: (
        x.HttpResponse(200, {}, b'{"openapi":"3.1.0","paths":{}}') if q.path == discovery.OPENAPI_PATH else r
    ),
    "llms.txt forgets a door": lambda q, r: x.HttpResponse(200, {}, b"hello") if q.path == discovery.LLMS_PATH else r,
}


@pytest.mark.parametrize("name", BAD)
def test_a_bad_seller_fails(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    with serve(changed(make_shop(GET, POST).app, BAD[name])) as base:
        assert run(base) == 1
    assert "FAIL" in capsys.readouterr().out


def test_answers_cannot_write_their_own_result_lines(capsys: pytest.CaptureFixture[str]) -> None:
    def app(_e: dict[str, str], start: Callable[..., object]) -> Iterable[bytes]:
        start("200 OK", [("Content-Type", "application/json")])
        return [b'{"x402Version":2,"resources":[{"method":"GET","resource":"https://a/\\nPASS  jwks","accepts":[{}]}]}']

    with serve(app) as base:
        assert run(base) == 1
    assert not any(line.startswith("PASS  jwks") for line in capsys.readouterr().out.splitlines())


@pytest.mark.parametrize("path", ["x\nPASS  jwks: good", "x\x1b[2J\x1b[H", "x y", "\u202ex", "x" * 600])
def test_a_listed_path_cannot_write_result_lines_either(capsys: pytest.CaptureFixture[str], path: str) -> None:
    entry = {"method": "GET", "resource": f"https://a/{path}", "accepts": [TERMS.as_json()]}
    raw = json.dumps({"x402Version": 2, "resources": [entry]}).encode()

    def app(_e: dict[str, str], start: Callable[..., object]) -> Iterable[bytes]:
        start("200 OK", [("Content-Type", "application/json")])
        return [raw]

    with serve(app) as base:
        assert run(base) == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out and not any(line.startswith("PASS  jwks") for line in out.splitlines())


def test_names_are_cleaned_when_they_are_printed(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "run_checks", lambda *_a: [cli.Check("402 /a\nPASS  b\x1b[2J", False, "bad\nPASS  c")])
    assert main(["--check", "https://seller.example"]) == 1
    assert len(capsys.readouterr().out.splitlines()) == 1


@pytest.mark.parametrize("amount", ["9" * 5000, "9" * 40, "007", "", "1.5", "\u0661"])
def test_an_amount_that_cannot_be_right_is_a_finding_and_not_a_crash(amount: str) -> None:
    with pytest.raises(x.MalformedInputError) as caught:
        discovery.read_options([{**TERMS.as_json(), "amount": amount}])
    assert caught.value.code == "bad_manifest"


def test_all_doors_are_asked_when_none_is_named(capsys: pytest.CaptureFixture[str]) -> None:
    with serve(make_shop(GET, POST).app) as base:
        assert run(base, "--json") == 0
        out = json.loads(capsys.readouterr().out)
        assert run(base, "--endpoint", "/nothing") == 1
    assert {"402 /weather", "402 /ask"} <= {c["name"] for c in out["checks"]}
    capsys.readouterr()


def test_exit_codes_for_wrong_use_and_nobody_there(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--check", "https://seller.example", "--endpoint", "weather"]) == 2
    with pytest.raises(SystemExit) as caught:
        main([])
    assert caught.value.code == 2
    assert run("http://127.0.0.1:1") == 3
    for more in ([], ["--endpoint", "/x"]):
        assert main(["--check", "http://127.0.0.1:1", *more]) == 2, "local addresses need --allow-local"
    capsys.readouterr()


def test_documents_are_built_from_one_list() -> None:
    app = make_shop(GET, POST).app
    docs = {
        p: app.handle(x.HttpRequest("GET", p)).body
        for p in (*discovery.MANIFEST_PATHS, discovery.OPENAPI_PATH, discovery.LLMS_PATH)
    }
    assert docs["/.well-known/x402"] == docs["/.well-known/x402.json"]
    assert discovery.compare_documents(
        manifests={p: docs[p] for p in discovery.MANIFEST_PATHS},
        openapi_raw=docs[discovery.OPENAPI_PATH],
        llms_raw=docs[discovery.LLMS_PATH],
    ) == discovery.Parity((), ())


def test_request_body_limits() -> None:
    shop = make_shop(POST)
    app = x.SellerApp(discovery.Service("s", "1", shop.gate.origin, "d"), shop.gate, (POST,), max_body_bytes=10)
    seen: list[str] = []

    def ask(**environ: object) -> bytes:
        base = {"REQUEST_METHOD": "POST", "PATH_INFO": "/ask", "wsgi.input": io.BytesIO(b"{}")}
        return b"".join(app({**base, **environ}, lambda status, _headers: seen.append(status[:3])))

    for length in ("11", "x", "9" * 40, "-1"):
        assert json.loads(ask(CONTENT_LENGTH=length))["charged"] is False
    ask(HTTP_TRANSFER_ENCODING="chunked")
    ask(**{"HTTP_TRANSFER_ENCODING": "chunked", "wsgi.input_terminated": True})
    ask(**{"HTTP_TRANSFER_ENCODING": "chunked", "wsgi.input_terminated": True, "wsgi.input": io.BytesIO(b"x" * 11)})
    assert seen == ["413", "400", "413", "400", "411", "402", "413"]


METER = {
    "resource": "https://seller.example/ask",
    "method": "POST",
    "min_amount_atomic": "10000",
    "max_amount_atomic": "400000",
}
ON_BASE = {
    "scheme": "exact",
    "network": "eip155:8453",
    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "amount": "50000",
    "payTo": "0x" + "cd" * 20,
}
OTHER_TOKEN = {**ON_BASE, "asset": "0x" + "ab" * 20}


def compared(
    info: object, *, accepts: tuple[object, ...] = (ON_BASE,), meter: object = None, listed: bool = True
) -> discovery.Parity | str:
    """The result for one door, `GET /data`, or for one metered door, `POST /ask`."""
    door = {"resource": "https://seller.example/data", "method": "GET", "accepts": list(accepts)}
    manifest: dict[str, object] = {"x402Version": 2, "resources": [door] if meter is None else []}
    if meter is not None and listed:
        manifest["metered"] = [meter]
    method, path = ("get", "/data") if meter is None else ("post", "/ask")
    openapi = {"paths": {path: {method: {"x-payment-info": info, "responses": {"402": {}}}}}}
    try:
        return discovery.compare_documents(
            manifests={"/.well-known/x402": json.dumps(manifest).encode()},
            openapi_raw=json.dumps(openapi).encode(),
            llms_raw=path.encode(),
        )
    except x.MalformedInputError as exc:
        return exc.code


GOOD = discovery.Parity((), ())


@pytest.mark.parametrize(
    ("info", "high"),
    [
        ({"x402": {"amount_atomic": "50000"}}, True),
        ({"x402": {"amount_atomic": 50000}}, True),
        ({"x402": {"amount_atomic": "50000", "min_amount_atomic": "3000", "max_amount_atomic": "50000"}}, True),
        ({"x402": {"amount_atomic": "3000", "max_amount_atomic": "50000"}}, True),
        ({"x402": {}, "price": {"currency": "USD", "amount": "0.050000"}}, True),
        ({"price": {"amount": "$0.05"}}, True),
        ({"price": {"amount": 0.05, "min": "0.003", "max": "0.05"}}, True),
        ({"x402": {"amount_atomic": "5000"}}, False),
        ({"x402": {"amount_atomic": "50000", "max_amount_atomic": "60000"}}, False),
        ({"price": {"currency": "USD", "amount": "0.5"}}, False),
        ({"price": {"currency": "USD", "amount": "0.05", "max": "0.06"}}, False),
        ({"x402": {"max_amount_atomic": "50000"}}, True),
        # Every price that is there is compared, and not only the first one.
        ({"x402": {"amount_atomic": "50000"}, "price": {"amount": "0.05"}}, True),
        ({"x402": {"amount_atomic": "50000"}, "price": {"amount": "0.5"}}, False),
        ({"x402": {"amount_atomic": "5000"}, "price": {"amount": "0.05"}}, False),
        ({"accepts": [ON_BASE], "price": {"amount": "0.05"}}, True),
        ({"accepts": [ON_BASE], "price": {"amount": "0.5"}}, False),
        ({"accepts": [ON_BASE], "x402": {"amount_atomic": "5"}}, False),
    ],
)
def test_the_price_in_openapi_is_compared_with_the_highest_in_the_manifest(info: object, high: bool) -> None:
    assert compared(info) == (GOOD if high else discovery.Parity(("openapi.json has another price for GET /data",), ()))


UNREADABLE_ATOMIC: list[object] = ["five", "", "0.05", "007", -1, 5.5, True, []]
UNREADABLE_DOLLARS: list[object] = ["free", "", "NaN", "-1", "0.0000001", "1e99", "1e999999", True, [], {}]


@pytest.mark.parametrize(
    "info",
    [
        *({"x402": {"amount_atomic": v}} for v in UNREADABLE_ATOMIC),
        *({"price": {"amount": v}} for v in UNREADABLE_DOLLARS),
        {"x402": {"amount_atomic": "5", "min_amount_atomic": "6"}},
        {"x402": {"amount_atomic": "50000", "max_amount_atomic": "3000"}},
        {"price": {"min": "0.05", "max": "0.01"}},
    ],
)
def test_a_price_in_openapi_that_cannot_be_read_is_a_finding(info: object) -> None:
    wanted = "openapi.json has a price that cannot be read for GET /data"
    assert compared(info) == discovery.Parity((wanted,), ())


@pytest.mark.parametrize(
    "info", [{}, "x", None, {"x402": {}}, {"price": {"currency": "EUR", "amount": "9"}}, {"price": {}}]
)
def test_a_door_without_a_known_price_is_named(info: object) -> None:
    assert compared(info) == discovery.Parity((), ("GET /data",))


def test_prices_of_other_tokens_and_of_several_networks() -> None:
    dollars, atomic = {"price": {"amount": "9"}}, {"x402": {"amount_atomic": "50000"}}
    assert compared(dollars, accepts=(OTHER_TOKEN,)) == discovery.Parity((), ("GET /data",)), "its value is not known"
    assert compared(atomic, accepts=(OTHER_TOKEN,)) == GOOD
    assert compared({"x402": {"amount_atomic": "9"}}, accepts=(OTHER_TOKEN,)) != GOOD
    cheaper = {
        **ON_BASE,
        "network": "eip155:137",
        "asset": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
        "amount": "500",
    }
    assert compared(atomic, accepts=(ON_BASE, cheaper)) != GOOD, "one network is cheaper than openapi.json says"
    assert compared({"accepts": [ON_BASE]}) == GOOD
    assert compared({"accepts": [{**ON_BASE, "amount": "1"}]}) != GOOD


ON_POLYGON = {**ON_BASE, "network": "eip155:137", "asset": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"}


@pytest.mark.parametrize(
    ("info", "good"),
    [
        ({"x402": {"amount_atomic": "60000", "min_amount_atomic": "50000"}}, True),
        ({"x402": {"amount_atomic": "60000", "min_amount_atomic": "3000"}}, True),
        ({"x402": {"max_amount_atomic": "60000"}}, True),
        ({"x402": {"asset": "USDC", "max_amount_atomic": "60000"}}, True),
        ({"price": {"min": "0.05", "max": "0.06"}}, True),
        ({"x402": {"asset": ON_BASE["asset"], "amount_atomic": "50000"}}, True),
        ({"x402": {"amount_atomic": "60000"}}, False),
        ({"x402": {"amount_atomic": "50000"}}, False),
        ({"x402": {"amount_atomic": "60000", "min_amount_atomic": "55000"}}, False),
        ({"price": {"amount": "0.06"}}, False),
    ],
)
def test_a_door_can_have_another_price_on_each_network(info: object, good: bool) -> None:
    result = compared(info, accepts=(ON_BASE, {**ON_POLYGON, "amount": "60000"}))
    assert (result == GOOD) is good


@pytest.mark.parametrize(
    ("x402", "good"),
    [
        ({"asset": OTHER_TOKEN["asset"], "amount_atomic": "45000"}, True),
        ({"asset": "EURC", "amount_atomic": "45000"}, True),
        ({"asset": "USDC", "amount_atomic": "50000"}, True),
        ({"amount_atomic": "45000"}, True),
        ({"asset": OTHER_TOKEN["asset"], "amount_atomic": "50000"}, False),
        ({"asset": "USDC", "amount_atomic": "45000"}, False),
        ({"amount_atomic": "9"}, False),
    ],
)
def test_the_price_of_a_door_with_two_tokens_is_compared_with_the_token_it_names(x402: object, good: bool) -> None:
    result = compared({"x402": x402}, accepts=(ON_BASE, {**OTHER_TOKEN, "amount": "45000"}))
    assert (result == GOOD) is good


def test_the_work_grows_with_the_number_of_doors_and_not_with_its_square(monkeypatch: pytest.MonkeyPatch) -> None:
    """The list of all doors is put together a few times, and not once for each door."""
    count, made, whole = 50, [], vars(discovery.Listed)["all"].fget

    def counted(listed: discovery.Listed) -> object:
        made.append(1)
        return whole(listed)

    monkeypatch.setattr(discovery.Listed, "all", property(counted))
    doors = [{"resource": f"https://a/{n}", "accepts": [ON_BASE]} for n in range(count)]
    paths = {f"/{n}": {"get": {"x-payment-info": {"accepts": [ON_BASE]}}} for n in range(count)}
    found = discovery.compare_documents(
        manifests={"/.well-known/x402": json.dumps({"x402Version": 2, "resources": doors}).encode()},
        openapi_raw=json.dumps({"paths": paths}).encode(),
        llms_raw="\n".join(paths).encode(),
    )
    assert found == GOOD and len(made) < 10


def test_a_metered_door_is_compared_by_its_range() -> None:
    in_atomic = {"x402": {"amount_atomic": "20000", "min_amount_atomic": "10000", "max_amount_atomic": "400000"}}
    dollars = {"price": {"currency": "USD", "amount": "0.02", "min": "0.01", "max": "0.40"}}
    assert compared(dollars, meter=METER) == discovery.Parity((), ("POST /ask",)), "nobody says which token it is"
    in_dollars = {**dollars, "x402": {"asset": "USDC"}}
    for info in (in_atomic, in_dollars):
        assert compared(info, meter=METER) == GOOD
        for change in ({"max_amount_atomic": "20000"}, {"min_amount_atomic": "1"}):
            assert compared(info, meter={**METER, **change}) == discovery.Parity(
                ("openapi.json has another price range for POST /ask",), ()
            )
    assert compared({}, meter=METER) == discovery.Parity((), ("POST /ask",))
    hidden = compared(in_atomic, meter=METER, listed=False)
    assert isinstance(hidden, discovery.Parity) and len(hidden.problems) == 2
    for bad in (
        "x",
        {**METER, "max_amount_atomic": None},
        {**METER, "max_amount_atomic": "9"},
        {**METER, "min_amount_atomic": "0", "max_amount_atomic": "0"},
        {**METER, "min_amount_atomic": 10000},
        {**METER, "method": 5},
        {**METER, "resource": "/ask"},
    ):
        assert compared(in_atomic, meter=bad) == "bad_manifest"


def test_a_door_is_listed_once() -> None:
    door = {"resource": METER["resource"], "method": "post", "accepts": [ON_BASE]}
    for resources, metered in (([door, door], []), ([door], [METER]), ([], [METER, METER])):
        raw = json.dumps({"x402Version": 2, "resources": resources, "metered": metered}).encode()
        with pytest.raises(x.MalformedInputError):
            discovery.read_manifest(raw)
    for wrong in (b"{}", b'"x"', b"null"):
        with pytest.raises(x.MalformedInputError):
            discovery.read_manifest(b'{"x402Version":2,"resources":[],"metered":' + wrong + b"}")


@pytest.mark.parametrize(("highest", "code"), [("400000", 0), ("10000", 0), ("9999", 1)])
def test_a_metered_door_is_only_asked_when_named(capsys: pytest.CaptureFixture[str], highest: str, code: int) -> None:
    meter = {**METER, "min_amount_atomic": "1", "max_amount_atomic": highest}

    def with_meter(request: x.HttpRequest, response: x.HttpResponse) -> x.HttpResponse:
        """`/ask` is metered: an empty request is free, and only `?paid` asks for money."""
        doc = json.loads(response.body) if request.path.endswith((".json", "/x402")) else {}
        if request.path in discovery.MANIFEST_PATHS:
            doc["resources"] = [r for r in doc["resources"] if not r["resource"].endswith("/ask")]
            doc["metered"] = [meter]
        elif request.path == discovery.OPENAPI_PATH:
            doc["paths"]["/ask"]["post"]["x-payment-info"] = {
                "x402": {"min_amount_atomic": "1", "max_amount_atomic": highest}
            }
        else:
            return response
        return x.HttpResponse(200, response.headers, json.dumps(doc).encode())

    with serve(changed(make_shop(GET, POST).app, with_meter)) as base:
        assert run(base, "--json") == 0
        checks = json.loads(capsys.readouterr().out)["checks"]
        assert not any("/ask" in c["name"] for c in checks)
        assert checks[1]["detail"] == "the documents agree; metered, so not asked for a 402: POST /ask"
        assert run(base, "--endpoint", "/ask") == code
        out = capsys.readouterr().out
        assert ("more than the highest price" in out) is (code == 1) and "not asked" not in out


def test_a_seller_with_metered_doors_only_passes(capsys: pytest.CaptureFixture[str]) -> None:
    def only_metered(request: x.HttpRequest, response: x.HttpResponse) -> x.HttpResponse:
        if request.path in discovery.MANIFEST_PATHS:
            return x.HttpResponse(200, {}, json.dumps({"x402Version": 2, "resources": [], "metered": [METER]}).encode())
        return response

    with serve(changed(make_shop(POST).app, only_metered)) as base:
        assert run(base) == 0
    assert "not asked for a 402: POST /ask" in capsys.readouterr().out
