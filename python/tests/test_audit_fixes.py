"""One test or more for each finding of the audit of 2026-12-27. The payment service only pretends."""

from __future__ import annotations

import base64
import json
import re
import secrets
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime
from http.client import HTTPConnection, HTTPMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from helpers import NOW, TERMS, PretendMoney, Shop, make_door, make_shop, payment_header, serve

import x402_proof_plugin as x
from x402_proof_plugin import cli
from x402_proof_plugin.netguard import FetchLimits
from x402_proof_plugin.terms import KNOWN_TOKENS

ROOT = Path(__file__).resolve().parents[2]
TX = "0x" + "11" * 32
PAYER = "0x" + "ee" * 20
WALLET = "0x" + "Cd" * 20
BASE, BASE_TEST = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", "0x036CbD53842c5426634e7929541eC2318f3dCF7e"


def ask(shop: Shop, header: str | None = None) -> x.HttpResponse:
    paid = {"PAYMENT-SIGNATURE": header or payment_header()}
    return shop.app.handle(x.HttpRequest("GET", "/weather", paid))


def confirmation(answer: x.HttpResponse) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(base64.b64decode(answer.headers["PAYMENT-RESPONSE"], validate=True))
    return found


# proof-2: the standard confirmation


def test_a_paid_answer_carries_the_standard_confirmation() -> None:
    answer = ask(make_shop())
    want = {"success": True, "transaction": TX, "network": TERMS.network, "payer": PAYER}
    assert answer.status == 200 and confirmation(answer) == want
    assert "X-x402-Proof" in answer.headers


def test_only_a_settled_answer_carries_it() -> None:
    empty = make_shop(make_door(lambda _r: x.SellerResponse(200, b'{"results":[]}')))
    answers = [ask(empty), make_shop().app.handle(x.HttpRequest("GET", "/weather"))]
    for state in (x.Settlement.UNKNOWN, x.Settlement.REFUSED):
        answers.append(ask(make_shop(money=PretendMoney(result=x.SettleResult(state)))))
    assert [a.status for a in answers] == [200, 402, 502, 402]
    assert not any("PAYMENT-RESPONSE" in a.headers for a in answers)


@pytest.mark.parametrize("payer", ["\r\nX-Evil: 1", "0x12", 7, None, "0x" + "00" * 20])
def test_a_payer_that_is_no_wallet_is_left_out(payer: object) -> None:
    answer = ask(make_shop(), payment_header(signed={"from": payer}))
    assert answer.status == 200 and confirmation(answer) == {
        "success": True,
        "transaction": TX,
        "network": TERMS.network,
    }


def test_a_transaction_that_cannot_be_named_is_reported_and_the_answer_is_delivered() -> None:
    seen: list[str] = []
    money = PretendMoney(result=x.SettleResult(x.Settlement.SETTLED, "a\nb"))
    answer = ask(make_shop(money=money, on_error=lambda _w, e: seen.append(str(e))))
    assert answer.status == 200 and "celsius" in answer.body.decode() and "PAYMENT-RESPONSE" not in answer.headers
    assert seen == ["the transaction has to be 1 to 512 printable ASCII characters"]


# proof-3: empty answers

CASES = json.loads((ROOT / "docs" / "examples" / "quality-cases.json").read_bytes())


@pytest.mark.parametrize("case", CASES, ids=lambda c: json.dumps([c["body"], c["result_keys"]]))
def test_what_an_answer_is_worth(case: dict[str, Any]) -> None:
    keys = case["result_keys"]
    policy = x.QualityPolicy(60, result_keys=None if keys is None else tuple(keys))
    found = x.quality_check(
        x.SellerResponse(200, json.dumps(case["body"]).encode(), generated_at=NOW), policy, now=NOW
    ).refund_reason
    assert found == case["reason"]


@pytest.mark.parametrize(
    "body", ['{"rows":[]}', '{"forecasts":[]}', '{"result":[]}', '{"weather":null}', '{"error":"x"}']
)
def test_an_empty_answer_moves_no_money(body: str) -> None:
    shop = make_shop(make_door(lambda _r: x.SellerResponse(200, body.encode())))
    answer = ask(shop)
    assert shop.money.calls == ["verify"] and answer.headers["X-Charged-Usd"] == "0.000000"


@pytest.mark.parametrize(
    ("body", "reports"),
    [
        ('{"status":"ok","data":{"forecast":[1]}}', 1),
        ('{"status":"ok","data":{"forecasts":[]}}', 0),
        ('{"status":"ok","data":{"forecasts":[1]}}', 0),
        ("{}", 0),
        ("", 0),
        ("[null]", 0),
        ('{"error":"x"}', 0),
    ],
)
def test_a_seller_hears_of_a_name_that_no_field_has(body: str, reports: int) -> None:
    seen: list[str] = []
    door = replace(
        make_door(lambda _r: x.SellerResponse(200, body.encode(), generated_at=NOW)),
        quality=x.QualityPolicy(60, result_keys=("forecasts",)),
    )
    shop = make_shop(door, on_error=lambda w, e: seen.append(f"{w}: {e}"))
    answer = ask(shop)
    sold = body.endswith("[1]}}") and not reports
    assert (answer.status, shop.money.calls) == (200, ["verify", "settle"] if sold else ["verify"])
    want = "answer of /weather; the buyer is not charged: the answer has none of the fields in result_keys, "
    assert seen == [want + "so it counts as empty"] * reports


@pytest.mark.parametrize("status", [204, 404])
def test_no_report_when_the_status_says_that_there_is_nothing(status: int) -> None:
    seen: list[str] = []
    door = replace(
        make_door(lambda _r: x.SellerResponse(status, b'{"message":"no such city"}')),
        quality=x.QualityPolicy(60, result_keys=("forecasts",)),
    )
    assert ask(make_shop(door, on_error=lambda w, _e: seen.append(w))).status == 200 and seen == []


# proof-4: name and version of the token


@pytest.mark.parametrize(("network", "asset", "name"), [("8453", BASE, "USD Coin"), ("84532", BASE_TEST, "USDC")])
def test_the_name_of_usdc_goes_by_its_network(network: str, asset: str, name: str) -> None:
    for spelled in (asset, asset.lower()):
        terms = x.PaymentTerms(f"eip155:{network}", spelled, "10000", WALLET)
        assert terms.as_json()["extra"] == {"name": name, "version": "2"}
    named = x.PaymentTerms(f"eip155:{network}", asset, "1", WALLET, asset_name="Other", asset_version="9")
    assert named.as_json()["extra"] == {"name": "Other", "version": "9"}


@pytest.mark.parametrize("more", [{}, {"asset_name": "Token"}, {"asset_version": "1"}])
def test_any_other_token_needs_both(more: dict[str, str]) -> None:
    for network, asset in (("eip155:8453", BASE_TEST), ("eip155:84532", BASE), ("solana:abc", "Token1")):
        with pytest.raises(x.MalformedInputError, match="asset_name and asset_version are needed"):
            x.PaymentTerms(network, asset, "10000", WALLET, **more)  # type: ignore[arg-type]
        assert x.PaymentTerms(network, asset, "10000", WALLET, asset_name="Token", asset_version="1")


def test_a_copy_for_another_network_gets_the_name_of_that_network() -> None:
    trial = x.PaymentTerms("eip155:84532", BASE_TEST, "10000", WALLET)
    live = replace(trial, network="eip155:8453", asset=BASE)
    assert live.as_json()["extra"] == {"name": "USD Coin", "version": "2"}
    assert replace(live, network="eip155:84532", asset=BASE_TEST) == trial
    with pytest.raises(x.MalformedInputError, match="asset_name and asset_version are needed"):
        replace(live, asset="0x" + "12" * 20)


@pytest.mark.parametrize("bad", ["Ü", "a\nb", "x" * 600])
def test_a_name_that_cannot_be_sent_is_refused(bad: str) -> None:
    with pytest.raises(x.MalformedInputError, match="in printable ASCII"):
        x.PaymentTerms("eip155:8453", BASE, "10000", WALLET, asset_name=bad)
    assert x.PaymentTerms("eip155:8453", BASE, "10000", WALLET, asset_name="", asset_version="")


def test_both_languages_know_the_same_tokens() -> None:
    source = (ROOT / "node" / "src" / "terms.ts").read_text(encoding="utf-8")
    rows = re.findall(r'^  "(\S+) (0x\S+)": \["(.+)", "(.+)"\],', source, re.MULTILINE)
    assert {(n, a): (name, version) for n, a, name, version in rows} == KNOWN_TOKENS and len(rows) == 13


# proof-5: what verify returns


@pytest.mark.parametrize("said", [{"isValid": True}, "true", 1, None, {"isValid": False}])
def test_a_verify_that_returns_something_else_is_reported_and_free(said: Any) -> None:
    seen: list[str] = []
    money, header = PretendMoney(accepts=said), payment_header()
    shop = make_shop(money=money, on_error=lambda _w, e: seen.append(str(e)))
    answer = ask(shop, header)
    assert (answer.status, json.loads(answer.body)["charged"], money.calls) == (503, False, ["verify"])
    assert seen == [f"verify has to return True or False, and not {type(said).__name__}"]
    money.accepts = True
    assert ask(shop, header).status == 200  # the payment was not used up


def test_a_payment_that_is_really_refused_still_gives_402() -> None:
    seen: list[str] = []
    answer = ask(make_shop(money=PretendMoney(accepts=False), on_error=lambda w, _e: seen.append(w)))
    assert answer.status == 402 and seen == []


# proof-7: wallets and tokens that nobody can pay

ZERO = "0x" + "00" * 20


@pytest.mark.parametrize(
    "bad", ["<your wallet>", "", ZERO, "0x12", "ab" * 20, WALLET + "0", "0x" + "zz" * 20, WALLET + "\n"]
)
def test_a_placeholder_is_refused_at_the_start(bad: str) -> None:
    for asset, wallet in ((bad, WALLET), (BASE, bad)):
        with pytest.raises(x.MalformedInputError, match="addresses of a token contract and of your wallet"):
            x.PaymentTerms("eip155:8453", asset, "10000", wallet, asset_name="USD Coin", asset_version="2")


@pytest.mark.parametrize("bad", ["<your wallet>", ZERO, None])
@pytest.mark.parametrize("field", ["asset", "pay_to"])
def test_the_checker_finds_them_too(field: str, bad: str | None) -> None:
    """A seller, made with another program, that says the same wrong thing everywhere."""
    terms = replace(TERMS)
    if bad is not None:
        object.__setattr__(terms, field, bad)
    shop = make_shop(replace(make_door(), terms=(terms,)))
    with serve(shop.app) as url:
        checks = cli.run_checks(url, ["/weather"], FetchLimits(allow_local=True))
    failed = {c.name: c.detail for c in checks if not c.passed and c.name.startswith("402 /")}
    reason = "bad_402: nobody can pay an option: its token or wallet is no address, or the zero address"
    assert failed == ({} if bad is None else {"402 /weather": reason})


# proof-9 in Python as it always was; the same cases run in Node


def test_letters_stay_and_control_characters_go() -> None:
    door = x.Door(
        "GET",
        "/weather",
        "x",
        (TERMS,),
        lambda _r: x.SellerResponse(200, b"1"),
        x.QualityPolicy(60),
        lambda _r: "Zürich 東京\r\n",
    )
    detail = json.loads(ask(make_shop(door)).body)["detail"]
    assert detail.startswith("Zürich 東京") and "\r" not in detail and "\n" not in detail


# proof-1 and proof-6: the example in the readme


class Service:
    """A payment service with /verify and /settle that gives the answers it is told to give."""

    def __init__(self) -> None:
        self.verify: tuple[int, object] = (200, {"isValid": True, "payer": PAYER})
        self.settle: tuple[int, object] = (200, {"success": True, "transaction": TX, "network": "eip155:84532"})
        self.asked: list[tuple[str, dict[str, Any], str]] = []


@contextmanager
def payment_service() -> Iterator[tuple[str, Service]]:
    service = Service()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            what = self.path.rpartition("/")[2]
            question = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            service.asked.append((what, question, str(self.headers["User-Agent"])))
            status, answer = service.verify if what == "verify" else service.settle
            raw = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:
            return None

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/facilitator", service
        finally:
            server.shutdown()
            thread.join(5)


def readme_block(language: str, starts: str) -> str:
    text = (ROOT / "python" / "README.md").read_text(encoding="utf-8")
    blocks: list[str] = re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)
    return next(b for b in blocks if b.startswith(starts))


@pytest.fixture
def readme_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[str, Service, list[str]]]:
    """The seller of the readme, with the key that the readme makes. Only the wallet and the service are changed."""
    monkeypatch.chdir(tmp_path)
    exec(readme_block("sh", "python -c '").removeprefix("python -c '").rstrip().removesuffix("'"), {})  # noqa: S102
    assert (tmp_path / "signing.pem").stat().st_mode & 0o777 == 0o600
    reports: list[str] = []
    monkeypatch.setattr(
        "x402_proof_plugin.seller.log.error", lambda _f, where, error: reports.append(f"{where}: {error}")
    )
    with payment_service() as (url, service):
        code = readme_block("python", '"""seller.py')
        for old, new in (("<your wallet>", WALLET), ("https://x402.org/facilitator", url)):
            assert code.count(old) == 1
            code = code.replace(old, new)
        space: dict[str, Any] = {"__name__": "seller"}
        exec(compile(code, "seller.py", "exec"), space)  # noqa: S102
        with serve(space["app"]) as seller:
            yield seller, service, reports


def get(seller: str, path: str, header: str | None = None) -> tuple[int, HTTPMessage, bytes]:
    connection = HTTPConnection(seller.removeprefix("http://"), timeout=20)
    try:
        connection.request("GET", path, headers={"PAYMENT-SIGNATURE": header} if header else {})
        answer = connection.getresponse()
        return answer.status, answer.headers, answer.read()
    finally:
        connection.close()


def buy(seller: str) -> tuple[int, HTTPMessage, bytes, str]:
    """Status, headers and body of the paid call, and the payment header that was sent."""
    unpaid, headers, _body = get(seller, "/weather")
    assert unpaid == 402
    offer = json.loads(base64.b64decode(headers["PAYMENT-REQUIRED"]))["accepts"][0]
    signed = {"from": PAYER, "to": offer["payTo"], "value": offer["amount"], "validAfter": "0"}
    signed |= {"validBefore": str(int(time.time()) + 60), "nonce": "0x" + secrets.token_hex(32)}
    doc = {"x402Version": 2, "accepted": offer, "payload": {"signature": "0x00", "authorization": signed}}
    header = base64.b64encode(json.dumps(doc).encode()).decode()
    return *get(seller, "/weather", header), header


def test_the_readme_seller_sells(readme_app: tuple[str, Service, list[str]]) -> None:
    seller, service, reports = readme_app
    status, headers, body, header = buy(seller)
    assert (status, body, reports) == (200, b'{"results":[{"celsius":20}]}', [])
    assert json.loads(base64.b64decode(headers["PAYMENT-RESPONSE"]))["transaction"] == TX
    keys = x.PublicKeySet.from_json(get(seller, "/.well-known/jwks.json")[2])
    got = x.verify_receipt(headers["X-x402-Proof"], keys, body=body, now=datetime.now(UTC))
    assert got.amount_atomic == "10000"
    sent = json.loads(base64.b64decode(header))
    assert [what for what, _q, _a in service.asked] == ["verify", "settle"]
    for _what, question, agent in service.asked:
        want = {"x402Version": 2, "paymentPayload": sent, "paymentRequirements": sent["accepted"]}
        assert question == want and agent == "x402-seller"
    assert sent["accepted"]["extra"] == {"name": "USDC", "version": "2"}


FAILED = {"success": False, "transaction": "", "network": "eip155:84532"}


@pytest.mark.parametrize(
    ("said", "status", "again"),
    [
        ((200, {**FAILED, "errorReason": "insufficient_funds"}), 402, 200),
        ((200, {**FAILED, "errorReason": "transaction_failed"}), 502, 409),
        ((200, {**FAILED, "errorReason": "invalid_exact_evm_nonce_already_used"}), 502, 409),
        ((200, {**FAILED, "errorReason": "insufficient_funds", "transaction": TX}), 502, 409),
        ((200, {**FAILED}), 502, 409),
        ((200, {"success": True, "transaction": ""}), 502, 409),
        ((200, {"success": "true", "transaction": TX}), 502, 409),
        ((200, b"not json"), 502, 409),
        ((500, {**FAILED, "errorReason": "insufficient_funds"}), 502, 409),
    ],
)
def test_what_the_readme_seller_makes_of_a_settlement(
    readme_app: tuple[str, Service, list[str]], said: tuple[int, object], status: int, again: int
) -> None:
    seller, service, reports = readme_app
    good, service.settle = service.settle, said
    got, _headers, body, header = buy(seller)
    assert got == status and b"results" not in body
    assert len(reports) == (status == 502), "whoever may have been paid without delivering is told"
    reason = said[1].get("errorReason") if isinstance(said[1], dict) and said[0] == 200 else None
    assert status != 502 or reason is None or reason in reports[0]
    service.settle = good
    assert get(seller, "/weather", header)[0] == again


@pytest.mark.parametrize(
    ("said", "status"),
    [((200, {"isValid": False, "invalidReason": "x"}), 402), ((200, {}), 503), ((401, {"error": "key"}), 503)],
)
def test_what_the_readme_seller_makes_of_a_check(
    readme_app: tuple[str, Service, list[str]], said: tuple[int, object], status: int
) -> None:
    seller, service, reports = readme_app
    service.verify = said
    assert buy(seller)[0] == status and [w for w, _q, _a in service.asked] == ["verify"]
    assert len(reports) == (status == 503)


@pytest.mark.parametrize("said", ["settled", ("settled", TX), {"success": True, "transaction": TX}, None])
def test_another_form_of_settle_is_reported_with_the_right_one(said: Any) -> None:
    seen: list[str] = []
    answer = ask(make_shop(money=PretendMoney(result=said), on_error=lambda _w, e: seen.append(str(e))))
    assert answer.status == 502 and "SettleResult(Settlement.SETTLED, transaction)" in seen[0]
