"""`x402-proof --check <base_url> [--endpoint <path>]`: checks a seller from outside, without paying.

Without `--endpoint` it asks every door of the seller's manifest, up to 25.

Exit codes: 0 every check passed, 1 a check failed, 2 wrong arguments, 3 the seller could not be reached.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from functools import partial

from . import discovery, strict_json
from .errors import FetchFailedError, X402ProofError
from .headers import sanitize_for_log
from .jws import PublicKeySet
from .netguard import Fetched, FetchLimits, check_target, fetch
from .patterns import can_be_paid, is_whole

MAX_DOORS = 25
EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_UNREACHABLE = 0, 1, 2, 3


@dataclass(frozen=True, slots=True)
class Check:
    """One line of the result."""

    name: str
    passed: bool
    detail: str


def _challenge_problem(
    answer: Fetched, listed: frozenset[discovery.Option] | None, metered: discovery.Range | None
) -> str | None:
    """What is wrong with an unpaid answer, or None."""
    if answer.status != 402:
        return f"answered {answer.status}, not 402"
    header = answer.headers.get("payment-required")
    if header is None:
        return "402 without a PAYMENT-REQUIRED header"
    try:
        doc = strict_json.loads_object(base64.b64decode(header, validate=True))
    except (binascii.Error, ValueError, X402ProofError):
        return "PAYMENT-REQUIRED is not base64 of a JSON object"
    accepts = doc.get("accepts")
    if doc.get("x402Version") != 2 or not isinstance(accepts, list) or not accepts:
        return "PAYMENT-REQUIRED has no x402 version 2 terms"
    asked = discovery.read_options(accepts)
    for entry in accepts:
        if not isinstance(entry.get("scheme"), str) or not is_whole(entry.get("maxTimeoutSeconds"), low=1):
            return "a payment option has no scheme or no maxTimeoutSeconds"
        if not can_be_paid(entry["network"], entry["asset"], entry["payTo"]):
            return "nobody can pay an option: its token or wallet is no address, or the zero address"
    if listed is not None and discovery.higher_than_listed(asked, listed):
        return "the 402 asks for another network, token or wallet than the manifest, or for more money"
    if metered is not None and max(int(amount) for _n, _a, amount, _w in asked) > metered[1]:
        return "the 402 asks for more than the highest price in the manifest"
    if "no-store" not in answer.headers.get("cache-control", "").lower():
        return "402 may be cached: Cache-Control has no no-store"
    return None


def _guarded(name: str, run: Callable[[], str]) -> Check:
    try:
        return Check(name, True, run())
    except FetchFailedError:
        raise
    except X402ProofError as exc:
        return Check(name, False, f"{exc.code}: {exc}")


def run_checks(base_url: str, endpoints: Sequence[str], limits: FetchLimits) -> list[Check]:
    """Run every check. Raises FetchFailedError when the seller does not answer at all."""
    base = base_url.rstrip("/")

    def get(path: str) -> Fetched:
        return fetch(base + path, limits=limits)

    def need(path: str) -> bytes:
        answer = get(path)
        if answer.status != 200:
            raise X402ProofError(f"{path} answered {answer.status}", code="not_200")
        return answer.body

    def jwks() -> str:
        keys = PublicKeySet.from_json(need(discovery.JWKS_PATH))
        return f"{len(keys.keys)} Ed25519 key(s), no private material"

    def parity() -> str:
        optional = {p: get(p) for p in (discovery.OPENAPI_PATH, discovery.LLMS_PATH)}
        manifests = {p: need(p) for p in discovery.MANIFEST_PATHS}
        found = discovery.compare_documents(
            manifests=manifests,
            openapi_raw=optional[discovery.OPENAPI_PATH].body
            if optional[discovery.OPENAPI_PATH].status == 200
            else None,
            llms_raw=optional[discovery.LLMS_PATH].body if optional[discovery.LLMS_PATH].status == 200 else None,
        )
        if found.problems:
            raise X402ProofError("; ".join(found.problems[:5]), code="documents_differ")
        metered = discovery.read_manifest(manifests[discovery.MANIFEST_PATHS[0]]).metered
        notes = {
            "not published": [p for p, a in optional.items() if a.status != 200],
            "no price to compare in openapi.json": found.unpriced,
            "metered, so not asked for a 402": [" ".join(key) for key in metered if key[1] not in endpoints],
        }
        return "; ".join(
            ["the documents agree", *(f"{what}: {', '.join(which)}" for what, which in notes.items() if which)]
        )

    check_target(base, limits)  # an address that may not be asked is wrong use, and not a bad seller
    checks = [_guarded("jwks", jwks), _guarded("discovery parity", parity)]
    try:
        listed = discovery.read_manifest(need(discovery.MANIFEST_PATHS[0]))
    except FetchFailedError:
        raise
    except X402ProofError:
        listed = discovery.Listed({}, {})  # the parity check has already said why
    # A metered door has free calls, and its price needs more than an empty request. So it is only asked when named.
    targets = [(None, path) for path in endpoints] or list(listed.doors)[:MAX_DOORS]
    if not targets and not listed.metered:
        checks.append(Check("402", False, "no door to ask: name one with --endpoint"))
    for method, path in targets:
        checks.append(_guarded(f"402 {path}", partial(_door, base + path, path, method, listed, limits)))
        checks.append(_guarded(f"402 before 400 {path}", partial(_hygiene, base + path, limits)))
    if not endpoints and len(listed.doors) > MAX_DOORS:
        checks.append(Check("402", False, f"only {MAX_DOORS} of {len(listed.doors)} doors were asked"))
    return checks


def _door(
    url: str,
    path: str,
    method: str | None,
    listed: discovery.Listed,
    limits: FetchLimits,
) -> str:
    used = method or "GET"
    answer = _ask(url, used, limits)
    if answer.status == 405 and method is None:
        used = "POST"
        answer = _ask(url, used, limits)
    key = (used, path)
    problem = _challenge_problem(answer, listed.doors.get(key), listed.metered.get(key))
    if problem is not None:
        raise X402ProofError(problem, code="bad_402")
    return "complete payment terms, not cacheable" + ("" if key in listed.all else ", but not in the manifest")


def _ask(url: str, method: str, limits: FetchLimits) -> Fetched:
    if method == "GET":
        return fetch(url, limits=limits)
    return fetch(url, method=method, body=b"{}", headers={"Content-Type": "application/json"}, limits=limits)


def _hygiene(url: str, limits: FetchLimits) -> str:
    """An unpaid request that is also broken has to get 402 and not 400."""
    json_type = {"Content-Type": "application/json"}
    answer = fetch(url, method="POST", body=b'{"broken":', headers=json_type, limits=limits)
    if answer.status == 405:
        answer = fetch(url + "?max_age_seconds=not-a-number", limits=limits)
    if answer.status != 402:
        raise X402ProofError(f"a broken unpaid request got {answer.status}", code="not_402")
    return "a broken unpaid request got 402"


def build_parser() -> argparse.ArgumentParser:
    """The command line."""
    parser = argparse.ArgumentParser(prog="x402-proof", description="Check an x402 seller without paying.")
    parser.add_argument("--check", metavar="BASE_URL", required=True, help="public address of the seller")
    parser.add_argument(
        "--endpoint", action="append", default=[], metavar="PATH", help="a paid path; repeatable; default: all"
    )
    parser.add_argument("--json", action="store_true", help="print one JSON object")
    parser.add_argument("--allow-local", action="store_true", help="allow http and private addresses (own tests)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return the exit code."""
    args = build_parser().parse_args(argv)
    if any(not e.startswith("/") for e in args.endpoint):
        sys.stderr.write("--endpoint must start with /\n")
        return EXIT_USAGE
    try:
        checks = run_checks(args.check, args.endpoint, FetchLimits(allow_local=args.allow_local))
    except FetchFailedError as exc:
        sys.stderr.write(f"seller not reachable: {exc.code}: {exc}\n")
        return EXIT_UNREACHABLE
    except X402ProofError as exc:
        sys.stderr.write(f"cannot check this address: {exc.code}\n")
        return EXIT_USAGE
    passed = all(c.passed for c in checks)
    if args.json:
        sys.stdout.write(json.dumps({"passed": passed, "checks": [asdict(c) for c in checks]}) + "\n")
    else:
        for c in checks:
            sys.stdout.write(
                f"{'PASS' if c.passed else 'FAIL'}  {sanitize_for_log(c.name)}: {sanitize_for_log(c.detail)}\n"
            )
    return EXIT_OK if passed else EXIT_FAILED


if __name__ == "__main__":
    sys.exit(main())
