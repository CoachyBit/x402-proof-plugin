"""The paid door: 402 first, then the request check, the seller's own work, the quality check and only then the money.

Order of one paid call:
  1. no payment, or one whose signed wallet, amount or times do not fit the terms: 402, whatever the body looks like
  2. the nonce is claimed until the payment has expired, so a second copy gets 409 and a late copy gets 402
  3. the payment service verifies the payment
  4. the request itself is checked: 400, nothing charged
  5. the handler runs, and `quality_check` decides whether the answer may be charged
  6. $0 with a signed reason, or settlement and then a signed receipt
"""

from __future__ import annotations

import base64
import logging
import math
import secrets
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Protocol

from . import headers as h
from . import strict_json
from .errors import MalformedInputError, X402ProofError
from .jws import SigningKey
from .patterns import PATH, TEXT, can_be_paid, is_origin, is_whole, matches
from .quality import (
    QualityPolicy,
    QualityResult,
    RefundReason,
    SellerResponse,
    misses_result_keys,
    quality_check,
    verdict_of,
)
from .receipt import ReceiptInput, issue_receipt
from .terms import (
    MAX_CLOCK_SKEW_SECONDS,
    PaymentPayload,
    PaymentTerms,
    decode_payment,
    match_terms,
    payment_required,
    time_problem,
)

log = logging.getLogger("x402_proof_plugin")


@dataclass(frozen=True, slots=True)
class HttpRequest:
    """A request without any framework. Header names are compared without case."""

    method: str
    path: str
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""
    query: str = ""

    def header(self, name: str) -> str | None:
        """The value of a header, or None."""
        wanted = name.lower()
        return next((v for k, v in self.headers.items() if k.lower() == wanted), None)


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """A response without any framework."""

    status: int
    headers: Mapping[str, str]
    body: bytes


class Settlement(StrEnum):
    """What the payment service says about the money."""

    SETTLED = "settled"
    REFUSED = "refused"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class SettleResult:
    """`payment_ref` is the transaction hash, and is needed when the state is SETTLED."""

    state: Settlement
    payment_ref: str | None = None

    def __post_init__(self) -> None:
        # A plain text like "refused" must not pass for something else. An unknown one raises.
        object.__setattr__(self, "state", Settlement(self.state))


class PaymentBackend(Protocol):
    """The seller's payment service. This package never holds a wallet and never moves money itself."""

    def verify(self, payment: PaymentPayload, terms: PaymentTerms) -> bool:
        """True when the signature is good and the payment would settle now, in full, for exactly these terms.

        Check the signature, the payer's balance, and that the nonce is unused. Wallet, amount and times in `payment`
        were compared with the terms, but only a good signature makes them true. Return True or False. Anything else,
        for example the whole answer of a payment service, counts as a service that failed: 503.
        """
        ...

    def settle(self, payment: PaymentPayload, terms: PaymentTerms) -> SettleResult:
        """Move the money, then return `SettleResult(Settlement.SETTLED, transaction)`.

        Say REFUSED only when it is certain that no money moved, and UNKNOWN for everything else. An error, or something
        that is not a `SettleResult`, counts as UNKNOWN: the buyer then gets no data, although the money may have moved.
        """
        ...


class NonceStore(Protocol):
    """Remembers payments. Use a shared store when more than one process serves the same door."""

    def claim(self, identifier: str, ttl_seconds: float) -> bool:
        """True for the first caller, False for every other. Anything else counts as a store that failed."""
        ...

    def release(self, identifier: str) -> None:
        """Forget a payment that was certainly not used."""
        ...


class MemoryNonceStore:
    """For one process. When it is full it refuses new payments instead of forgetting old ones."""

    def __init__(self, *, max_entries: int = 100_000, clock: Callable[[], float] = time.monotonic) -> None:
        self._max = max_entries
        self._clock = clock
        self._until: dict[str, float] = {}
        self._lock = threading.Lock()

    def claim(self, identifier: str, ttl_seconds: float) -> bool:
        """True for the first caller only."""
        now = self._clock()
        if not math.isfinite(now) or not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise MalformedInputError("a payment is remembered for a time above 0")
        with self._lock:
            if self._until.get(identifier, 0.0) > now:
                return False
            if len(self._until) >= self._max:
                self._until = {k: v for k, v in self._until.items() if v > now}
                if len(self._until) >= self._max:
                    raise X402ProofError("too many payments are remembered", code="nonce_store_full")
            self._until[identifier] = now + ttl_seconds
            return True

    def release(self, identifier: str) -> None:
        """Forget a payment that was certainly not used."""
        with self._lock:
            self._until.pop(identifier, None)


class RetryLimit:
    """How often your code may run for answers that nobody pays for. In memory, so each process counts for itself.

    A payment that was not charged stays good, and the buyer can send it again. Without a limit, one signature could run
    a handler that finds nothing as often as somebody likes. `per_payment` counts the runs of one signed payment,
    `per_wallet` those of one wallet, for `window_seconds` after each.
    """

    def __init__(
        self,
        *,
        per_payment: int = 3,
        per_wallet: int = 50,
        window_seconds: float = 3_600,
        max_entries: int = 100_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not all(is_whole(n, low=1) for n in (per_payment, per_wallet, max_entries)):
            raise MalformedInputError("a retry limit is a whole number above 0")
        if isinstance(window_seconds, bool) or not math.isfinite(window_seconds) or window_seconds <= 0:
            raise MalformedInputError("window_seconds is a number above 0")
        self._limits = (per_payment, per_wallet)
        self._window = window_seconds
        self._max = max_entries
        self._clock = clock
        self._free: dict[str, list[float]] = {}
        self._running: dict[str, int] = {}
        self._lock = threading.Lock()

    def _wait(self, payment: str, wallet: str | None) -> float:
        now, waits = self._clock(), [0.0]
        for key, limit in zip((payment, wallet), self._limits, strict=True):
            if key is None:
                continue
            free = [at for at in self._free.get(key, ()) if at > now - self._window]
            # Many calls at once are fine for a wallet whose answers were all paid. For another one they count too.
            if len(free) + (self._running.get(key, 0) if free else 0) >= limit:
                waits.append(free[max(0, len(free) - limit)] + self._window - now)
        return max(waits)

    def wait(self, payment: str, wallet: str | None) -> float:
        """Seconds until this payment may run again. 0: now."""
        with self._lock:
            return self._wait(payment, wallet)

    def start(self, payment: str, wallet: str | None) -> float:
        """As `wait`. If it is 0, the run has begun, and `finish` has to follow."""
        with self._lock:
            wait = self._wait(payment, wallet)
            if wait <= 0 and wallet is not None:
                self._running[wallet] = self._running.get(wallet, 0) + 1
            return wait

    def finish(self, payment: str, wallet: str | None, *, free: bool) -> None:
        """The run is over. `free`: certainly not charged."""
        now = self._clock()
        with self._lock:
            if wallet is not None:
                self._running[wallet] = self._running.get(wallet, 1) - 1
                if self._running[wallet] <= 0:
                    del self._running[wallet]
            for key in (payment, wallet) if free else ():
                if key is None:
                    continue
                if key not in self._free and len(self._free) >= self._max:
                    self._free = {k: v for k, v in self._free.items() if v[-1] > now - self._window}
                    while len(self._free) >= self._max:
                        del self._free[next(iter(self._free))]  # the oldest
                recent = [at for at in self._free.pop(key, ()) if at > now - self._window]
                self._free[key] = [*recent, now]  # at the end again


@dataclass(frozen=True, slots=True)
class Door:
    """One paid endpoint. `validate` returns what is wrong with a request, or None."""

    method: str
    path: str
    description: str
    terms: tuple[PaymentTerms, ...]
    handler: Callable[[HttpRequest], SellerResponse]
    quality: QualityPolicy
    validate: Callable[[HttpRequest], str | None] = lambda _request: None

    def __post_init__(self) -> None:
        if not self.terms:
            raise MalformedInputError("a paid door needs payment terms")
        if self.method not in ("GET", "POST") or not matches(self.path, PATH):
            raise MalformedInputError("a door is GET or POST, and its path starts with / and has no query")
        if not self.description.isprintable() or not 1 <= len(self.description) <= 512:
            raise MalformedInputError("a description is one line of up to 512 characters")


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _read_problem(found: object) -> str | None:
    """What `validate` returned. Anything but a text or None is a mistake in it, and no word about the request."""
    if found is None or isinstance(found, str):
        return found
    raise MalformedInputError("validate has to return a text or None", code="bad_validate")


def log_problem(where: str, error: Exception) -> None:
    """One line, without the traceback and without what looks like a secret: other services put their keys in errors."""
    log.error("%s: %s", where, h.describe_error(error))


@dataclass(frozen=True, slots=True)
class SellerGate:
    """Serves paid doors. `origin` is the public address, for example https://seller.example.

    `on_error` gets every problem of the handler and of the payment service. By default it is logged as one line. The
    error that it gets is the original one: use `redact` before you write its text anywhere.
    """

    origin: str
    key: SigningKey
    backend: PaymentBackend
    nonces: NonceStore = field(default_factory=MemoryNonceStore)
    retries: RetryLimit = field(default_factory=RetryLimit)
    now: Callable[[], datetime] = _utc_now
    on_error: Callable[[str, Exception], None] = log_problem

    def __post_init__(self) -> None:
        if not is_origin(self.origin):
            raise MalformedInputError(
                "origin is https://name in lower case, without a default port, a path or a slash or dot at the end"
            )

    def _release(self, identifier: str) -> None:
        try:
            self.nonces.release(identifier)
        except Exception as exc:
            self._report("the nonce store failed; the payment stays locked until it expires", exc)

    def _report(self, where: str, error: Exception) -> None:
        try:
            self.on_error(where, error)
        except Exception as exc:
            log_problem(f"on_error failed ({type(exc).__name__}) for {where}", error)

    def handle(self, door: Door, request: HttpRequest) -> HttpResponse:
        """Answer one request to a paid door."""
        started = time.perf_counter()
        if request.path != door.path:  # the receipt would name the path of the door, and the buyer asked for another
            return _error(404, "not_found")
        raw = request.header(h.PAYMENT_HEADER) or request.header("X-PAYMENT")
        if not raw:
            return self._challenge(door, "Payment required")
        try:
            payment = decode_payment(raw)
        except MalformedInputError as exc:
            return self._challenge(door, f"invalid payment: {exc.code}")
        terms = match_terms(payment, door.terms)
        if terms is None:
            return self._challenge(door, "invalid payment: it does not match the terms")
        problem = time_problem(payment, terms, self.now())
        if problem is not None:
            return self._challenge(door, f"invalid payment: {problem}")
        # The claim outlives the authorization. After that the time check above refuses every late copy.
        lifetime = payment.valid_before - self.now().timestamp() + 2 * MAX_CLOCK_SKEW_SECONDS
        try:
            claimed = self.nonces.claim(payment.identifier, lifetime)
            if not isinstance(claimed, bool):  # for example a coroutine, which would be true for every copy
                raise TypeError("claim has to return True or False")
        except Exception as exc:
            self._report("the nonce store failed; nothing was charged", exc)
            return _error(503, "payment_service_unavailable", "nothing was charged; try again")
        if not claimed:
            return _error(409, "payment_already_used", "this payment may have been charged; do not sign a new one")
        charged_or_unclear = running = False
        wallet = _wallet_of(payment)
        try:
            wait = self.retries.wait(payment.identifier, wallet)
            if wait > 0:
                return _too_many(wait)
            verified = self._verify(payment, terms)
            if verified is None:
                return _error(503, "payment_service_unavailable", "nothing was charged; try again")
            if not verified:
                return self._challenge(door, "invalid payment: refused by the payment service")
            try:
                problem = _read_problem(door.validate(request))
            except Exception as exc:
                self._report(f"validate of {door.path} failed; nothing was charged", exc)
                return _error(500, "internal_error", "nothing was charged")
            if problem is not None:
                return _error(400, "invalid_request", h.sanitize_for_log(problem))
            wait = self.retries.start(payment.identifier, wallet)  # only now, when the wallet is known to be the payer
            if wait > 0:
                return _too_many(wait)
            running = True
            precheck_ms = (time.perf_counter() - started) * 1_000
            answer, handler_ms = self._run(door, request)
            found = self._judge(door, answer)
            if found.refund_reason is not None:
                return self._skip(door, payment, terms, found, handler_ms, precheck_ms)
            charged_or_unclear = True
            settle_started = time.perf_counter()
            result = self._settle(payment, terms)
            settlement_ms = (time.perf_counter() - settle_started) * 1_000
            if result.state is Settlement.REFUSED:
                charged_or_unclear = False
                return self._challenge(door, "invalid payment: not settled")
            if (
                result.state is not Settlement.SETTLED
                or not isinstance(result.payment_ref, str)
                or not result.payment_ref
            ):
                return _error(502, "settlement_unknown", "do not pay again; check the nonce on chain first")
            times = h.timing_headers(handler_ms=handler_ms, precheck_ms=precheck_ms, settlement_ms=settlement_ms)
            proof: dict[str, str] = {}
            try:
                proof[h.PAYMENT_RESPONSE_HEADER] = _payment_response(payment, terms, result.payment_ref)
                proof[h.PROOF_HEADER] = self._receipt(
                    door, payment, terms, answer.body, answer.generated_at, result.payment_ref, None
                )
            except Exception as exc:  # the money has moved, so the buyer gets the answer in any case
                self._report(f"no receipt for a settled call to {door.path}; the answer is delivered without one", exc)
            return HttpResponse(
                answer.status,
                {"Content-Type": answer.content_type, "Cache-Control": "no-store", **proof, **times},
                answer.body,
            )
        finally:
            if running:
                self.retries.finish(payment.identifier, wallet, free=not charged_or_unclear)
            if not charged_or_unclear:
                self._release(payment.identifier)

    def _verify(self, payment: PaymentPayload, terms: PaymentTerms) -> bool | None:
        try:
            answer = self.backend.verify(payment, terms)
            if not isinstance(answer, bool):  # for example the whole answer of the service, or a coroutine
                raise TypeError(f"verify has to return True or False, and not {type(answer).__name__}")
            return answer
        except Exception as exc:
            self._report("the payment service did not verify a payment", exc)
            return None

    def _settle(self, payment: PaymentPayload, terms: PaymentTerms) -> SettleResult:
        try:
            result = self.backend.settle(payment, terms)
            if not isinstance(result, SettleResult):
                raise TypeError(
                    "settle has to return a SettleResult, for example SettleResult(Settlement.SETTLED, transaction), "
                    f"and not {type(result).__name__}"
                )
            return result
        except Exception as exc:
            self._report("no usable answer to a settlement; the payment stays locked", exc)
            return SettleResult(Settlement.UNKNOWN)

    def _run(self, door: Door, request: HttpRequest) -> tuple[SellerResponse, float]:
        started = time.perf_counter()
        try:
            answer = door.handler(request)
            if not isinstance(answer, SellerResponse):
                raise TypeError("a handler has to return a SellerResponse")
            # A new one, so that a subclass cannot leave out the checks.
            answer = SellerResponse(
                answer.status,
                answer.body,
                answer.content_type,
                answer.generated_at,
                answer.degraded,
                answer.refund_reason,
            )
            h.safe_header("Content-Type", answer.content_type)
        except Exception as exc:
            self._report(f"handler of {door.path} failed; the buyer is not charged", exc)
            answer = SellerResponse(500, b"")
        return answer, (time.perf_counter() - started) * 1_000

    def crawl_verify_hook(self, door: Door, request: HttpRequest) -> dict[str, object]:
        """For your own probe: runs the handler and the check of a paid call, and gives `verdict` (PASS, FAIL or
        UNKNOWN), `reason` and `quarantine_eligible`. $0: no payment is read, verified or settled, no receipt is signed,
        and the data stays here. `handle` never comes here, so no buyer can. Do not put it behind a public address."""
        if request.path != door.path:
            return {
                "verdict": "UNKNOWN",
                "reason": "wrong_path: not the path of this door",
                "quarantine_eligible": False,
            }
        try:
            problem = _read_problem(door.validate(request))
        except Exception as exc:
            self._report(f"validate of {door.path} failed in a probe", exc)
            return {
                "verdict": "FAIL",
                "reason": "validate_failed: the door cannot check a request",
                # A wrong kind of answer is a slip in the seller's code. Nobody pays for it, so it counts for nothing.
                "quarantine_eligible": not (isinstance(exc, MalformedInputError) and exc.code == "bad_validate"),
            }
        if problem is not None:
            return {
                "verdict": "UNKNOWN",
                "reason": "invalid_request: the door refuses this probe",
                "quarantine_eligible": False,
            }
        return verdict_of(self._judge(door, self._run(door, request)[0]))

    crawlVerifyHook = crawl_verify_hook  # the name in the Node package

    def _judge(self, door: Door, answer: SellerResponse) -> QualityResult:
        try:
            found = quality_check(answer, door.quality, now=self.now())
            if found.refund_reason is RefundReason.EMPTY_RESULT and misses_result_keys(answer, door.quality):
                problem = MalformedInputError("the answer has none of the fields in result_keys, so it counts as empty")
                self._report(f"answer of {door.path}; the buyer is not charged", problem)
            return found
        except Exception as exc:
            self._report(f"quality check of {door.path} failed; the buyer is not charged", exc)
            return QualityResult(RefundReason.UPSTREAM_ERROR, "not_checked: the answer could not be checked")

    def _receipt(
        self,
        door: Door,
        payment: PaymentPayload,
        terms: PaymentTerms,
        body: bytes,
        generated_at: datetime | None,
        payment_ref: str | None,
        reason: RefundReason | None,
    ) -> str:
        now = self.now()
        data = ReceiptInput(
            issuer=self.origin,
            resource=door.path,
            order_id="ord_" + secrets.token_hex(12),
            rail="x402_exact",
            chain=terms.network,
            asset=terms.asset,
            amount_atomic="0" if reason else terms.amount_atomic,
            payment_identifier=payment.identifier,
            payment_ref=None if reason else payment_ref,
            generated_at=now if reason else generated_at,  # a $0 notice was made just now
            max_age_seconds=door.quality.max_age_seconds,
            refund_reason=reason,
        )
        return issue_receipt(data, body, self.key, now=now)

    def _skip(
        self,
        door: Door,
        payment: PaymentPayload,
        terms: PaymentTerms,
        found: QualityResult,
        handler_ms: float,
        precheck_ms: float,
    ) -> HttpResponse:
        reason = found.refund_reason or RefundReason.UPSTREAM_ERROR
        notice = {
            "ok": False,
            "charged": False,
            "zero_burn": True,
            "refund_reason": reason.value,
            "reason": found.reason,
        }
        body = strict_json.dumps(notice)
        return HttpResponse(
            200,
            {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
                h.PROOF_HEADER: self._receipt(door, payment, terms, body, None, None, reason),
                **h.skip_headers(reason),
                **h.timing_headers(handler_ms=handler_ms, precheck_ms=precheck_ms, settlement_ms=0),
            },
            body,
        )

    def _challenge(self, door: Door, error: str) -> HttpResponse:
        body = payment_required(self.origin + door.path, door.description, door.terms, error)
        return HttpResponse(
            402,
            {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
                h.PAYMENT_REQUIRED_HEADER: base64.b64encode(body).decode("ascii"),
            },
            body,
        )


def _payment_response(payment: PaymentPayload, terms: PaymentTerms, transaction: str) -> str:
    """The standard confirmation of a settlement. Buyers and the services in between read the transaction in it."""
    if not matches(transaction, TEXT):
        raise MalformedInputError("the transaction has to be 1 to 512 printable ASCII characters")
    doc: dict[str, object] = {"success": True, "transaction": transaction, "network": terms.network}
    authorization = payment.payload.get("authorization")
    payer = authorization.get("from") if isinstance(authorization, dict) else None
    if can_be_paid(terms.network, payer, payer):
        doc["payer"] = payer
    return base64.b64encode(strict_json.dumps(doc)).decode("ascii")


def _wallet_of(payment: PaymentPayload) -> str | None:
    authorization = payment.payload.get("authorization")
    payer = authorization.get("from") if isinstance(authorization, dict) else None
    return payer.lower() if isinstance(payer, str) and len(payer) <= 128 else None


def _too_many(wait: float) -> HttpResponse:
    answer = _error(429, "too_many_free_answers", "nothing was charged; this payment or wallet had too many $0 answers")
    seconds = str(math.ceil(min(wait, 86_400)))
    return HttpResponse(answer.status, {**answer.headers, "Retry-After": seconds}, answer.body)


def _error(status: int, code: str, detail: str | None = None) -> HttpResponse:
    # After these two the money may have moved: the first copy of the payment may have been charged.
    unclear = code in ("settlement_unknown", "payment_already_used")
    doc: dict[str, object] = {"error": code, "charged": None if unclear else False}
    if not unclear:
        doc["zero_burn"] = True
    if detail is not None:
        doc["detail"] = detail
    body = strict_json.dumps(doc)
    return HttpResponse(status, {"Content-Type": "application/json", "Cache-Control": "no-store"}, body)
