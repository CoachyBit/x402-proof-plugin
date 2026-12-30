"""Response headers: names used by the live gateway, and values that cannot break out of their line."""

from __future__ import annotations

import math
import re

from .errors import MalformedInputError
from .patterns import matches
from .quality import RefundReason

PROOF_HEADER = "X-x402-Proof"
PAYMENT_REQUIRED_HEADER = "PAYMENT-REQUIRED"
PAYMENT_HEADER = "PAYMENT-SIGNATURE"
PAYMENT_RESPONSE_HEADER = "PAYMENT-RESPONSE"
REFUND_REASON_HEADER = "X-Refund-Reason"
CHARGED_HEADER = "X-Charged-Usd"
HANDLER_MS_HEADER = "X-Handler-Latency-Ms"
PRECHECK_MS_HEADER = "X-Precheck-Latency-Ms"
SETTLEMENT_MS_HEADER = "X-Settlement-Latency-Ms"

_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
_VALUE = re.compile(r"[\x20-\x7e]{0,16384}")


def safe_header(name: str, value: str) -> tuple[str, str]:
    """Return the pair, or raise when either could start a new line or a second header."""
    if not matches(name, _NAME) or not matches(value, _VALUE):
        raise MalformedInputError("header has characters that are not allowed", code="unsafe_header")
    return name, value


def sanitize_for_log(text: str, *, limit: int = 200) -> str:
    """Make untrusted text safe for one log line."""
    cut = text[:limit]
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in cut) + ("..." if len(text) > limit else "")


_ADDRESS = re.compile(
    r"([a-z][a-z0-9+.-]{0,20}://)([^\s/?#@\"'<>]*@)?([^\s?#\"'<>]*)([?#][^\s\"'<>]*)?", re.ASCII | re.IGNORECASE
)
# The same rules, letter for letter, as in the Node package.
_SECRETS = (
    (re.compile(r"\b((?:set-)?cookie[\"']?\s{0,5}[:=]\s{0,5})[^\r\n]+", re.ASCII | re.IGNORECASE), r"\1[redacted]"),
    (re.compile(r"\b(bearer|basic)\s{1,5}[^\s\"',;]{6,}", re.ASCII | re.IGNORECASE), r"\1 [redacted]"),
    (
        re.compile(
            r"((?:api[_-]?key|secret|token|passw(?:or)?d|pwd|passphrase|authorization|credentials?|private[_-]?key"
            r"|signature|session[_-]?id|x-payment)[\w-]{0,40}[\"']?\s{0,5}[:=]\s{0,5})"
            r"(?:\"[^\"]*\"?|'[^']*'?|[^\s,;&)}\]]+)",
            re.ASCII | re.IGNORECASE,
        ),
        r"\1[redacted]",
    ),
    (
        re.compile(
            r"\b(?:(?:sk|pk|rk|whsec|gh[a-z]|github_pat|npm|xox[a-z]|x402[a-z])[_-]|AKIA|ASIA|AIza|ya29\.|eyJ)"
            r"[A-Za-z0-9_.-]{8,}",
            re.ASCII,
        ),
        "[redacted]",
    ),
    # Long and with a digit: a key, a signature, a nonce or a wallet.
    (re.compile(r"(?=[A-Za-z_=+/-]{0,200}[0-9])[A-Za-z0-9_=+/-]{32,}", re.ASCII), "[redacted]"),
)


def _address(found: re.Match[str]) -> str:
    """Host and path stay. Logins, queries and long parts of the path go: many services take their key there."""
    path = "/".join("[redacted]" if n and len(part) >= 16 else part for n, part in enumerate(found[3].split("/")))
    return f"{found[1]}{'[redacted]@' if found[2] else ''}{path}{'?[redacted]' if found[4] else ''}"


def redact(text: str) -> str:
    """Leaves out what looks like a key, a token, a signature or a signed address, as errors of other services hold."""
    text = _ADDRESS.sub(_address, text[:4_000])
    for rule, instead in _SECRETS:
        text = rule.sub(instead, text)
    return text


def describe_error(error: object) -> str:
    """Kind and text of an error on one clean line without secrets, also when the error cannot make its own text."""
    kind = type(error).__name__
    try:
        return sanitize_for_log(redact(f"{kind}: {error}"))
    except Exception:
        return sanitize_for_log(kind)


def _ms(value: float) -> str:
    if not math.isfinite(value) or value < 0:
        raise MalformedInputError("a duration must be a number of 0 or more")
    return str(round(value))


def timing_headers(*, handler_ms: float, precheck_ms: float, settlement_ms: float) -> dict[str, str]:
    """The three parts of the time a paid call took, in whole milliseconds."""
    return {
        HANDLER_MS_HEADER: _ms(handler_ms),
        PRECHECK_MS_HEADER: _ms(precheck_ms),
        SETTLEMENT_MS_HEADER: _ms(settlement_ms),
    }


def skip_headers(reason: RefundReason) -> dict[str, str]:
    """What a $0 answer says about itself."""
    return {REFUND_REASON_HEADER: reason.value, CHARGED_HEADER: "0.000000"}
