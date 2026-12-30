"""Decides whether an answer is worth money. If not, the buyer pays $0 and reads one fixed reason."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum

from . import strict_json
from .errors import MalformedInputError
from .patterns import MAX_AGE_SECONDS, is_whole

MAX_FUTURE_SKEW = timedelta(seconds=60)
DEFAULT_RESULT_KEYS = ("results", "result", "items", "data", "rows")


class RefundReason(StrEnum):
    """Why an answer costs $0. The six values of x402QA v1."""

    EMPTY_RESULT = "empty_result"
    DEGRADED_UPSTREAM = "degraded_upstream"
    STALE_DATA = "stale_data"
    UPSTREAM_ERROR = "upstream_error"
    SCHEMA_MISMATCH = "schema_mismatch"
    UNSAFE_QUOTE = "unsafe_quote"


def read_refund_reason(value: object) -> RefundReason:
    """The only way in for a reason: exactly one of the six texts, or an error. Nothing is trimmed or guessed."""
    if isinstance(value, str) and value in {reason.value for reason in RefundReason}:
        return RefundReason(value)
    raise MalformedInputError("refund_reason is not one of the six values", code="bad_refund_reason")


@dataclass(frozen=True, slots=True)
class SellerResponse:
    """What the seller's own handler produced, before any money moves.

    `generated_at`: when the data was made. An answer without it costs $0 (`stale_data`), because nobody could tell the
    buyer how old it is. For something that is made during the call, that is now.

    `refund_reason`: the handler itself says that this answer is worth nothing, and why. It is the only way to
    `unsafe_quote`, because only the handler knows its own checks.
    """

    status: int
    body: bytes
    content_type: str = "application/json"
    generated_at: datetime | None = None
    degraded: bool = False
    refund_reason: RefundReason | None = None

    def __post_init__(self) -> None:
        # Checked here, because after the settlement it would be too late.
        if not isinstance(self.body, bytes) or not isinstance(self.content_type, str):
            raise MalformedInputError("an answer needs a body of bytes and a content type")
        if not is_whole(self.status, low=200) or self.status > 599:
            raise MalformedInputError("an answer needs a status from 200 to 599")
        if self.generated_at is not None and (
            not isinstance(self.generated_at, datetime) or self.generated_at.utcoffset() is None
        ):
            raise MalformedInputError("generated_at needs to be a time with a time zone")
        if not isinstance(self.degraded, bool):
            raise MalformedInputError("degraded is True or False")
        if self.refund_reason is not None:
            object.__setattr__(self, "refund_reason", read_refund_reason(self.refund_reason))


_TYPES = ("object", "array", "string", "number", "integer", "boolean", "null")
_NOTES = ("$schema", "$id", "$comment", "title", "description", "examples", "default", "format", "deprecated")


@dataclass(frozen=True, slots=True)
class _Shape:
    """The part of a JSON Schema that is checked."""

    types: tuple[str, ...]
    required: tuple[str, ...]
    properties: tuple[tuple[str, _Shape], ...]
    items: _Shape | None


def _read_schema(given: object, depth: int = 0) -> _Shape:
    """A schema that is checked in full, or an error: a rule that nobody checks must not look as if somebody did."""
    if not isinstance(given, Mapping) or depth > 50:
        raise MalformedInputError("a schema is an object, at most 50 levels deep")
    if not set(given) <= {"type", "properties", "required", "items", *_NOTES}:
        raise MalformedInputError("a schema has only type, properties, required and items, and notes such as title")
    kind = given.get("type", ())
    types = (kind,) if isinstance(kind, str) else tuple(kind) if isinstance(kind, list | tuple) else (None,)
    if not all(t in _TYPES for t in types) or (not types and "type" in given):
        raise MalformedInputError("type is one or more of the seven names of JSON Schema")
    properties, required = given.get("properties", {}), given.get("required", ())
    if not isinstance(properties, Mapping) or not all(isinstance(name, str) for name in properties):
        raise MalformedInputError("properties is an object")
    if not isinstance(required, list | tuple) or not all(isinstance(name, str) for name in required):
        raise MalformedInputError("required is a list of names")
    return _Shape(
        types,
        tuple(required),
        tuple((name, _read_schema(inner, depth + 1)) for name, inner in properties.items()),
        _read_schema(given["items"], depth + 1) if "items" in given else None,
    )


def _is_type(value: object, name: str) -> bool:
    if isinstance(value, bool) or value is None:
        return name == ("null" if value is None else "boolean")
    if name == "integer":
        return isinstance(value, int) or (isinstance(value, float) and value.is_integer())
    kinds: dict[str, type | tuple[type, ...]] = {"object": dict, "array": list, "string": str, "number": (int, float)}
    return name in kinds and isinstance(value, kinds[name])


def _schema_problem(value: object, shape: _Shape, where: str = "") -> str | None:
    """The first difference, or None. The path is made of names from the schema only."""
    if shape.types and not any(_is_type(value, t) for t in shape.types):
        return f"wrong_type: {where or 'the answer'} is not {' or '.join(shape.types)}"
    if isinstance(value, dict):
        for name in shape.required:
            if name not in value:
                return f"missing_field: {where + '.' if where else ''}{name}"
        for name, inner in shape.properties:
            if name in value and (problem := _schema_problem(value[name], inner, f"{where}.{name}" if where else name)):
                return problem
    if isinstance(value, list) and shape.items is not None:
        for item in value:
            if problem := _schema_problem(item, shape.items, where + "[]"):
                return problem
    return None


@dataclass(frozen=True, slots=True)
class QualityPolicy:
    """`result_keys`: names whose values hold the results. An answer in which none of them holds anything is empty.

    They are looked for in the outermost object and, if none is there, in the objects inside it, level by level.

    Without it, `DEFAULT_RESULT_KEYS` are looked for. An answer that has none of those is only empty when all its values
    are, so name your own: `{"city": "Berlin", "forecasts": []}` is charged unless `result_keys=("forecasts",)`.

    An answer with `"ok": false` or `"success": false` costs $0. If you sell that, name it: `result_keys=("ok",)`.

    `schema`: what a good answer looks like, as JSON Schema with `type`, `properties`, `required` and `items`. An answer
    that is not JSON, lacks a required field or has one of another type costs $0 (`schema_mismatch`).
    """

    max_age_seconds: int
    result_keys: tuple[str, ...] | None = None
    max_body_bytes: int = 5_000_000
    schema: Mapping[str, object] | None = field(default=None, hash=False)
    _shape: _Shape | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not is_whole(self.max_age_seconds) or not is_whole(self.max_body_bytes, low=1):
            raise MalformedInputError("limits must be whole numbers and not negative")
        if self.max_age_seconds > MAX_AGE_SECONDS:
            raise MalformedInputError("max_age_seconds is too large")
        # One text instead of a tuple would be read letter by letter, and every empty answer would be charged.
        keys = () if self.result_keys is None else self.result_keys
        if not isinstance(keys, tuple) or not all(isinstance(k, str) and k for k in keys):
            raise MalformedInputError("result_keys is a tuple of names")
        # Read once, so that a later change of the seller's object has no effect.
        object.__setattr__(self, "_shape", None if self.schema is None else _read_schema(self.schema))


@dataclass(frozen=True, slots=True)
class QualityResult:
    """`refund_reason` is None exactly when the answer may be charged. `reason` says the same in more detail.

    `reason` is one of our own sentences, with names from the seller's schema at most, and never text of the answer.
    """

    refund_reason: RefundReason | None
    reason: str | None = None

    @property
    def billable(self) -> bool:
        """True when the answer may be charged."""
        return self.refund_reason is None


def _is_empty(value: object) -> bool:
    """Nothing in it, however deep: null, an empty text, or a list or object of only such values. 0 and false count."""
    if isinstance(value, dict):
        return all(_is_empty(v) for v in value.values())
    if isinstance(value, list):
        return all(_is_empty(v) for v in value)
    return value is None or value == ""


def _has_no_results(value: object, keys: tuple[str, ...]) -> bool:
    if _is_empty(value):
        return True
    present = [value[k] for k in keys if k in value] if isinstance(value, dict) else []
    return bool(present) and all(_has_no_results(v, keys) for v in present)


def _named(value: object, keys: tuple[str, ...]) -> list[object]:
    """The values of the fields with these names. The outermost level that has one decides: many APIs wrap an answer."""
    level = [value]
    while level:
        found = [v[k] for v in level if isinstance(v, dict) for k in keys if k in v]
        if found:
            return found
        level = [
            inner for v in level if isinstance(v, dict | list) for inner in (v.values() if isinstance(v, dict) else v)
        ]
    return []


def _names_an_error(value: dict[str, object]) -> bool:
    """A number is no error here: it can be a margin of error."""
    found = [value[k] for k in ("error", "errors") if k in value]
    return any(e is True or (isinstance(e, str | list | dict) and not _is_empty(e)) for e in found)


# Error pages. The same rules, letter for letter, as in the Node package. Everything is compared in lower case.
_GAP = re.compile("[ \t\n\r\f\v\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+")
# Letters that nobody sees. Without this, a soft hyphen in "Not Fo-und" would hide it.
_UNSEEN = re.compile(
    "[\0\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff]"
)
_APOSTROPHE = re.compile("[\u0091\u0092\u02bc\u2018\u2019]")
_ENTITY = re.compile("&(?:#([0-9]{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,6}));?")
_ENTITIES = {
    **{"nbsp": " ", "ensp": " ", "emsp": " ", "thinsp": " ", "shy": "", "zwnj": "", "zwj": "", "amp": "&", "lt": "<"},
    **{"gt": ">", "quot": '"', "apos": "'", "lsquo": "'", "rsquo": "'", "ndash": "\u2013", "mdash": "\u2014"},
    **{"middot": "\u00b7", "hellip": "..."},
}
_MARKS = (
    *((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe\0\0", "utf-32-le"), (b"\0\0\xfe\xff", "utf-32-be")),
    *((b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be")),
)
_CHARSET = re.compile("charset *= *[\"']?([a-z0-9_-]+)")
_WIDE = {
    **{"utf-16": "utf-16-le", "utf-16le": "utf-16-le", "utf-16be": "utf-16-be", "ucs-2": "utf-16-le"},
    **{"utf-32": "utf-32-le", "utf-32le": "utf-32-le", "utf-32be": "utf-32-be"},
}
_NOT_FOUND = (
    r"(?:not|n't)(?: be| been)? (?:found|available)|(?:does not|doesn't|do not|don't|did not|didn't|no longer) exist"
    r"|no longer (?:exists|available|here)|no such |cannot (?:get|post) /"
    r"|(?:can't|can not|cannot|couldn't|could not) find (?:that|this|the|your|what) "
)
_BROKEN = (
    r"internal server error|server error|bad gateway|gateway time-?out|no healthy upstream|upstream connect error"
    r"|(?:temporarily|currently) unavailable|service unavailable|access (?:is |was )?denied|permission denied|forbidden"
    r"|unauthori[sz]ed|too many requests|rate limit|something went wrong|error (?:has )?occurred"
    r"|application error|under maintenance|just a moment|attention required|checking your browser"
)
# How such a line begins: "Oops! 404 - The page you are looking for could not be found"
_START = (
    r"(?:(?:oops|sorry|error|http|status|code|we're sorry|we are sorry)\b[^a-z0-9]*)*(?:[45][0-9]{2}\b[^a-z0-9]*)?"
    r"(?:error\b[^a-z0-9]*)?(?:(?:the|this|that|your|requested|page|url|address|resource|file|route|endpoint|site|document"
    r"|path|content|service|website|was|is|could|can|has|been|we|you|are|were|looking|for)\b[ ,]*)*"
)
_SAYS_NOT_FOUND = re.compile(_NOT_FOUND, re.ASCII)
_SAYS_BROKEN = re.compile(_BROKEN, re.ASCII)
_NOT_FOUND_LINE = re.compile(f"(?:error )?404(?: error)?$|{_START}(?:{_NOT_FOUND})", re.ASCII)
_BROKEN_LINE = re.compile(
    f"(?:error )?[45][0-9]{{2}}(?: error)?$|{_START}(?:an? |unexpected |unknown )*(?:{_BROKEN})", re.ASCII
)
_LOOKS_LIKE_HTML = re.compile(r"[ \t\r\n]*<(?:!doctype html|html)", re.ASCII)
_PICTURES = ("<img", "<svg", "<video", "<audio", "<canvas", "<table", "<iframe", "<object", "<embed", "<picture")
_SHORT_TEXT, _ERROR_PAGE_TEXT = 200, 5_000

NO_RESULTS = "no_results: the answer holds no result"
SOFT_404 = "soft_404: the answer says that something was not found, with a status that says it is good"
ERROR_PAGE = "error_page: the answer is an error message, with a status that says it is good"
SAYS_FAILED = "says_failed: the answer itself says that the call failed"
NAMES_AN_ERROR = "names_an_error: the answer names an error and has no result"
EMPTY_BODY = "empty_body: the answer is empty"


def _wide(body: bytes, name: str) -> str:
    size = 4 if "32" in name else 2 if "16" in name else 1
    return body[: len(body) // size * size].decode(name, "replace")  # half a letter at the end is left out


def _decoded(body: bytes, kind: str) -> str:
    """The text of a body: by its byte order mark, or else by the charset in its content type. Never an error."""
    for mark, name in _MARKS:
        if body.startswith(mark):
            return _wide(body[len(mark) :], name)
    found = _CHARSET.search(kind)
    charset = found[1] if found else "utf-8"
    if charset in _WIDE:
        return _wide(body, _WIDE[charset])
    # Every other charset in use writes English letters as ASCII does, and these are all that the rules look for.
    return body.decode("utf-8" if charset in ("utf-8", "utf8") else "latin-1", "replace")


def _letter(entity: re.Match[str]) -> str:
    if entity[3]:
        return _ENTITIES.get(entity[3], entity[0])
    code = int(entity[1]) if entity[1] else int(entity[2], 16)
    return chr(code) if 0 < code < 0xD800 or 0xDFFF < code <= 0x10FFFF else "\ufffd"


def _clean(text: str) -> str:
    """As a reader sees it, in lower case: entities, full-width letters, unseen letters and gaps in one plain form."""
    text = unicodedata.normalize("NFKC", _APOSTROPHE.sub("'", _ENTITY.sub(_letter, text.lower())))
    return _GAP.sub(" ", _APOSTROPHE.sub("'", _UNSEEN.sub("", text))).strip(" ").lower()


def _line_problem(line: str) -> str | None:
    """For a title or a short text: does it, or a part of it as in "Not Found | Shop", begin as an error does?"""
    for part in re.split(" [|\u0096\u0097\u2013\u2014\u00b7-] ", line) if len(line) <= _SHORT_TEXT else ():
        if _NOT_FOUND_LINE.match(part):
            return SOFT_404
        if _BROKEN_LINE.match(part):
            return ERROR_PAGE
    return None


def _message_problem(text: str) -> str | None:
    """For the message of an object that holds nothing else: the words may stand anywhere."""
    text = _clean(text)
    if len(text) > _SHORT_TEXT:
        return None
    return SOFT_404 if _SAYS_NOT_FOUND.search(text) else ERROR_PAGE if _SAYS_BROKEN.search(text) else None


def _without(html: str, start: str, end: str) -> str:
    """Leaves out everything from `start` to `end`, or to the last letter. One pass, also for a page made to be slow."""
    kept, at = [], 0
    while (begin := html.find(start, at)) >= 0:
        kept.append(html[at:begin])
        at = html.find(end, begin + len(start))
        if at < 0:
            return "".join(kept)
    return "".join(kept) + html[at:]


def _text_of(html: str) -> str:
    return _clean(re.sub("<[^<>]*>", " ", html))


def _inside(html: str, name: str) -> str:
    """The text of the first element with this name."""
    begin = html.find(f"<{name}")
    opened = html.find(">", begin) if begin >= 0 else -1
    end = html.find(f"</{name}", opened) if opened >= 0 else -1
    return _text_of(html[opened + 1 : end]) if end >= 0 else ""


def _page_problem(html: str) -> tuple[RefundReason, str] | None:
    """`html` in lower case."""
    html = _without(_GAP.sub(" ", _UNSEEN.sub("", html)), "<!--", "-->")
    body = html
    for name in ("title", "script", "style", "noscript", "template"):
        body = _without(_without(body, f"<{name}>", f"</{name}"), f"<{name} ", f"</{name}")
    text = _text_of(body)
    if not text and not any(tag in body for tag in _PICTURES):
        return RefundReason.EMPTY_RESULT, "empty_page: the page has no content"
    # A long page is an article about errors rather than an error.
    for line in (_inside(html, "title"), _inside(body, "h1"), text) if len(text) <= _ERROR_PAGE_TEXT else ():
        if problem := _line_problem(line):
            return RefundReason.UPSTREAM_ERROR, problem
    return None


def _text_problem(response: SellerResponse) -> tuple[RefundReason, str] | None:
    """An answer that is not JSON: is it an error page, or a page without content? Other files are not read."""
    kind, body = response.content_type.lower(), response.body
    if "html" in kind or _LOOKS_LIKE_HTML.match(_UNSEEN.sub("", _decoded(body[:800], kind)).lower()):
        return _page_problem(_decoded(body, kind).lower())
    if not kind.startswith("text/") or len(body) > 4_000:
        return None
    text = _decoded(body, kind)
    if not _clean(text):
        return RefundReason.EMPTY_RESULT, EMPTY_BODY
    problem = _failure(text)
    if problem is None and text.lstrip()[:1] in ("{", "["):  # JSON that is sent as text
        try:
            problem = _failure(strict_json.loads(text.encode("utf-8", "replace")))
        except MalformedInputError:
            problem = None
    return (RefundReason.UPSTREAM_ERROR, problem) if problem else None


_MESSAGE_KEYS = ("message", "msg", "detail", "title", "description", "reason")
_CODE_KEYS = ("status", "statusCode", "status_code", "code")
_ERROR_KEYS = frozenset(_MESSAGE_KEYS + _CODE_KEYS).union(
    ("error", "errors", "details", "type", "instance", "path", "method", "timestamp", "time", "success", "ok", "hint"),
    ("requestId", "request_id", "traceId", "trace_id", "correlationId", "documentation_url"),
)


# Fields that say something about the answer and are no answer.
_META_KEYS = frozenset(
    ("meta", "metadata", "cached", "took", "took_ms", "duration", "duration_ms", "elapsed", "elapsed_ms"),
).union(("version", "api_version", "source", "provider", "server"))
_WRAPPERS = (*DEFAULT_RESULT_KEYS, "response", "output", "body", "payload", "content")


def _code(value: object) -> str | None:
    """404, 404.0 and "404" are the same code. JavaScript cannot tell the first two apart."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return None if isinstance(value, bool) or not isinstance(value, int | str) else str(value)


def _object_problem(value: dict[str, object]) -> str | None:
    """`{"status":404,"message":"Not Found"}`. Only for an object that has no field beside those of an error message."""
    if not set(value) <= _ERROR_KEYS:
        return None
    messages = [v for k in _MESSAGE_KEYS if isinstance(v := value.get(k), str) and v]
    # A code alone can be what was sold, for example an area code. A status that is an error cannot.
    names = _CODE_KEYS if messages or "error" in value else _CODE_KEYS[:3]
    codes = {code for k in names if (code := _code(value.get(k))) is not None}
    if codes & {"404", "410"}:
        return SOFT_404
    for text in (*messages, *(v for v in (value.get("status"), value.get("error")) if isinstance(v, str))):
        if problem := _message_problem(text):
            return problem
    broken = any(re.fullmatch("[45][0-9]{2}", code, re.ASCII) for code in codes)
    return ERROR_PAGE if broken or (messages and value.get("status") == "error") else None


def _failure(value: object, *, row: bool = False, depth: int = 0) -> str | None:
    """For an answer, or a part of one, that is an error and nothing else: a line, an object, or a list of only such.

    A row of a list may name an error of its own, as in `{"url": ..., "error": "timeout"}`. That can be what was sold.
    """
    if isinstance(value, str):
        text = _clean(value)
        return (
            None if re.fullmatch("[0-9]+", text) else _line_problem(text)
        )  # 404 alone can be the number that was sold
    if depth > 10:
        return None
    if isinstance(value, list):
        found = [_failure(v, row=True, depth=depth + 1) for v in value if not _is_empty(v)]
        return found[0] if found and all(found) else None
    if not isinstance(value, dict):
        return None
    own = {k: v for k, v in value.items() if k not in _ERROR_KEYS and k not in _META_KEYS and not _is_empty(v)}
    # A text counts only when it stands alone: {"domain": "a.example", "result": "not available"} was sold.
    parts = {
        k: _failure(v, depth=depth + 1) if isinstance(v, dict | list) or (len(own) == 1 and k in _WRAPPERS) else None
        for k, v in own.items()
    }
    results = [parts[k] for k in DEFAULT_RESULT_KEYS if k in parts]
    if None in results:
        return None
    if not row or not own:
        if problem := _object_problem(value):
            return problem
        if value.get("ok") is False or value.get("success") is False:
            return SAYS_FAILED
        if _names_an_error(value):
            return NAMES_AN_ERROR
    found = results or list(parts.values())
    return found[0] if found and None not in found else None


def _judge_json(value: object, policy: QualityPolicy) -> tuple[RefundReason, str] | None:
    keys = DEFAULT_RESULT_KEYS if policy.result_keys is None else policy.result_keys
    if isinstance(value, dict):
        # Also with results beside it. A door that sells such a yes or no names it in `result_keys`.
        if any(value.get(k) is False and k not in keys for k in ("ok", "success")):
            return RefundReason.UPSTREAM_ERROR, _object_problem(value) or SAYS_FAILED
        present = _named(value, policy.result_keys) if policy.result_keys else [value[k] for k in keys if k in value]
        problem = _failure(value)
        for found in present:
            # A text in a field that the seller named is what the seller sells.
            failed = problem if not policy.result_keys else _failure(found) if isinstance(found, dict | list) else None
            if failed is None and not _has_no_results(found, keys):
                return None
        if problem is None and _names_an_error(value):
            problem = NAMES_AN_ERROR
        if problem is not None:
            return RefundReason.UPSTREAM_ERROR, problem
        if present or policy.result_keys:
            return RefundReason.EMPTY_RESULT, NO_RESULTS
    elif (problem := _failure(value)) is not None:
        return RefundReason.UPSTREAM_ERROR, problem
    return (RefundReason.EMPTY_RESULT, NO_RESULTS) if _is_empty(value) else None


def misses_result_keys(response: SellerResponse, policy: QualityPolicy) -> bool:
    """For an answer that was found empty: it holds something, but no field named in `result_keys`. A wrong name?"""
    if not policy.result_keys or response.refund_reason is not None or response.status in (204, 404):
        return False
    if not response.body.strip() or "json" not in response.content_type.lower():
        return False
    value = strict_json.loads(response.body, max_bytes=policy.max_body_bytes)
    return not _is_empty(value) and not _named(value, policy.result_keys)


def quality_check(response: SellerResponse, policy: QualityPolicy, *, now: datetime) -> QualityResult:
    """Check in a fixed order, so the same answer always gives the same reason."""
    if response.refund_reason is not None:
        return QualityResult(response.refund_reason, "own_check: a check of the seller refused this answer")
    if response.status in (204, 404):
        return QualityResult(RefundReason.EMPTY_RESULT, "nothing_found: there is nothing for this request")
    if not 200 <= response.status < 300:
        return QualityResult(RefundReason.UPSTREAM_ERROR, "error_status: the answer has the status of an error")
    if len(response.body) > policy.max_body_bytes:
        return QualityResult(RefundReason.UPSTREAM_ERROR, "too_large: the answer is larger than allowed")
    if response.degraded:
        return QualityResult(RefundReason.DEGRADED_UPSTREAM, "degraded: the seller marked the answer as degraded")
    if not response.body.strip():
        return QualityResult(RefundReason.EMPTY_RESULT, EMPTY_BODY)
    if "json" in response.content_type.lower():
        try:
            value = strict_json.loads(response.body, max_bytes=policy.max_body_bytes)
        except MalformedInputError:
            return QualityResult(RefundReason.UPSTREAM_ERROR, "broken_json: the answer is not readable JSON")
        found = _judge_json(value, policy)
        problem = _schema_problem(value, policy._shape) if policy._shape is not None else None
    else:
        found = _text_problem(response)
        problem = "not_json: the answer is not JSON" if policy._shape is not None else None
    if found is not None:
        return QualityResult(*found)
    if problem is not None:
        return QualityResult(RefundReason.SCHEMA_MISMATCH, problem)
    if response.generated_at is None:
        return QualityResult(RefundReason.STALE_DATA, "age_missing: the answer does not say when its data was made")
    age = now - response.generated_at
    if age > timedelta(seconds=policy.max_age_seconds):
        return QualityResult(RefundReason.STALE_DATA, "too_old: the data is older than the seller stands by")
    if age < -MAX_FUTURE_SKEW:
        return QualityResult(RefundReason.STALE_DATA, "from_the_future: the data says that it was made later than now")
    return QualityResult(None)


def verdict_of(found: QualityResult) -> dict[str, object]:
    """What a probe reads. `quarantine_eligible`: broken in a way that no buyer can use. Nothing found, an old answer
    and a degraded one can be good again at the next call, so they never count against the seller."""
    broken = found.refund_reason in (RefundReason.UPSTREAM_ERROR, RefundReason.SCHEMA_MISMATCH)
    return {"verdict": "PASS" if found.billable else "FAIL", "reason": found.reason, "quarantine_eligible": broken}


def crawl_verify_hook(response: SellerResponse, policy: QualityPolicy, *, now: datetime) -> dict[str, object]:
    """For a crawler that already has the answer: the same check as before a payment, and nothing else. No money, no
    receipt, no call to anybody."""
    return verdict_of(quality_check(response, policy, now=now))
