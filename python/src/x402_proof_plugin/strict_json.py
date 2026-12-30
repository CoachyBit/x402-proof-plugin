"""JSON reading that refuses what parsers disagree about: duplicate names, NaN, huge numbers, very deep input."""

from __future__ import annotations

import json
import math
from typing import NoReturn

from .errors import MalformedInputError

DEFAULT_MAX_BYTES = 65_536
MAX_DEPTH = 200


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise MalformedInputError("JSON object has the same name twice", code="duplicate_json_name")
        out[key] = value
    return out


def _no_constants(_name: str) -> NoReturn:
    raise MalformedInputError("NaN and Infinity are not JSON")


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise MalformedInputError("JSON has a number that is too large", code="non_finite_number")
    return value


def _whole(text: str) -> int:
    if len(text) > 300:
        _finite(text)
    return int(text)


def _too_deep(value: object) -> bool:
    level = [value] if isinstance(value, dict | list) else []
    for _ in range(MAX_DEPTH):
        level = [c for v in level for c in (v.values() if isinstance(v, dict) else v) if isinstance(c, dict | list)]
        if not level:
            return False
    return True


def loads(raw: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES) -> object:
    """Parse UTF-8 JSON, or raise MalformedInputError."""
    if len(raw) > max_bytes:
        raise MalformedInputError("JSON is larger than allowed", code="too_large")
    try:
        text = raw.decode("utf-8")
        value: object = json.loads(
            text,
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constants,
            parse_float=_finite,
            parse_int=_whole,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise MalformedInputError("not valid JSON") from exc
    except ValueError as exc:
        raise MalformedInputError("JSON has a number that cannot be read") from exc
    if _too_deep(value):
        raise MalformedInputError("JSON is nested too deeply")
    return value


def loads_object(raw: bytes, *, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, object]:
    """Parse UTF-8 JSON whose top level has to be an object."""
    value = loads(raw, max_bytes=max_bytes)
    if not isinstance(value, dict):
        raise MalformedInputError("JSON object expected")
    return value


def dumps(value: object) -> bytes:
    """Serialize compactly with sorted names. The same bytes are hashed and sent."""
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
            "utf-8"
        )
    except (TypeError, ValueError) as exc:
        raise MalformedInputError("value cannot be written as JSON") from exc
