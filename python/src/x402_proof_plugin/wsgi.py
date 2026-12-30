"""A WSGI application for the doors and the discovery documents. Works with any WSGI server or framework.

WSGI hands over the path decoded. A server that also gives the path as it was sent (`REQUEST_URI` or `RAW_URI`) makes it
possible to refuse a path with a percent sign before any money moves. Without that, a buyer who asked for `/d%61ta` pays
and gets a receipt for `/data`, which does not fit what the buyer expects.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from http import HTTPStatus
from typing import IO, Any

from . import discovery, strict_json
from .errors import MalformedInputError
from .jws import jwks_document
from .seller import Door, HttpRequest, HttpResponse, SellerGate

StartResponse = Callable[..., object]
_PHRASES = {status.value: status.phrase for status in HTTPStatus}


class SellerApp:
    """Routes requests to the paid doors of one seller."""

    def __init__(
        self,
        service: discovery.Service,
        gate: SellerGate,
        doors: tuple[Door, ...],
        *,
        max_body_bytes: int = 1_000_000,
    ) -> None:
        if gate.origin != service.origin:
            raise MalformedInputError("gate and service must have the same origin")
        if len({(d.method, d.path) for d in doors}) != len(doors):
            raise MalformedInputError("two doors have the same method and path")
        self._gate = gate
        self._doors = {(d.method, d.path): d for d in doors}
        self._max_body = max_body_bytes
        manifest = discovery.manifest(service, doors)
        json_type, text_type = "application/json", "text/plain; charset=utf-8"
        self._static = {
            discovery.JWKS_PATH: (json_type, jwks_document(service.origin, (gate.key,))),
            **{p: (json_type, manifest) for p in discovery.MANIFEST_PATHS},
            discovery.OPENAPI_PATH: (json_type, discovery.openapi(service, doors)),
            discovery.LLMS_PATH: (text_type, discovery.llms_txt(service, doors)),
        }

    def handle(self, request: HttpRequest) -> HttpResponse:
        """Answer one request."""
        door = self._doors.get((request.method, request.path))
        if door is not None:
            return self._gate.handle(door, request)
        static = self._static.get(request.path)
        if static is not None and request.method == "GET":
            return HttpResponse(200, {"Content-Type": static[0], "Cache-Control": "public, max-age=300"}, static[1])
        known = static is not None or any(p == request.path for _m, p in self._doors)
        return _plain_error(405, "method_not_allowed") if known else _plain_error(404, "not_found")

    def __call__(self, environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        """The WSGI entry point."""
        response = self._from_environ(environ)
        reason = _PHRASES.get(response.status, "Status")
        out = [*response.headers.items(), ("Content-Length", str(len(response.body)))]
        start_response(f"{response.status} {reason}", out)
        return [response.body]

    def _from_environ(self, environ: dict[str, Any]) -> HttpResponse:
        body = self._read_body(environ)
        if isinstance(body, HttpResponse):
            return body
        as_sent = str(environ.get("REQUEST_URI") or environ.get("RAW_URI") or "")
        if "%" in as_sent.partition("?")[0]:
            return _plain_error(404, "not_found")
        headers = {k[5:].replace("_", "-"): str(v) for k, v in environ.items() if k.startswith("HTTP_")}
        headers["CONTENT-TYPE"] = str(environ.get("CONTENT_TYPE") or "")
        return self.handle(
            HttpRequest(
                method=str(environ["REQUEST_METHOD"]),
                path=str(environ.get("PATH_INFO") or "/"),
                headers=headers,
                body=body,
                query=str(environ.get("QUERY_STRING") or ""),
            )
        )

    def _read_body(self, environ: dict[str, Any]) -> bytes | HttpResponse:
        stream: IO[bytes] = environ["wsgi.input"]
        length = str(environ.get("CONTENT_LENGTH") or "")
        if not length and environ.get("HTTP_TRANSFER_ENCODING"):
            if not environ.get("wsgi.input_terminated"):
                return _plain_error(411, "length_required")
            body = stream.read(self._max_body + 1)
            return body if len(body) <= self._max_body else _plain_error(413, "request_too_large")
        length = length or "0"
        if not length.isascii() or not length.isdigit():
            return _plain_error(400, "invalid_request")
        if len(length) > 12 or int(length) > self._max_body:
            return _plain_error(413, "request_too_large")
        body = _read_all(stream, int(length))
        return body if len(body) == int(length) else _plain_error(400, "invalid_request")


def _read_all(stream: IO[bytes], size: int) -> bytes:
    """Up to `size` bytes. Fewer when the connection broke; one read may give only a part."""
    parts = []
    while size > 0 and (part := stream.read(size)):
        parts.append(part)
        size -= len(part)
    return b"".join(parts)


def _plain_error(status: int, code: str) -> HttpResponse:
    body = strict_json.dumps({"error": code, "charged": False, "zero_burn": True})
    return HttpResponse(status, {"Content-Type": "application/json"}, body)
