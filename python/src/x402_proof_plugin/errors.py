"""Every error this package raises on purpose."""

from __future__ import annotations


class X402ProofError(Exception):
    """Base class: `code` is stable and safe to log, the message never holds untrusted text."""

    code = "x402_proof_error"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class MalformedInputError(X402ProofError):
    """Input that is not well-formed, too large or ambiguous."""

    code = "malformed_input"


class SignatureRejectedError(X402ProofError):
    """A token whose header, key or signature is not acceptable."""

    code = "signature_rejected"


class ReceiptRejectedError(X402ProofError):
    """A correctly signed receipt that does not fit the response, the payment or the time."""

    code = "receipt_rejected"


class UnsafeTargetError(X402ProofError):
    """An outbound address that this package refuses to contact."""

    code = "unsafe_target"


class FetchFailedError(X402ProofError):
    """An allowed address that did not answer in time or not in an acceptable way."""

    code = "fetch_failed"
