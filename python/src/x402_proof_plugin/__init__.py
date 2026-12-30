"""Seller-side x402 receipts, quality skips and discovery documents."""

from __future__ import annotations

from .discovery import Service
from .errors import (
    FetchFailedError,
    MalformedInputError,
    ReceiptRejectedError,
    SignatureRejectedError,
    UnsafeTargetError,
    X402ProofError,
)
from .headers import redact
from .jws import PublicKeySet, SigningKey, jwks_document
from .quality import (
    QualityPolicy,
    QualityResult,
    RefundReason,
    SellerResponse,
    crawl_verify_hook,
    quality_check,
    read_refund_reason,
)
from .receipt import Expected, ReceiptInput, VerifiedReceipt, issue_receipt, payload_sha256, verify_receipt
from .seller import (
    Door,
    HttpRequest,
    HttpResponse,
    MemoryNonceStore,
    NonceStore,
    PaymentBackend,
    RetryLimit,
    SellerGate,
    Settlement,
    SettleResult,
)
from .terms import PaymentPayload, PaymentTerms
from .wsgi import SellerApp

crawlVerifyHook = crawl_verify_hook  # the name in the Node package

__version__ = "0.1.0"

__all__ = [
    "Door",
    "Expected",
    "FetchFailedError",
    "HttpRequest",
    "HttpResponse",
    "MalformedInputError",
    "MemoryNonceStore",
    "NonceStore",
    "PaymentBackend",
    "PaymentPayload",
    "PaymentTerms",
    "PublicKeySet",
    "QualityPolicy",
    "QualityResult",
    "ReceiptInput",
    "ReceiptRejectedError",
    "RefundReason",
    "RetryLimit",
    "SellerApp",
    "SellerGate",
    "SellerResponse",
    "Service",
    "SettleResult",
    "Settlement",
    "SignatureRejectedError",
    "SigningKey",
    "UnsafeTargetError",
    "VerifiedReceipt",
    "X402ProofError",
    "crawlVerifyHook",
    "crawl_verify_hook",
    "issue_receipt",
    "jwks_document",
    "payload_sha256",
    "quality_check",
    "read_refund_reason",
    "redact",
    "verify_receipt",
]
