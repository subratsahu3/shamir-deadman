"""Shamir Deadman: GF(256) Shamir Secret Sharing & cryptographic time-lock recovery."""

from .core import (
    DeadmanStatus,
    ShareIntegrityError,
    combine_shares,
    evaluate_deadman,
    sign_heartbeat,
    split_secret,
    verify_heartbeat,
)

__all__ = [
    "DeadmanStatus",
    "ShareIntegrityError",
    "combine_shares",
    "evaluate_deadman",
    "sign_heartbeat",
    "split_secret",
    "verify_heartbeat",
]
__version__ = "0.1.0"
