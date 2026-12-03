"""GF(256) Shamir Secret Sharing with SHA-256 integrity tags and dead-man heartbeat verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import asdict, dataclass
from typing import Sequence


class ShareIntegrityError(ValueError):
    """Raised when a share string is malformed, tampered, or incompatible."""


@dataclass(frozen=True)
class DeadmanStatus:
    vault_id: str
    state: str
    hours_since_checkin: float
    window_hours: float
    missed_windows: int
    max_missed_windows: int
    recovery_unlocked: bool

    def to_dict(self) -> dict:
        return asdict(self)


# GF(256) arithmetic modulo AES polynomial 0x11B (x^8 + x^4 + x^3 + x + 1)
def _gf_mul(a: int, b: int) -> int:
    res = 0
    while b:
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def _gf_pow(base: int, exp: int) -> int:
    res = 1
    while exp > 0:
        if exp & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return res


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Cannot invert 0 in GF(256)")
    return _gf_pow(a, 254)


def _eval_poly(coeffs: Sequence[int], x: int) -> int:
    y = 0
    for c in reversed(coeffs):
        y = _gf_mul(y, x) ^ c
    return y


def _lagrange_at_zero(points: Sequence[tuple[int, int]]) -> int:
    secret_byte = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = _gf_mul(num, xj)
            den = _gf_mul(den, xi ^ xj)
        lagrange = _gf_mul(num, _gf_inv(den))
        secret_byte ^= _gf_mul(yi, lagrange)
    return secret_byte


def _share_tag(threshold: int, x: int, y_bytes: bytes, secret_digest8: bytes) -> str:
    payload = bytes([threshold, x]) + secret_digest8 + y_bytes
    return hashlib.sha256(payload).hexdigest()[:8]


def split_secret(secret: str | bytes, threshold: int, total_shares: int) -> list[str]:
    """Split an arbitrary secret into total_shares shares requiring threshold to reconstruct."""
    raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not raw:
        raise ValueError("Secret must not be empty")
    if not (2 <= threshold <= total_shares <= 255):
        raise ValueError("Require 2 <= threshold <= total_shares <= 255")

    digest8 = hashlib.sha256(raw).digest()[:8]
    y_buffers = [bytearray(len(raw)) for _ in range(total_shares)]

    for byte_idx, secret_byte in enumerate(raw):
        coeffs = [secret_byte] + [secrets.randbelow(256) for _ in range(threshold - 1)]
        for share_idx in range(total_shares):
            x = share_idx + 1
            y_buffers[share_idx][byte_idx] = _eval_poly(coeffs, x)

    shares: list[str] = []
    for share_idx in range(total_shares):
        x = share_idx + 1
        y_bytes = bytes(y_buffers[share_idx])
        b64_y = base64.urlsafe_b64encode(y_bytes).decode("ascii").rstrip("=")
        b64_d = base64.urlsafe_b64encode(digest8).decode("ascii").rstrip("=")
        tag = _share_tag(threshold, x, y_bytes, digest8)
        shares.append(f"sdm1:{threshold}:{x}:{b64_d}:{b64_y}:{tag}")
    return shares


def _decode_b64(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def parse_share(share: str) -> tuple[int, int, bytes, bytes]:
    """Validate format and SHA-256 tag of a share string."""
    parts = share.strip().split(":")
    if len(parts) != 6 or parts[0] != "sdm1":
        raise ShareIntegrityError("Malformed share prefix (expected 'sdm1:...')")
    try:
        threshold = int(parts[1])
        x = int(parts[2])
        digest8 = _decode_b64(parts[3])
        y_bytes = _decode_b64(parts[4])
    except Exception as exc:
        raise ShareIntegrityError("Corrupted base64 or numeric fields in share") from exc

    if not (1 <= x <= 255) or len(digest8) != 8 or not y_bytes:
        raise ShareIntegrityError("Invalid share parameters")
    expected_tag = _share_tag(threshold, x, y_bytes, digest8)
    if not hmac.compare_digest(parts[5], expected_tag):
        raise ShareIntegrityError(f"Checksum mismatch on share x={x}")
    return threshold, x, digest8, y_bytes


def combine_shares(shares: Sequence[str], *, decode_utf8: bool = True) -> str | bytes:
    """Reconstruct the secret from K valid shares using GF(256) Lagrange interpolation."""
    if not shares:
        raise ShareIntegrityError("No shares provided")
    parsed = [parse_share(s) for s in shares]
    thresholds = {t for t, _, _, _ in parsed}
    digests = {d for _, _, d, _ in parsed}
    lengths = {len(y) for _, _, _, y in parsed}
    if len(thresholds) != 1 or len(digests) != 1 or len(lengths) != 1:
        raise ShareIntegrityError("Shares belong to different secrets or thresholds")

    threshold = next(iter(thresholds))
    expected_digest = next(iter(digests))
    secret_len = next(iter(lengths))

    # Deduplicate by x coordinate
    by_x: dict[int, bytes] = {}
    for _, x, _, y in parsed:
        by_x[x] = y
    if len(by_x) < threshold:
        raise ShareIntegrityError(f"Need at least {threshold} distinct shares, got {len(by_x)}")

    chosen = sorted(by_x.items())[:threshold]
    out = bytearray(secret_len)
    for byte_idx in range(secret_len):
        pts = [(x, y[byte_idx]) for x, y in chosen]
        out[byte_idx] = _lagrange_at_zero(pts)

    raw = bytes(out)
    if hashlib.sha256(raw).digest()[:8] != expected_digest:
        raise ShareIntegrityError("Reconstructed secret failed SHA-256 verification")
    return raw.decode("utf-8") if decode_utf8 else raw


def sign_heartbeat(vault_id: str, signing_key: str, timestamp: int | None = None) -> dict:
    """Create an HMAC-SHA256 signed dead-man check-in receipt."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    msg = f"{vault_id}:{ts}".encode("utf-8")
    sig = hmac.new(signing_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return {"vault_id": vault_id, "timestamp": ts, "signature": sig}


def verify_heartbeat(receipt: dict, signing_key: str) -> bool:
    """Verify authenticity of a signed dead-man check-in receipt."""
    try:
        vault_id = str(receipt["vault_id"])
        ts = int(receipt["timestamp"])
        sig = str(receipt["signature"])
    except (KeyError, ValueError, TypeError):
        return False
    expected = hmac.new(signing_key.encode("utf-8"), f"{vault_id}:{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def evaluate_deadman(
    vault_id: str,
    last_checkin_ts: int,
    *,
    window_hours: float = 24.0,
    max_missed_windows: int = 3,
    now_ts: int | None = None,
) -> DeadmanStatus:
    """Determine whether missed heartbeat windows have unlocked dead-man share recovery."""
    cur = int(time.time()) if now_ts is None else int(now_ts)
    elapsed_hours = max(0.0, (cur - last_checkin_ts) / 3600.0)
    missed = int(elapsed_hours // window_hours)
    unlocked = missed >= max_missed_windows
    return DeadmanStatus(
        vault_id=vault_id,
        state="TRIGGERED (RECOVERABLE)" if unlocked else "ARMED",
        hours_since_checkin=round(elapsed_hours, 2),
        window_hours=window_hours,
        missed_windows=missed,
        max_missed_windows=max_missed_windows,
        recovery_unlocked=unlocked,
    )
