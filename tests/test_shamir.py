"""Tests for shamir-deadman GF(256) secret sharing and heartbeat verification."""

from __future__ import annotations

import json

import pytest

from shamir_deadman.cli import main
from shamir_deadman.core import (
    ShareIntegrityError,
    combine_shares,
    evaluate_deadman,
    sign_heartbeat,
    split_secret,
    verify_heartbeat,
)


def test_split_and_combine_arbitrary_subsets_and_reject_tamper() -> None:
    secret = "seed-phrase: alpha-bravo-charlie-delta-2026!"
    shares = split_secret(secret, threshold=3, total_shares=5)
    assert len(shares) == 5

    # Any 3 of 5 shares reconstructs the exact secret
    assert combine_shares([shares[0], shares[2], shares[4]]) == secret
    assert combine_shares([shares[1], shares[3], shares[4]]) == secret

    # Fewer than K shares fails
    with pytest.raises(ShareIntegrityError):
        combine_shares(shares[:2])

    # Tampered share fails checksum
    bad = shares[0][:-2] + ("ff" if not shares[0].endswith("ff") else "00")
    with pytest.raises(ShareIntegrityError):
        combine_shares([bad, shares[1], shares[2]])


def test_deadman_heartbeat_and_timelock_trigger() -> None:
    receipt = sign_heartbeat("vault-prod", "super-secret-hmac-key", timestamp=1_700_000_000)
    assert verify_heartbeat(receipt, "super-secret-hmac-key") is True
    assert verify_heartbeat(receipt, "wrong-key") is False

    armed = evaluate_deadman("vault-prod", receipt["timestamp"], window_hours=24, max_missed_windows=3, now_ts=1_700_000_000 + 30 * 3600)
    assert armed.state == "ARMED"
    assert armed.recovery_unlocked is False

    triggered = evaluate_deadman("vault-prod", receipt["timestamp"], window_hours=24, max_missed_windows=3, now_ts=1_700_000_000 + 80 * 3600)
    assert triggered.recovery_unlocked is True
    assert triggered.missed_windows == 3


def test_cli_split_and_combine_roundtrip(capsys) -> None:
    rc = main(["split", "top-secret-key", "-k", "2", "-n", "4", "--format", "json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    rc2 = main(["combine", data["shares"][1], data["shares"][3]])
    assert rc2 == 0
    assert capsys.readouterr().out.strip() == "top-secret-key"
