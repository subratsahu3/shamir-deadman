"""CLI for Shamir Deadman."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .core import ShareIntegrityError, combine_shares, evaluate_deadman, sign_heartbeat, split_secret


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shamir-deadman", description="GF(256) Shamir Secret Sharing & dead-man switch.")
    sub = parser.add_subparsers(dest="command")

    sp = sub.add_parser("split", help="Split a secret into K-of-N verifiable shares.")
    sp.add_argument("secret")
    sp.add_argument("-k", "--threshold", type=int, default=3)
    sp.add_argument("-n", "--shares", type=int, default=5)
    sp.add_argument("--format", choices=("text", "json"), default="text")

    cb = sub.add_parser("combine", help="Reconstruct a secret from K shares.")
    cb.add_argument("shares", nargs="+")

    hb = sub.add_parser("heartbeat", help="Sign and evaluate a dead-man switch check-in.")
    hb.add_argument("vault_id")
    hb.add_argument("--key", required=True)
    hb.add_argument("--window-hours", type=float, default=24.0)
    hb.add_argument("--max-missed", type=int, default=3)
    hb.add_argument("--timestamp", type=int, default=None)

    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if not args.command:
        parser.print_help()
        return 0

    try:
        if args.command == "split":
            shares = split_secret(args.secret, args.threshold, args.shares)
            if args.format == "json":
                print(json.dumps({"threshold": args.threshold, "total": args.shares, "shares": shares}, indent=2))
            else:
                for i, s in enumerate(shares, start=1):
                    print(f"Share {i}: {s}")
            return 0

        if args.command == "combine":
            recovered = combine_shares(args.shares)
            print(recovered)
            return 0

        receipt = sign_heartbeat(args.vault_id, args.key, timestamp=args.timestamp)
        status = evaluate_deadman(
            args.vault_id,
            receipt["timestamp"],
            window_hours=args.window_hours,
            max_missed_windows=args.max_missed,
            now_ts=receipt["timestamp"],
        )
        print(json.dumps({"receipt": receipt, "status": status.to_dict()}, indent=2))
        return 0
    except (ShareIntegrityError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
