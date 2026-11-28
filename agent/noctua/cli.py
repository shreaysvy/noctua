"""CLI entrypoint for Noctua safety utilities (`verify-audit`, `stop`)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from noctua.audit import verify_audit_file
from noctua.killswitch import KillSwitch


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="noctua", description="Noctua safety CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    va = sub.add_parser("verify-audit", help="Verify hash-chained JSONL audit log")
    va.add_argument("file", type=Path, help="Path to audit JSONL file")

    stop_p = sub.add_parser("stop", help="Engage the kill switch via STOP file")
    stop_p.add_argument("--stop-file", type=Path, default=Path("STOP"), help="Path to STOP file")
    stop_p.add_argument("--reason", default="cli_stop", help="Reason recorded in STOP file")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "verify-audit":
        res = verify_audit_file(args.file)
        print(res.reason)
        if not res.valid and res.tampered_index is not None:
            print(f"TAMPERED_INDEX={res.tampered_index}")
        return 0 if res.valid else 1

    if args.command == "stop":
        ks = KillSwitch(stop_file=args.stop_file)
        ks.trigger_file(reason=args.reason)
        print(f"Kill switch engaged: {args.stop_file}")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
